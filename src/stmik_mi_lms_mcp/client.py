"""Async HTTP clients for STMIK-MI LMS and SIAKAD (Laravel + Sanctum + Inertia.js)."""

from __future__ import annotations

import asyncio
import html
import io
import json
import re
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from http.cookiejar import Cookie as HttpCookie
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urljoin, urlparse

import httpx
from pydantic import BaseModel, Field

from .config import (
    ALLOWED_ASSIGNMENT_EXTENSIONS,
    ALLOWED_EXAM_EXTENSIONS,
    ALLOWED_IMAGE_EXTENSIONS,
    ALLOWED_PAYMENT_PROOF_EXTENSIONS,
    ALLOWED_RESEARCH_EXTENSIONS,
    DEFAULT_MAX_ASSIGNMENT_BYTES,
    DEFAULT_MAX_EXAM_BYTES,
    DEFAULT_MAX_PAYMENT_PROOF_BYTES,
    DEFAULT_MAX_PHOTO_BYTES,
    DEFAULT_MAX_QUIZ_BYTES,
    DEFAULT_MAX_RESEARCH_BYTES,
    Settings,
    decode_base64_upload,
    extract_hostname,
    validate_upload_file,
)
from .session_store import (
    AsyncSessionStore,
    CredentialProvider,
    FileAsyncSessionStore,
    InMemoryCredentialProvider,
    SessionData,
    SessionStore,
)

_DATA_PAGE_RE = re.compile(r'data-page="([^"]+)"')
_FILENAME_STAR_RE = re.compile(r"filename\*\s*=\s*UTF-8''([^;]+)", re.IGNORECASE)
_FILENAME_PLAIN_RE = re.compile(r'filename\s*=\s*"?([^";]+)"?', re.IGNORECASE)
_INVALID_WIN_CHARS_RE = re.compile(r'[<>:"/\\|?*\x00-\x1f]')
_EXAM_BATCH_CHUNK_SIZE = 5
_EXAM_CHUNK_PAUSE_SECONDS = 0.05
_RATE_LIMIT_MAX_RETRIES = 2
_RATE_LIMIT_MAX_WAIT_SECONDS = 3.0
_CONTENT_TYPE_EXTENSION_MAP: tuple[tuple[str, str], ...] = (
    ("application/pdf", ".pdf"),
    ("application/vnd.openxmlformats-officedocument.presentationml.presentation", ".pptx"),
    ("application/vnd.ms-powerpoint", ".ppt"),
    ("application/vnd.openxmlformats-officedocument.wordprocessingml.document", ".docx"),
    ("application/msword", ".doc"),
    ("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", ".xlsx"),
    ("application/vnd.ms-excel", ".xls"),
    ("text/html", ".html"),
    ("text/csv", ".csv"),
    ("application/json", ".json"),
    ("text/plain", ".txt"),
    ("image/png", ".png"),
    ("image/jpeg", ".jpg"),
    ("image/webp", ".webp"),
)


def _resolve_download_filename(
    resp: httpx.Response,
    *,
    target_filename: str | None = None,
    fallback_filename: str | None = None,
) -> str:
    """Resolve safe local filename from explicit override, response headers, fallback hint, or MIME type."""
    if target_filename:
        return _sanitize_filename(target_filename)
    content_type = resp.headers.get("content-type", "").lower()
    filename = _extract_filename_from_response(resp, str(resp.url))
    if (not Path(filename).suffix or filename == "download.bin") and fallback_filename:
        hinted = _sanitize_filename(fallback_filename)
        if Path(hinted).suffix:
            filename = hinted
    if not Path(filename).suffix:
        for mime_prefix, ext in _CONTENT_TYPE_EXTENSION_MAP:
            if mime_prefix in content_type:
                filename = f"{filename}{ext}"
                break
    return filename


def _prune_download_cache(
    dest_dir: Path,
    *,
    max_files: int | None = None,
    max_bytes: int | None = None,
    protect: Path | None = None,
) -> None:
    """Evict oldest cached files in dest_dir when remote per-user quotas are exceeded."""
    if max_files is None and max_bytes is None:
        return
    entries: list[tuple[float, int, Path]] = []
    total_bytes = 0
    for item in dest_dir.iterdir():
        if not item.is_file():
            continue
        try:
            stat = item.stat()
        except OSError:
            continue
        entries.append((stat.st_mtime, stat.st_size, item))
        total_bytes += stat.st_size

    count = len(entries)
    entries.sort(key=lambda entry: (entry[0], entry[2].name))
    protected_resolved = protect.resolve() if protect is not None else None
    for _, size, candidate in entries:
        over_count = max_files is not None and count > max_files
        over_bytes = max_bytes is not None and total_bytes > max_bytes
        if not over_count and not over_bytes:
            break
        if protected_resolved is not None and candidate.resolve() == protected_resolved:
            continue
        try:
            candidate.unlink(missing_ok=True)
            count -= 1
            total_bytes -= size
        except OSError:
            continue


class LmsError(Exception):
    """Base exception for LMS client errors."""


class SessionExpiredError(LmsError):
    """Raised when the LMS session is missing, expired, or redirected to /login."""


class LmsAuthError(LmsError):
    """Raised when email/password authentication fails."""


class LmsValidationError(LmsError):
    """Raised on Laravel validation errors or invalid local inputs."""


class LmsHttpError(LmsError):
    """Raised on unexpected HTTP/network errors from the LMS."""


def _sanitize_filename(raw_name: str, fallback: str = "download.bin") -> str:
    base = Path(unquote(raw_name)).name.strip()
    cleaned = _INVALID_WIN_CHARS_RE.sub("_", base).strip(". ")
    if not cleaned or cleaned in {".", ".."}:
        return fallback
    return cleaned


def _extract_filename_from_response(response: httpx.Response, url: str) -> str:
    disposition = response.headers.get("content-disposition", "")
    star_match = _FILENAME_STAR_RE.search(disposition)
    if star_match:
        return _sanitize_filename(star_match.group(1))
    plain_match = _FILENAME_PLAIN_RE.search(disposition)
    if plain_match:
        return _sanitize_filename(plain_match.group(1))
    return _sanitize_filename(urlparse(url).path.rsplit("/", 1)[-1] or "download.bin")


def _extract_inertia_from_html(body: str) -> dict[str, Any] | None:
    match = _DATA_PAGE_RE.search(body)
    if not match:
        return None
    decoded = html.unescape(match.group(1))
    try:
        parsed = json.loads(decoded)
    except ValueError:
        return None
    return parsed if isinstance(parsed, dict) else None


def _is_login_url(url: str) -> bool:
    path = urlparse(url).path or "/"
    return path == "/login" or path.startswith("/login/")


def _flatten_validation_errors(errors: dict[str, Any]) -> str:
    parts: list[str] = []
    for field, messages in errors.items():
        if isinstance(messages, list):
            parts.append(f"{field}: {', '.join(str(m) for m in messages)}")
        else:
            parts.append(f"{field}: {messages}")
    return "; ".join(parts) if parts else "Validation failed."


def _validate_safe_segment(value: str | int, label: str) -> str:
    text = str(value).strip()
    if not text or "/" in text or "\\" in text or ".." in text:
        raise LmsValidationError(f"Invalid {label}: {value!r}")
    return text


def _validate_exam_identifiers(nomor_ujian: str, kode_soal: str) -> tuple[str, str]:
    cleaned_nomor = nomor_ujian.strip()
    cleaned_kode = kode_soal.strip()
    if not cleaned_nomor or not cleaned_kode:
        raise LmsValidationError("nomor_ujian and kode_soal are required.")
    return cleaned_nomor, cleaned_kode


def _retry_after_seconds(response: httpx.Response, attempt: int) -> float:
    raw = response.headers.get("retry-after", "").strip()
    if raw:
        try:
            return max(0.1, min(float(raw), _RATE_LIMIT_MAX_WAIT_SECONDS))
        except ValueError:
            pass
    return min(1.0 * (attempt + 1), _RATE_LIMIT_MAX_WAIT_SECONDS)


def _rewind_upload_files(files: dict[str, Any] | None) -> None:
    if not files:
        return
    for item in files.values():
        handle = item[1] if isinstance(item, tuple) and len(item) >= 2 else item
        if hasattr(handle, "seek"):
            handle.seek(0)


@contextmanager
def _open_upload_stream(
    *,
    file_path: str | None = None,
    file_base64: str | None = None,
    file_name: str | None = None,
    allowed_extensions: frozenset[str] | None,
    max_bytes: int,
    allowed_upload_dir: Path | None,
) -> Iterator[tuple[str, Any]]:
    has_path = bool(file_path and file_path.strip())
    has_b64 = bool(file_base64 and file_base64.strip())
    if has_path and has_b64:
        raise LmsValidationError("Provide either file_path or file_base64, not both.")
    if not has_path and not has_b64:
        raise LmsValidationError("A file upload (file_path or file_base64 + file_name) is required.")

    if has_b64:
        assert file_base64 is not None
        safe_name, raw_bytes = decode_base64_upload(
            file_base64,
            file_name,
            allowed_extensions=allowed_extensions,
            max_bytes=max_bytes,
        )
        stream = io.BytesIO(raw_bytes)
        try:
            yield (safe_name, stream)
        finally:
            stream.close()
        return

    assert file_path is not None
    validated = validate_upload_file(
        file_path,
        allowed_extensions=allowed_extensions,
        max_bytes=max_bytes,
        allowed_dir=allowed_upload_dir,
    )
    with validated.open("rb") as handle:
        yield (validated.name, handle)


class ExamOptionAnswer(BaseModel):
    """Single multiple-choice answer entry for batch CBT Virtual Room saving."""

    id_soal: int | str = Field(description="Question ID (id_soal) from lms_enter_exam_room.")
    id_option: int | str = Field(description="Selected option ID (option_id) from lms_enter_exam_room.")
    saved_id: int | str | None = Field(
        default=None,
        description="Optional existing saved_id from lms_enter_exam_room when updating an answer.",
    )


class _BaseInertiaClient:
    """Shared HTTP client encapsulating Laravel Sanctum CSRF, Inertia JSON, and auto-reauth."""

    def __init__(
        self,
        settings: Settings,
        store: SessionStore | AsyncSessionStore,
        *,
        base_url: str,
        origin_key: str | None = None,
        service_label: str = "LMS",
        credentials: CredentialProvider | None = None,
        download_dir: Path | None = None,
        allowed_upload_dir: Path | None = None,
    ) -> None:
        self.settings = settings
        self.base_url = base_url.rstrip("/")
        self.origin_key = origin_key
        self.service_label = service_label
        self.credentials: CredentialProvider = credentials or InMemoryCredentialProvider()
        self.download_dir = download_dir or settings.download_dir
        self.allowed_upload_dir = allowed_upload_dir

        if isinstance(store, SessionStore):
            self.store: Any = store
            self._async_store: AsyncSessionStore = FileAsyncSessionStore(store)
            self._is_sync_store = True
            cookies, inertia_version = store.load().get_origin(origin_key)
            self._session = SessionData(cookies=cookies, inertia_version=inertia_version)
            self._session_loaded = True
        else:
            self.store = store
            self._async_store = store
            self._is_sync_store = False
            self._session = SessionData()
            self._session_loaded = False

        self._http: httpx.AsyncClient | None = None
        # Lock order invariant: _mutation_lock -> _auth_lock (never reverse).
        self._auth_lock = asyncio.Lock()
        self._mutation_lock = asyncio.Lock()
        self._auth_generation = 0

    def _cookie_domain(self) -> str:
        return extract_hostname(self.base_url)

    def has_session_or_credentials(self) -> bool:
        """Return True if cached cookies or in-memory credentials exist for this origin."""
        return bool(self._session.cookies) or (
            isinstance(self.credentials, InMemoryCredentialProvider)
            and self.credentials.has_credentials_sync()
        )

    async def async_has_session_or_credentials(self) -> bool:
        """Async check whether cookies or stored per-user credentials exist."""
        await self.ensure_session_loaded()
        if self._session.cookies:
            return True
        return await self.credentials.has_credentials()

    def _apply_session_to_http(self, http: httpx.AsyncClient) -> None:
        http.cookies.clear()
        domain = self._cookie_domain()
        for name, value in self._session.cookies.items():
            # Use host-only Cookie objects so incoming Set-Cookie headers without Domain overwrite cleanly.
            cookie = HttpCookie(
                version=0,
                name=name,
                value=value,
                port=None,
                port_specified=False,
                domain=domain,
                domain_specified=False,
                domain_initial_dot=False,
                path="/",
                path_specified=True,
                secure=True,
                expires=None,
                discard=True,
                comment=None,
                comment_url=None,
                rest={},
            )
            http.cookies.jar.set_cookie(cookie)

    def _ensure_http(self) -> httpx.AsyncClient:
        if self._http is None:
            self._http = httpx.AsyncClient(
                timeout=self.settings.request_timeout_seconds,
                follow_redirects=False,
                headers={"User-Agent": "stmik-mi-lms-mcp/0.1.0"},
            )
            self._apply_session_to_http(self._http)
        return self._http

    def reload_session_from_store(self) -> None:
        """Synchronously refresh cookies from a local SessionStore (stdio & local tests)."""
        if not self._is_sync_store:
            raise RuntimeError("Use await async_reload_session_from_store() for async stores.")
        cookies, inertia_version = self.store.load().get_origin(self.origin_key)
        self._session = SessionData(cookies=cookies, inertia_version=inertia_version)
        self._session_loaded = True
        self._auth_generation += 1
        if self._http is not None:
            self._apply_session_to_http(self._http)

    async def async_reload_session_from_store(self) -> None:
        """Refresh in-memory cookies from sync or async session store."""
        data = await self._async_store.load()
        cookies, inertia_version = data.get_origin(self.origin_key)
        self._session = SessionData(cookies=cookies, inertia_version=inertia_version)
        self._session_loaded = True
        self._auth_generation += 1
        if self._http is not None:
            self._apply_session_to_http(self._http)

    async def ensure_session_loaded(self, *, force_refresh: bool = False) -> None:
        """Ensure in-memory session matches persistent store (always refresh in stateless HTTP)."""
        if force_refresh or not self._session_loaded:
            await self.async_reload_session_from_store()

    async def aclose(self) -> None:
        """Close the underlying HTTP connection pool."""
        if self._http is not None:
            await self._http.aclose()
            self._http = None

    async def _persist_origin(
        self, *, cookies: dict[str, str], inertia_version: str | None
    ) -> None:
        if self._is_sync_store:
            self.store.update_origin(
                self.origin_key,
                cookies=cookies,
                inertia_version=inertia_version,
            )
        else:
            await self._async_store.update_origin(
                self.origin_key,
                cookies=cookies,
                inertia_version=inertia_version,
            )

    async def _persist_cookies(self, http: httpx.AsyncClient) -> None:
        target_domain = self._cookie_domain()
        merged: dict[str, str] = dict(self._session.cookies)
        for cookie in http.cookies.jar:
            cookie_domain = (cookie.domain or "").lstrip(".").lower()
            if cookie_domain and cookie_domain != target_domain:
                continue
            if cookie.name and cookie.value is not None:
                merged[cookie.name] = cookie.value
        if merged == self._session.cookies:
            return
        self._session = SessionData(
            cookies=merged,
            inertia_version=self._session.inertia_version,
        )
        await self._persist_origin(
            cookies=merged,
            inertia_version=self._session.inertia_version,
        )

    def _xsrf_header(self, http: httpx.AsyncClient) -> dict[str, str]:
        target_domain = self._cookie_domain()
        raw: str | None = None
        for cookie in http.cookies.jar:
            cookie_domain = (cookie.domain or "").lstrip(".").lower()
            if cookie_domain and cookie_domain != target_domain:
                continue
            if cookie.name == "XSRF-TOKEN" and cookie.value is not None:
                raw = cookie.value
        if not raw:
            raw = self._session.cookies.get("XSRF-TOKEN")
        if not raw:
            return {}
        return {"X-XSRF-TOKEN": unquote(raw)}

    def _inertia_headers(self, *, include_version: bool = True) -> dict[str, str]:
        headers = {
            "X-Inertia": "true",
            "X-Requested-With": "XMLHttpRequest",
            "Accept": "text/html, application/xhtml+xml",
        }
        if include_version and self._session.inertia_version:
            headers["X-Inertia-Version"] = self._session.inertia_version
        return headers

    def _resolve_lms_url(self, url_or_path: str) -> str:
        resolved = (
            url_or_path
            if url_or_path.startswith("http")
            else urljoin(f"{self.base_url}/", url_or_path.lstrip("/"))
        )
        if not self.settings.is_allowed_url(resolved):
            raise LmsValidationError(f"Refusing request to untrusted URL: {resolved}")
        return resolved

    async def _send_same_origin(
        self,
        method: str,
        url_or_path: str,
        *,
        headers: dict[str, str] | None = None,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
        data: dict[str, Any] | None = None,
        files: dict[str, Any] | None = None,
        allow_login_redirect: bool = False,
    ) -> httpx.Response:
        await self.ensure_session_loaded()
        http = self._ensure_http()
        current_method = method.upper()
        current_url = self._resolve_lms_url(url_or_path)
        current_params = params
        current_json = json_body
        current_data = data
        current_files = files

        for _ in range(6):
            req_headers = {"Referer": f"{self.base_url}/gate", **(headers or {})}
            if current_method in {"POST", "PUT", "PATCH", "DELETE"}:
                req_headers.update(self._xsrf_header(http))

            try:
                response = await http.request(
                    current_method,
                    current_url,
                    headers=req_headers,
                    params=current_params,
                    json=current_json,
                    data=current_data,
                    files=current_files,
                )
            except httpx.HTTPError as exc:
                raise LmsHttpError(
                    f"Network error contacting {self.service_label}: {exc}"
                ) from exc

            await self._persist_cookies(http)

            if response.status_code in {301, 302, 303, 307, 308}:
                location = response.headers.get("location")
                if not location:
                    return response
                next_url = self._resolve_lms_url(urljoin(current_url, location))
                if _is_login_url(next_url) and not allow_login_redirect:
                    raise SessionExpiredError(
                        f"{self.service_label} session expired or unauthenticated. "
                        "Use lms_login_google or lms_login_credentials."
                    )
                if response.status_code in {301, 302, 303} and current_method != "GET":
                    current_method = "GET"
                    current_json = None
                    current_data = None
                    current_files = None
                current_params = None
                current_url = next_url
                continue

            if response.status_code == 409:
                inertia_loc = response.headers.get("x-inertia-location")
                if inertia_loc:
                    next_url = self._resolve_lms_url(urljoin(current_url, inertia_loc))
                    if _is_login_url(next_url) and not allow_login_redirect:
                        raise SessionExpiredError(
                            f"{self.service_label} session expired. "
                            "Use lms_login_google or lms_login_credentials."
                        )
                return response

            if response.status_code in {401, 419}:
                raise SessionExpiredError(
                    f"{self.service_label} rejected request with HTTP {response.status_code} "
                    "(session/CSRF expired)."
                )

            return response

        raise LmsHttpError(f"Too many redirects while contacting {self.service_label}.")

    async def _parse_inertia_response(self, response: httpx.Response) -> dict[str, Any]:
        content_type = response.headers.get("content-type", "")
        page: dict[str, Any] | None = None
        if "application/json" in content_type:
            try:
                decoded = response.json()
                if isinstance(decoded, dict) and "props" in decoded:
                    page = decoded
            except ValueError:
                page = None
        if page is None:
            page = _extract_inertia_from_html(response.text)

        if page is None:
            raise LmsHttpError(
                f"Expected Inertia payload from {response.url}, got HTTP {response.status_code}."
            )

        version = page.get("version")
        if isinstance(version, str) and version and version != self._session.inertia_version:
            self._session.inertia_version = version
            await self._persist_origin(
                cookies=self._session.cookies,
                inertia_version=version,
            )

        return page

    async def _refresh_inertia_version(self) -> None:
        response = await self._send_same_origin("GET", "/gate")
        await self._parse_inertia_response(response)

    async def _with_reauth(self, operation: Any) -> Any:
        if not self._is_sync_store and self.settings.mcp_stateless_http:
            await self.ensure_session_loaded(force_refresh=True)
        gen_before = self._auth_generation
        try:
            return await operation()
        except SessionExpiredError:
            email, password = await self.credentials.get_credentials()
            if not (email and password):
                raise
            async with self._auth_lock:
                if self._auth_generation == gen_before:
                    await self._login_with_credentials_unlocked(email, password)
            return await operation()

    async def _login_with_credentials_unlocked(
        self, email: str, password: str, remember: bool = True
    ) -> dict[str, Any]:
        if not email or not password:
            raise LmsAuthError("Email and password are required for credential login.")

        await self._send_same_origin(
            "GET",
            "/sanctum/csrf-cookie",
            headers={"X-Requested-With": "XMLHttpRequest"},
            allow_login_redirect=True,
        )
        login_page_resp = await self._send_same_origin(
            "GET",
            "/login",
            headers={"X-Requested-With": "XMLHttpRequest"},
            allow_login_redirect=True,
        )
        await self._parse_inertia_response(login_page_resp)

        resp = await self._send_same_origin(
            "POST",
            "/login",
            headers=self._inertia_headers(),
            json_body={"email": email, "password": password, "remember": remember},
            allow_login_redirect=True,
        )
        page = await self._parse_inertia_response(resp)
        props = page.get("props") or {}
        errors = props.get("errors") or {}
        if errors:
            raise LmsAuthError(_flatten_validation_errors(errors))

        if page.get("component") == "Auth/Login":
            raise LmsAuthError("Login remained on Auth/Login without errors; verify credentials.")

        auth_user = (props.get("auth") or {}).get("user")
        if not isinstance(auth_user, dict) or not auth_user:
            raise LmsAuthError("Login succeeded but authenticated user props were empty.")

        self._auth_generation += 1
        return {
            "authenticated": True,
            "user": auth_user,
            "component": page.get("component"),
        }

    async def login_with_credentials(
        self, email: str, password: str, remember: bool = True
    ) -> dict[str, Any]:
        """Authenticate using email and password via Sanctum CSRF + Inertia POST /login."""
        async with self._auth_lock:
            return await self._login_with_credentials_unlocked(
                email, password, remember=remember
            )

    async def logout(self) -> dict[str, Any]:
        """Log out from this portal and clear its persisted session state."""
        async with self._auth_lock:
            try:
                await self._send_same_origin(
                    "POST",
                    "/logout",
                    headers=self._inertia_headers(),
                    allow_login_redirect=True,
                )
            finally:
                self._session = SessionData()
                self._session_loaded = True
                self._auth_generation += 1
                await self._persist_origin(cookies={}, inertia_version=None)
                if self._http is not None:
                    self._http.cookies.clear()
        return {"logged_out": True}

    async def get_inertia(
        self, path: str, *, params: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        """Fetch an authenticated Inertia route and return its parsed page JSON."""

        async def _run() -> dict[str, Any]:
            resp = await self._send_same_origin(
                "GET", path, headers=self._inertia_headers(), params=params
            )
            if resp.status_code == 409:
                await self._refresh_inertia_version()
                resp = await self._send_same_origin(
                    "GET", path, headers=self._inertia_headers(), params=params
                )
            if resp.status_code >= 400:
                raise LmsHttpError(f"GET {path} failed with HTTP {resp.status_code}")
            page = await self._parse_inertia_response(resp)
            if page.get("component") == "Auth/Login":
                raise SessionExpiredError(
                    "Redirected to Auth/Login. Use lms_login_google or lms_login_credentials."
                )
            return page

        return await self._with_reauth(_run)

    async def get_json(self, path: str, params: dict[str, Any] | None = None) -> Any:
        """Fetch an authenticated JSON endpoint (Axios/REST route)."""

        async def _run() -> Any:
            resp = await self._send_same_origin(
                "GET",
                path,
                headers={
                    "Accept": "application/json",
                    "X-Requested-With": "XMLHttpRequest",
                },
                params=params,
            )
            if resp.status_code >= 400:
                raise LmsHttpError(f"GET {path} failed with HTTP {resp.status_code}")
            try:
                return resp.json()
            except ValueError as exc:
                raise LmsHttpError(f"Expected JSON response from {path}") from exc

        return await self._with_reauth(_run)

    async def request_inertia(
        self,
        method: str,
        path: str,
        *,
        json_body: dict[str, Any] | None = None,
        data: Any = None,
        files: dict[str, Any] | None = None,
        include_props: bool = False,
    ) -> dict[str, Any]:
        """Submit an Inertia mutation (POST/PUT/PATCH/DELETE) and validate flash/errors."""
        normalized_method = method.upper()
        if normalized_method not in {"POST", "PUT", "PATCH", "DELETE"}:
            raise LmsValidationError(f"Unsupported Inertia mutation method: {method!r}")

        async def _send_with_rate_limit_retry() -> httpx.Response:
            for attempt in range(_RATE_LIMIT_MAX_RETRIES + 1):
                _rewind_upload_files(files)
                resp = await self._send_same_origin(
                    normalized_method,
                    path,
                    headers=self._inertia_headers(),
                    json_body=json_body,
                    data=data,
                    files=files,
                )
                if resp.status_code != 429 or attempt >= _RATE_LIMIT_MAX_RETRIES:
                    return resp
                await asyncio.sleep(_retry_after_seconds(resp, attempt))
            raise AssertionError("unreachable")  # pragma: no cover

        async def _run() -> dict[str, Any]:
            resp = await _send_with_rate_limit_retry()
            if resp.status_code == 409:
                redirected_to_get = resp.request.method == "GET"
                inertia_loc = resp.headers.get("x-inertia-location")
                await self._refresh_inertia_version()
                if redirected_to_get and inertia_loc:
                    resp = await self._send_same_origin(
                        "GET", inertia_loc, headers=self._inertia_headers()
                    )
                elif not redirected_to_get:
                    resp = await _send_with_rate_limit_retry()

            if resp.status_code == 422:
                try:
                    err_json = resp.json()
                    errors = err_json.get("errors") or err_json
                    raise LmsValidationError(_flatten_validation_errors(errors))
                except ValueError as exc:
                    raise LmsValidationError(f"HTTP 422 validation error at {path}") from exc
            if resp.status_code >= 400:
                raise LmsHttpError(
                    f"{normalized_method} {path} failed with HTTP {resp.status_code}"
                )

            if resp.status_code == 204 or not resp.content.strip():
                return {"ok": True, "status_code": resp.status_code}

            content_type = resp.headers.get("content-type", "")
            if "application/json" in content_type:
                try:
                    payload = resp.json()
                    if not isinstance(payload, dict) or "props" not in payload:
                        return {"data": payload}
                except ValueError:
                    pass

            page = await self._parse_inertia_response(resp)
            props = page.get("props") or {}
            errors = props.get("errors") or {}
            if errors:
                raise LmsValidationError(_flatten_validation_errors(errors))
            result: dict[str, Any] = {
                "component": page.get("component"),
                "flash": props.get("flash") or {},
                "url": page.get("url"),
            }
            if include_props:
                result["props"] = props
            return result

        async with self._mutation_lock:
            return await self._with_reauth(_run)

    async def post_inertia(
        self,
        path: str,
        *,
        json_body: dict[str, Any] | None = None,
        data: Any = None,
        files: dict[str, Any] | None = None,
        include_props: bool = False,
    ) -> dict[str, Any]:
        """Submit an Inertia POST form/payload and validate flash/errors."""
        return await self.request_inertia(
            "POST",
            path,
            json_body=json_body,
            data=data,
            files=files,
            include_props=include_props,
        )

    async def patch_inertia(
        self,
        path: str,
        *,
        json_body: dict[str, Any] | None = None,
        data: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Submit an Inertia PATCH payload and validate flash/errors."""
        return await self.request_inertia("PATCH", path, json_body=json_body, data=data)

    async def put_inertia(
        self,
        path: str,
        *,
        json_body: dict[str, Any] | None = None,
        data: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Submit an Inertia PUT payload and validate flash/errors."""
        return await self.request_inertia("PUT", path, json_body=json_body, data=data)

    async def delete_inertia(
        self,
        path: str,
        *,
        json_body: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Submit an Inertia DELETE request and validate flash/errors."""
        return await self.request_inertia("DELETE", path, json_body=json_body)

    def _save_download_response(
        self,
        resp: httpx.Response,
        *,
        target_filename: str | None = None,
        fallback_filename: str | None = None,
        allow_html: bool = False,
        overwrite: bool = False,
        cache_max_files: int | None = None,
        cache_max_bytes: int | None = None,
    ) -> dict[str, Any]:
        content_type = resp.headers.get("content-type", "").lower()
        if not allow_html and "text/html" in content_type:
            raise LmsHttpError(
                "Server returned HTML instead of a downloadable file (session may lack access)."
            )

        filename = _resolve_download_filename(
            resp,
            target_filename=target_filename,
            fallback_filename=fallback_filename,
        )
        dest_dir = self.download_dir.resolve()
        dest_dir.mkdir(parents=True, exist_ok=True)
        dest_path = (dest_dir / filename).resolve()
        if not dest_path.is_relative_to(dest_dir):
            raise LmsValidationError("Invalid download destination path.")

        if not overwrite and dest_path.exists():
            stem, suffix = dest_path.stem, dest_path.suffix
            counter = 1
            while dest_path.exists():
                dest_path = (dest_dir / f"{stem}_{counter}{suffix}").resolve()
                counter += 1

        dest_path.write_bytes(resp.content)
        _prune_download_cache(
            dest_dir,
            max_files=cache_max_files,
            max_bytes=cache_max_bytes,
            protect=dest_path,
        )
        return {
            "saved_path": str(dest_path),
            "filename": dest_path.name,
            "bytes": len(resp.content),
            "content_type": content_type,
        }

    async def fetch_download_bytes(
        self,
        url_or_path: str,
        *,
        allow_html: bool = False,
        max_bytes: int | None = None,
        target_filename: str | None = None,
        fallback_filename: str | None = None,
    ) -> tuple[bytes, str, str]:
        """Fetch file bytes from an allowed LMS/SIAKAD GET endpoint without writing to disk."""

        async def _run() -> tuple[bytes, str, str]:
            resp = await self._send_same_origin("GET", url_or_path)
            if resp.status_code >= 400:
                raise LmsHttpError(
                    f"Download from {url_or_path} failed with HTTP {resp.status_code}"
                )
            content_type = resp.headers.get("content-type", "").lower()
            if not allow_html and "text/html" in content_type:
                raise LmsHttpError(
                    "Server returned HTML instead of a downloadable file (session may lack access)."
                )
            if max_bytes is not None and len(resp.content) > max_bytes:
                limit_mb = max_bytes / (1024 * 1024)
                raise LmsValidationError(
                    f"Downloaded file exceeds the {limit_mb:.1f} MB limit ({len(resp.content)} bytes)."
                )
            filename = _resolve_download_filename(
                resp,
                target_filename=target_filename,
                fallback_filename=fallback_filename,
            )
            return resp.content, filename, content_type

        return await self._with_reauth(_run)

    async def post_download_bytes(
        self,
        path: str,
        *,
        json_body: dict[str, Any] | None = None,
        data: dict[str, Any] | None = None,
        allow_html: bool = False,
        target_filename: str | None = None,
        fallback_filename: str | None = None,
    ) -> tuple[bytes, str, str]:
        """Execute a POST download endpoint and return (content, filename, content_type)."""

        async def _run() -> tuple[bytes, str, str]:
            resp = await self._send_same_origin(
                "POST",
                path,
                json_body=json_body,
                data=data,
                headers={"X-Requested-With": "XMLHttpRequest"},
            )
            if resp.status_code >= 400:
                raise LmsHttpError(f"POST {path} failed with HTTP {resp.status_code}")
            content_type = resp.headers.get("content-type", "").lower()
            if not allow_html and "text/html" in content_type:
                raise LmsHttpError(
                    "Server returned HTML instead of a downloadable file (session may lack access)."
                )
            filename = _resolve_download_filename(
                resp,
                target_filename=target_filename,
                fallback_filename=fallback_filename,
            )
            return resp.content, filename, content_type

        return await self._with_reauth(_run)

    async def download_file(
        self,
        url_or_path: str,
        *,
        target_filename: str | None = None,
        fallback_filename: str | None = None,
        overwrite: bool = False,
        cache_max_files: int | None = None,
        cache_max_bytes: int | None = None,
    ) -> dict[str, Any]:
        """Download a file from an allowed LMS/SIAKAD endpoint into download_dir."""

        async def _run() -> dict[str, Any]:
            resp = await self._send_same_origin("GET", url_or_path)
            if resp.status_code >= 400:
                raise LmsHttpError(
                    f"Download from {url_or_path} failed with HTTP {resp.status_code}"
                )
            return self._save_download_response(
                resp,
                target_filename=target_filename,
                fallback_filename=fallback_filename,
                overwrite=overwrite,
                cache_max_files=cache_max_files,
                cache_max_bytes=cache_max_bytes,
            )

        return await self._with_reauth(_run)

    async def post_download(
        self,
        path: str,
        *,
        json_body: dict[str, Any] | None = None,
        data: dict[str, Any] | None = None,
        target_filename: str | None = None,
        allow_html: bool = False,
        overwrite: bool = False,
        cache_max_files: int | None = None,
        cache_max_bytes: int | None = None,
    ) -> dict[str, Any]:
        """Execute a POST request that returns a downloadable document or PDF."""

        async def _run() -> dict[str, Any]:
            resp = await self._send_same_origin(
                "POST",
                path,
                json_body=json_body,
                data=data,
                headers={"X-Requested-With": "XMLHttpRequest"},
            )
            if resp.status_code >= 400:
                raise LmsHttpError(f"POST {path} failed with HTTP {resp.status_code}")
            return self._save_download_response(
                resp,
                target_filename=target_filename,
                allow_html=allow_html,
                overwrite=overwrite,
                cache_max_files=cache_max_files,
                cache_max_bytes=cache_max_bytes,
            )

        return await self._with_reauth(_run)


class LmsClient(_BaseInertiaClient):
    """HTTP client for STMIK-MI LMS."""

    def __init__(
        self,
        settings: Settings,
        store: SessionStore | AsyncSessionStore,
        *,
        credentials: CredentialProvider | None = None,
        download_dir: Path | None = None,
        allowed_upload_dir: Path | None = None,
    ) -> None:
        super().__init__(
            settings,
            store,
            base_url=settings.base_url,
            origin_key=None,
            service_label="LMS",
            credentials=credentials,
            download_dir=download_dir,
            allowed_upload_dir=allowed_upload_dir,
        )

    async def get_exam_detail(self, sesi_id: int | str, jenis_pertemuan: str) -> dict[str, Any]:
        """Fetch UTS/UAS exam JSON metadata for a meeting session."""
        safe_sesi = _validate_safe_segment(sesi_id, "sesi_id")
        safe_jenis = _validate_safe_segment(jenis_pertemuan.lower(), "jenis_pertemuan")
        payload = await self.get_json(f"/kelas/{safe_sesi}/{safe_jenis}/soal_ujian")
        return payload if isinstance(payload, dict) else {"raw": payload}

    async def get_exam_submission(
        self, kelas_id: int | str, nomor_ujian: str
    ) -> dict[str, Any]:
        """Fetch existing uploaded/linked exam answer for upload-mode exams."""
        safe_kelas = _validate_safe_segment(kelas_id, "kelas_id")
        safe_nomor = _validate_safe_segment(nomor_ujian, "nomor_ujian")
        payload = await self.get_json(f"/ujian/{safe_kelas}/{safe_nomor}/get_jawaban")
        return payload if isinstance(payload, dict) else {"raw": payload}

    async def submit_exam_upload(
        self,
        *,
        ujian: str,
        sesi_id: int,
        kelas_id: int,
        kode_soal: str,
        nomor_ujian: str,
        media_ujian: str = "upload",
        jawaban_link: str | None = None,
        file_path: str | None = None,
        file_base64: str | None = None,
        file_name: str | None = None,
    ) -> dict[str, Any]:
        """Submit upload/link exam answer to /ujian/upload_jawaban_ujian."""
        cleaned_ujian = ujian.strip().lower()
        if not cleaned_ujian:
            raise LmsValidationError("ujian is required (e.g. 'uts' or 'uas').")
        cleaned_kode = kode_soal.strip()
        cleaned_nomor = nomor_ujian.strip()
        if not cleaned_kode or not cleaned_nomor:
            raise LmsValidationError("kode_soal and nomor_ujian are required.")

        cleaned_link = (jawaban_link or "").strip()
        has_file = bool((file_path and file_path.strip()) or (file_base64 and file_base64.strip()))
        if not cleaned_link and not has_file:
            raise LmsValidationError(
                "Provide at least one of file_path (.pdf), file_base64 + file_name (.pdf), or jawaban_link."
            )

        base_fields = {
            "ujian": cleaned_ujian,
            "sesi_id": str(sesi_id),
            "kelas_id": str(kelas_id),
            "kode_soal": cleaned_kode,
            "media_ujian": media_ujian.strip() or "upload",
            "nomor_ujian": cleaned_nomor,
            "jawaban_link": cleaned_link,
        }
        if has_file:
            with _open_upload_stream(
                file_path=file_path,
                file_base64=file_base64,
                file_name=file_name,
                allowed_extensions=ALLOWED_EXAM_EXTENSIONS,
                max_bytes=DEFAULT_MAX_EXAM_BYTES,
                allowed_upload_dir=self.allowed_upload_dir,
            ) as (upload_name, handle):
                return await self.post_inertia(
                    "/ujian/upload_jawaban_ujian",
                    data=base_fields,
                    files={"jawaban_file": (upload_name, handle)},
                )

        return await self.post_inertia(
            "/ujian/upload_jawaban_ujian",
            json_body={
                "ujian": cleaned_ujian,
                "sesi_id": sesi_id,
                "kelas_id": kelas_id,
                "kode_soal": cleaned_kode,
                "media_ujian": media_ujian.strip() or "upload",
                "nomor_ujian": cleaned_nomor,
                "jawaban_file": "",
                "jawaban_link": cleaned_link,
            },
        )

    async def enter_exam_room(
        self, nomor_ujian: str, kelas_id: int | str
    ) -> dict[str, Any]:
        """Enter the CBT Virtual Room and return questions, options, saved answers, and timer."""
        safe_nomor = _validate_safe_segment(nomor_ujian, "nomor_ujian")
        safe_kelas = _validate_safe_segment(kelas_id, "kelas_id")
        page = await self.get_inertia(f"/room/{safe_nomor}/{safe_kelas}/room")
        props = page.get("props") or {}
        raw_soal = props.get("soal")
        soal = raw_soal if isinstance(raw_soal, list) else []
        answered_count = sum(
            1
            for item in soal
            if isinstance(item, dict) and item.get("saved_id_option") is not None
        )
        total_questions = len(soal)
        return {
            "component": page.get("component"),
            "url": page.get("url"),
            "ujian": props.get("ujian"),
            "server_time": props.get("server_time"),
            "start_at": props.get("start_at"),
            "end_at": props.get("end_at"),
            "total_questions": total_questions,
            "answered_count": answered_count,
            "unanswered_count": max(0, total_questions - answered_count),
            "soal": soal,
        }

    async def _post_exam_option(
        self,
        *,
        kelas_id: int,
        cleaned_nomor: str,
        cleaned_kode: str,
        id_soal: int | str,
        id_option: int | str,
        saved_id: int | str | None = None,
    ) -> dict[str, Any]:
        if (isinstance(id_soal, str) and not id_soal.strip()) or (
            isinstance(id_option, str) and not id_option.strip()
        ):
            raise LmsValidationError("id_soal and id_option are required.")
        return await self.post_inertia(
            "/room/save_option",
            json_body={
                "saved_id": saved_id,
                "kelas_id": kelas_id,
                "nomor_ujian": cleaned_nomor,
                "id_soal": id_soal,
                "id_option": id_option,
                "kode_soal": cleaned_kode,
            },
        )

    async def save_exam_option(
        self,
        *,
        kelas_id: int,
        nomor_ujian: str,
        id_soal: int | str,
        id_option: int | str,
        kode_soal: str,
        saved_id: int | str | None = None,
    ) -> dict[str, Any]:
        """Save a single multiple-choice answer in the CBT Virtual Room (/room/save_option)."""
        cleaned_nomor, cleaned_kode = _validate_exam_identifiers(nomor_ujian, kode_soal)
        return await self._post_exam_option(
            kelas_id=kelas_id,
            cleaned_nomor=cleaned_nomor,
            cleaned_kode=cleaned_kode,
            id_soal=id_soal,
            id_option=id_option,
            saved_id=saved_id,
        )

    async def save_exam_options(
        self,
        *,
        kelas_id: int,
        nomor_ujian: str,
        kode_soal: str,
        answers: Sequence[ExamOptionAnswer | dict[str, Any]],
        continue_on_error: bool = True,
    ) -> dict[str, Any]:
        """Save multiple CBT Virtual Room answers sequentially in one MCP request."""
        cleaned_nomor, cleaned_kode = _validate_exam_identifiers(nomor_ujian, kode_soal)
        if not answers:
            raise LmsValidationError("At least one answer is required.")

        parsed_answers = [
            item if isinstance(item, ExamOptionAnswer) else ExamOptionAnswer.model_validate(item)
            for item in answers
        ]

        results: list[dict[str, Any]] = []
        saved_count = 0
        failed_count = 0

        for idx, item in enumerate(parsed_answers):
            if idx > 0 and idx % _EXAM_BATCH_CHUNK_SIZE == 0:
                await asyncio.sleep(_EXAM_CHUNK_PAUSE_SECONDS)
            try:
                response = await self._post_exam_option(
                    kelas_id=kelas_id,
                    cleaned_nomor=cleaned_nomor,
                    cleaned_kode=cleaned_kode,
                    id_soal=item.id_soal,
                    id_option=item.id_option,
                    saved_id=item.saved_id,
                )
            except (SessionExpiredError, LmsAuthError):
                raise
            except LmsError as exc:
                if not continue_on_error:
                    raise
                failed_count += 1
                err_entry: dict[str, Any] = {
                    "id_soal": item.id_soal,
                    "id_option": item.id_option,
                    "ok": False,
                    "error": str(exc),
                }
                if item.saved_id is not None:
                    err_entry["saved_id"] = item.saved_id
                results.append(err_entry)
                continue

            saved_count += 1
            ok_entry: dict[str, Any] = {
                "id_soal": item.id_soal,
                "id_option": item.id_option,
                "ok": True,
            }
            if item.saved_id is not None:
                ok_entry["saved_id"] = item.saved_id
            if response.get("flash"):
                ok_entry["flash"] = response["flash"]
            if "data" in response:
                ok_entry["data"] = response["data"]
            results.append(ok_entry)

        return {
            "kelas_id": kelas_id,
            "nomor_ujian": cleaned_nomor,
            "kode_soal": cleaned_kode,
            "total": len(parsed_answers),
            "saved_count": saved_count,
            "failed_count": failed_count,
            "all_saved": failed_count == 0,
            "results": results,
        }

    async def submit_exam_room(
        self,
        *,
        nomor_ujian: str,
        kelas_id: int,
        kode_soal: str,
    ) -> dict[str, Any]:
        """Permanently finalize and submit all answers in the CBT Virtual Room (/room/submit)."""
        cleaned_nomor, cleaned_kode = _validate_exam_identifiers(nomor_ujian, kode_soal)
        return await self.post_inertia(
            "/room/submit",
            json_body={
                "nomor_ujian": cleaned_nomor,
                "kelas_id": kelas_id,
                "kode_soal": cleaned_kode,
            },
        )

    async def submit_assignment(
        self,
        *,
        tugas_id: int,
        kelas_id: int,
        sesi_id: int,
        jenis_tugas: str,
        link_tugas: str | None = None,
        file_path: str | None = None,
        file_base64: str | None = None,
        file_name: str | None = None,
    ) -> dict[str, Any]:
        """Submit an assignment via link or multipart file upload to /assignment_tugas."""
        mode = jenis_tugas.strip().lower()
        base_fields = {
            "tugas_perkuliahan_id": str(tugas_id),
            "kelas_id": str(kelas_id),
            "sesi_id": str(sesi_id),
            "jenis_tugas": mode,
        }
        if mode == "upload":
            with _open_upload_stream(
                file_path=file_path,
                file_base64=file_base64,
                file_name=file_name,
                allowed_extensions=ALLOWED_ASSIGNMENT_EXTENSIONS,
                max_bytes=DEFAULT_MAX_ASSIGNMENT_BYTES,
                allowed_upload_dir=self.allowed_upload_dir,
            ) as (upload_name, handle):
                return await self.post_inertia(
                    "/assignment_tugas",
                    data={**base_fields, "link_tugas": ""},
                    files={"file_tugas": (upload_name, handle)},
                )
        if mode == "link":
            cleaned_link = (link_tugas or "").strip()
            if not cleaned_link:
                raise LmsValidationError("link_tugas is required when jenis_tugas is 'link'.")
            return await self.post_inertia(
                "/assignment_tugas",
                json_body={
                    "tugas_perkuliahan_id": tugas_id,
                    "kelas_id": kelas_id,
                    "sesi_id": sesi_id,
                    "jenis_tugas": "link",
                    "link_tugas": cleaned_link,
                    "file_tugas": None,
                },
            )
        raise LmsValidationError("jenis_tugas must be 'upload' or 'link'.")

    async def submit_quiz(
        self,
        *,
        kuis_id: int,
        kelas_id: int,
        sesi_id: int,
        submitted_link: str | None = None,
        file_path: str | None = None,
        file_base64: str | None = None,
        file_name: str | None = None,
    ) -> dict[str, Any]:
        """Submit a quiz answer via link or file upload to /assignment_kuis."""
        has_link = bool(submitted_link and submitted_link.strip())
        has_file = bool((file_path and file_path.strip()) or (file_base64 and file_base64.strip()))
        if has_link == has_file:
            raise LmsValidationError(
                "Provide exactly one of submitted_link or file upload (file_path / file_base64) when submitting a quiz."
            )
        if has_file:
            with _open_upload_stream(
                file_path=file_path,
                file_base64=file_base64,
                file_name=file_name,
                allowed_extensions=None,
                max_bytes=DEFAULT_MAX_QUIZ_BYTES,
                allowed_upload_dir=self.allowed_upload_dir,
            ) as (upload_name, handle):
                return await self.post_inertia(
                    "/assignment_kuis",
                    data={
                        "kelas_id": str(kelas_id),
                        "sesi_id": str(sesi_id),
                        "kuis_id": str(kuis_id),
                        "submitted_link": "",
                    },
                    files={"submitted_file": (upload_name, handle)},
                )
        return await self.post_inertia(
            "/assignment_kuis",
            json_body={
                "kelas_id": kelas_id,
                "sesi_id": sesi_id,
                "kuis_id": kuis_id,
                "submitted_link": (submitted_link or "").strip(),
                "submitted_file": None,
            },
        )

    async def post_forum(
        self, *, forum_id: int, kelas_id: int, sesi_id: int, comment: str
    ) -> dict[str, Any]:
        """Post a student reply to a session discussion forum."""
        cleaned = comment.strip()
        if not cleaned:
            raise LmsValidationError("comment cannot be empty.")
        return await self.post_inertia(
            "/post_forum",
            json_body={
                "forum_id": forum_id,
                "kelas_id": kelas_id,
                "sesi_id": sesi_id,
                "comment": cleaned,
            },
        )

    async def record_attendance(
        self, *, kelas_id: int, sesi_id: int, qrcode: str | None = None
    ) -> dict[str, Any]:
        """Record self-attendance (print_presensi) or QR-code attendance."""
        if qrcode and qrcode.strip():
            safe_kelas = _validate_safe_segment(kelas_id, "kelas_id")
            safe_sesi = _validate_safe_segment(sesi_id, "sesi_id")

            async def _qr_run() -> dict[str, Any]:
                resp = await self._send_same_origin(
                    "GET",
                    f"/qrcode_presensi/{safe_kelas}/{safe_sesi}",
                    headers=self._inertia_headers(),
                    params={"qrcode": qrcode.strip()},
                )
                if resp.status_code >= 400:
                    raise LmsHttpError(f"QR attendance failed with HTTP {resp.status_code}")
                page = await self._parse_inertia_response(resp)
                props = page.get("props") or {}
                errors = props.get("errors") or {}
                if errors:
                    raise LmsValidationError(_flatten_validation_errors(errors))
                return {"flash": props.get("flash") or {}, "url": page.get("url")}

            return await self._with_reauth(_qr_run)

        return await self.post_inertia(
            "/akademik/mahasiswa/print_presensi",
            json_body={"kelas_id": kelas_id, "sesi_id": sesi_id},
        )

    async def submit_exam_permit(
        self,
        *,
        kelas_id: int,
        keterangan: str,
        signature_png_base64: str,
        nim: str | None = None,
        nama_mahasiswa: str | None = None,
    ) -> dict[str, Any]:
        """Submit an exam permit request (Surat Izin Ujian) to /post/surat_izin_ujian."""
        cleaned_ket = keterangan.strip()
        cleaned_sig = signature_png_base64.strip()
        if not cleaned_ket:
            raise LmsValidationError("keterangan is required.")
        if not cleaned_sig:
            raise LmsValidationError("signature_png_base64 is required.")
        if not cleaned_sig.startswith("data:image/"):
            cleaned_sig = f"data:image/png;base64,{cleaned_sig}"

        resolved_nim = (nim or "").strip()
        resolved_nama = (nama_mahasiswa or "").strip()
        if not resolved_nim or not resolved_nama:
            gate = await self.get_inertia("/gate")
            mhs = (gate.get("props") or {}).get("mahasiswa") or {}
            resolved_nim = resolved_nim or str(mhs.get("nim") or "").strip()
            resolved_nama = resolved_nama or str(mhs.get("nama_mahasiswa") or "").strip()
        if not resolved_nim or not resolved_nama:
            raise LmsValidationError("Unable to resolve nim and nama_mahasiswa from LMS profile.")

        return await self.post_inertia(
            "/post/surat_izin_ujian",
            json_body={
                "nim": resolved_nim,
                "nama_mahasiswa": resolved_nama,
                "kelas_id": kelas_id,
                "keterangan": cleaned_ket,
                "tanda_tangan": cleaned_sig,
            },
        )


class _ProfileSectionSpec(BaseModel):
    method: str
    endpoint: str
    profile_key: str
    fields: tuple[str, ...]
    aliases: dict[str, str] = Field(default_factory=dict)
    extract_map: dict[str, str] = Field(default_factory=dict)
    static_fields: dict[str, Any] = Field(default_factory=dict)


_PROFILE_SECTION_SPECS: dict[str, _ProfileSectionSpec] = {
    "informasi_umum": _ProfileSectionSpec(
        method="POST",
        endpoint="/profile/informasi_umum_mahasiswa",
        profile_key="informasi_umum",
        fields=(
            "gender",
            "tempat_lahir",
            "tanggal_lahir",
            "agama_id",
            "agama",
            "suku",
            "berat_badan",
            "tinggi_badan",
            "golongan_darah",
        ),
    ),
    "administrasi": _ProfileSectionSpec(
        method="PATCH",
        endpoint="/profile/administrasi_mahasiswa",
        profile_key="administrasi_mahasiswa",
        fields=("kewarganegaraan", "nik", "no_kk", "status_menikah"),
    ),
    "kontak": _ProfileSectionSpec(
        method="PATCH",
        endpoint="/profile/kontak_mahasiswa",
        profile_key="kontak",
        fields=("phone_1", "phone_2", "whatsapp"),
        aliases={"phone1": "phone_1", "phone2": "phone_2"},
        extract_map={"phone_1": "phone1", "phone_2": "phone2"},
    ),
    "pekerjaan": _ProfileSectionSpec(
        method="PATCH",
        endpoint="/profile/pekerjaan_mahasiswa",
        profile_key="pekerjaan_mahasiswa",
        fields=("status_pekerjaan", "nama_perusahaan", "tahun_mulai_bekerja", "penghasilan_id"),
    ),
    "domisili": _ProfileSectionSpec(
        method="PATCH",
        endpoint="/profile/domisili_ktp_mahasiswa",
        profile_key="domisili",
        fields=("provinsi", "kota", "kecamatan", "kelurahan", "alamat", "rt", "rw", "kode_pos"),
        static_fields={"is_domisili": True},
    ),
    "domisili_ktp": _ProfileSectionSpec(
        method="PATCH",
        endpoint="/profile/domisili_ktp_mahasiswa",
        profile_key="domisili_ktp",
        fields=("provinsi", "kota", "kecamatan", "kelurahan", "alamat", "rt", "rw", "kode_pos"),
    ),
    "ayah_kandung": _ProfileSectionSpec(
        method="PATCH",
        endpoint="/profile/ayah_kandung_mahasiswa",
        profile_key="ayah_kandung",
        fields=(
            "nik",
            "nama_lengkap",
            "tanggal_lahir",
            "tempat_lahir",
            "agama_id",
            "status_hidup",
            "pekerjaan_id",
            "penghasilan_per_bulan_id",
            "alamat",
            "phone",
        ),
    ),
    "ibu_kandung": _ProfileSectionSpec(
        method="PATCH",
        endpoint="/profile/ibu_kandung_mahasiswa",
        profile_key="ibu_kandung",
        fields=(
            "nik",
            "nama_lengkap",
            "tanggal_lahir",
            "tempat_lahir",
            "agama_id",
            "status_hidup",
            "pekerjaan_id",
            "penghasilan_per_bulan_id",
            "alamat",
            "phone",
        ),
    ),
    "sekolah_asal": _ProfileSectionSpec(
        method="PATCH",
        endpoint="/profile/sekolah_asal_mahasiswa",
        profile_key="sekolah_asal",
        fields=("nisn", "nomor_ijazah", "nama_sekolah", "tahun_lulus", "jurusan"),
    ),
}


class KrsCourseItem(BaseModel):
    """Single course selection entry for SIAKAD KRS submission."""

    mata_kuliah_id: int = Field(gt=0, description="Course ID (mata_kuliah_id) from siakad_get_krs_plan.")
    semester: int = Field(ge=1, le=14, description="Semester number grouping this course.")


class EdomAnswerItem(BaseModel):
    """Single lecturer evaluation answer entry for SIAKAD EDOM submission."""

    question_index: int = Field(ge=0, description="0-based index of the question from siakad_get_edom.")
    skala_id: int = Field(gt=0, description="Selected scale ID (skala.id) from siakad_get_edom.")


class EdomSpecialAnswerItem(BaseModel):
    """Answer entry for a special EDOM question (pertanyaan_khusus)."""

    pertanyaan: str = Field(min_length=1, description="Exact question text from pertanyaan_khusus.")
    jawaban: str = Field(min_length=1, description="Selected answer string.")


class PaymentAllocationItem(BaseModel):
    """Payment allocation against a single invoice ID."""

    tagihan_id: int = Field(gt=0, description="Invoice ID (transaksi_keuangan.id).")
    nominal: int = Field(gt=0, description="Amount paid toward this invoice in IDR.")


class SiakadClient(_BaseInertiaClient):
    """HTTP client for STMIK-MI SIAKAD."""

    def __init__(
        self,
        settings: Settings,
        store: SessionStore | AsyncSessionStore,
        *,
        credentials: CredentialProvider | None = None,
        download_dir: Path | None = None,
        allowed_upload_dir: Path | None = None,
    ) -> None:
        siakad_host = extract_hostname(settings.siakad_base_url)
        super().__init__(
            settings,
            store,
            base_url=settings.siakad_base_url,
            origin_key=siakad_host,
            service_label="SIAKAD",
            credentials=credentials,
            download_dir=download_dir,
            allowed_upload_dir=allowed_upload_dir,
        )

    async def get_dashboard(self) -> dict[str, Any]:
        """Fetch SIAKAD student dashboard summary (IPK, IPS history, bills, announcements)."""
        page = await self.get_inertia("/akademik/dashboard")
        props = page.get("props") or {}
        return {
            "component": page.get("component"),
            "mahasiswa": props.get("mahasiswa"),
            "today": props.get("today"),
            "is_banned": bool(props.get("isBanned")),
            "sisa_tagihan": props.get("sisaTagihan"),
            "total_tagihan": props.get("totalTagihan"),
            "total_konfirmasi": props.get("totalKonfirmasi"),
            "pengumuman": props.get("pengumuman") or [],
        }

    async def get_grades(self) -> dict[str, Any]:
        """Fetch course grades, KHS per-semester summary, and EDOM status."""
        page = await self.get_inertia("/akademik/nilai_kuliah")
        props = page.get("props") or {}
        return {
            "component": page.get("component"),
            "nim": props.get("nim"),
            "nilai_kuliah": props.get("nilaiKuliah") or [],
            "khs": props.get("khs"),
            "tahun_akademik": props.get("tahunAkademik"),
            "validation": props.get("validation"),
            "edom_checker": props.get("edomChecker"),
            "can_view": props.get("canView"),
            "bypass": props.get("byPass"),
            "kontrak_kuliah": props.get("kontrakKuliah") or [],
        }

    async def get_krs_history(self, periode_id: int | None = None) -> dict[str, Any]:
        """Fetch multi-semester KRS history and available academic periods from SIAKAD."""
        params = {"periode": int(periode_id)} if periode_id is not None else None
        page = await self.get_inertia(
            "/akademik/kartu_rencana_studi/riwayat_krs",
            params=params,
        )
        props = page.get("props") or {}
        return {
            "source": "siakad",
            "url": page.get("url"),
            "query_params": props.get("queryParams"),
            "data_mahasiswa": props.get("dataMahasiswa"),
            "periode_akademik": props.get("periodeAkademik") or [],
            "riwayat_krs": props.get("riwayatKRS"),
            "history": props.get("history") or [],
        }

    async def get_krs_plan(self) -> dict[str, Any]:
        """Fetch current-semester KRS registration / Perwalian status and available courses."""
        page = await self.get_inertia("/akademik/kartu_rencana_studi")
        props = page.get("props") or {}
        return {
            "component": page.get("component"),
            "mahasiswa": props.get("mahasiswa"),
            "perwalian": props.get("perwalian"),
            "data_perwalian": props.get("dataPerwalian"),
            "enrolled": props.get("enrolled"),
            "maksimal_sks_perwalian": props.get("maksimal_sks_perwalian"),
            "valid": props.get("valid"),
            "mata_kuliah": props.get("mataKuliah") or [],
        }

    async def get_schedule(self) -> dict[str, Any]:
        """Fetch semester course schedule cards from SIAKAD."""
        page = await self.get_inertia("/akademik/jadwal")
        props = page.get("props") or {}
        return {
            "component": page.get("component"),
            "kontrak": props.get("kontrak") or [],
        }

    async def _get_paginated_keuangan(
        self,
        path: str,
        *,
        page: int = 1,
        per_page: int = 30,
        keyword: str | None = None,
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        if page < 1:
            raise LmsValidationError("page must be >= 1.")
        if per_page < 1 or per_page > 100:
            raise LmsValidationError("per_page must be between 1 and 100.")
        params: dict[str, Any] = {"page": page, "per_page": per_page}
        cleaned_keyword = (keyword or "").strip()
        if cleaned_keyword:
            params["keyword"] = cleaned_keyword
        inertia_page = await self.get_inertia(path, params=params)
        props = inertia_page.get("props") or {}
        transaksi = props.get("transaksiKeuangan")
        if not isinstance(transaksi, dict):
            transaksi = {}
        return props, {
            "query_params": props.get("queryParams"),
            "data": transaksi.get("data") or [],
            "meta": transaksi.get("meta"),
            "links": transaksi.get("links"),
        }

    async def get_bills(
        self,
        *,
        page: int = 1,
        per_page: int = 30,
        keyword: str | None = None,
    ) -> dict[str, Any]:
        """Fetch paginated student tuition bills from /akademik/tagihan."""
        _, payload = await self._get_paginated_keuangan(
            "/akademik/tagihan",
            page=page,
            per_page=per_page,
            keyword=keyword,
        )
        return payload

    async def get_bill_detail(self, tagihan_id: int | str) -> dict[str, Any]:
        """Fetch a single tuition bill and its linked payments."""
        safe_id = _validate_safe_segment(tagihan_id, "tagihan_id")
        page = await self.get_inertia(f"/akademik/tagihan/{safe_id}")
        props = page.get("props") or {}
        payments: Any = []
        try:
            raw_payments = await self.get_json(
                f"/sik/transaksi/pembayaran/{safe_id}/floating_data"
            )
            payments = raw_payments if isinstance(raw_payments, list) else []
        except SessionExpiredError:
            raise
        except LmsError:
            payments = []
        return {
            "transaksi_keuangan": props.get("transaksiKeuangan"),
            "pembayaran": payments,
        }

    async def get_payment_history(
        self,
        *,
        page: int = 1,
        per_page: int = 30,
        keyword: str | None = None,
    ) -> dict[str, Any]:
        """Fetch paginated student payment history from /akademik/riwayat_pembayaran."""
        props, payload = await self._get_paginated_keuangan(
            "/akademik/riwayat_pembayaran",
            page=page,
            per_page=per_page,
            keyword=keyword,
        )
        return {"hari_ini": props.get("hariIni"), **payload}

    async def get_payment_detail(self, payment_id: int | str) -> dict[str, Any]:
        """Fetch detailed receipt and allocations for a single payment transaction."""
        safe_id = _validate_safe_segment(payment_id, "payment_id")
        page = await self.get_inertia(f"/akademik/riwayat_pembayaran/{safe_id}")
        props = page.get("props") or {}
        return {
            "transaksi_keuangan": props.get("transaksiKeuangan"),
            "detail": props.get("detail") or [],
            "deposit": props.get("deposit") or [],
            "pay_deposit": props.get("payDeposit"),
        }

    async def get_exam_card_options(self) -> dict[str, Any]:
        """Fetch exam card eligibility and available academic periods."""
        page = await self.get_inertia("/akademik/kartu_ujian")
        props = page.get("props") or {}
        return {
            "periode_akademik": props.get("periodeAkademik") or [],
            "is_banned": bool(props.get("isBanned")),
            "prodi_id": props.get("prodiId"),
            "mahasiswa_id": props.get("mahasiswaId"),
        }

    async def get_profile(self) -> dict[str, Any]:
        """Fetch full student biodata from /profile/profile_mahasiswa."""
        page = await self.get_inertia("/profile/profile_mahasiswa")
        props = page.get("props") or {}
        return {
            "mahasiswa": props.get("mahasiswa"),
            "link_back": props.get("linkBack"),
        }

    async def get_research(self) -> dict[str, Any]:
        """Fetch student research / thesis records from /akademik/penelitian."""
        page = await self.get_inertia("/akademik/penelitian")
        props = page.get("props") or {}
        return {
            "penelitian": props.get("penelitian") or [],
        }

    async def update_profile_section(
        self, section: str, updates: dict[str, Any]
    ) -> dict[str, Any]:
        """Partially update a student profile section by merging with current SIAKAD values."""
        section_key = section.strip().lower()
        spec = _PROFILE_SECTION_SPECS.get(section_key)
        if spec is None:
            allowed = ", ".join(sorted(_PROFILE_SECTION_SPECS))
            raise LmsValidationError(
                f"Unknown profile section {section!r}. Allowed: {allowed}"
            )
        if not updates:
            raise LmsValidationError("updates cannot be empty.")

        normalized_updates: dict[str, Any] = {}
        allowed_fields = set(spec.fields)
        for raw_key, value in updates.items():
            canonical = spec.aliases.get(raw_key, raw_key)
            if canonical not in allowed_fields:
                raise LmsValidationError(
                    f"Unsupported field {raw_key!r} for section {section_key!r}. "
                    f"Allowed fields: {', '.join(spec.fields)}"
                )
            normalized_updates[canonical] = "" if value is None else value

        page = await self.get_inertia("/profile/profile_mahasiswa")
        props = page.get("props") or {}
        mahasiswa = props.get("mahasiswa") or {}
        raw_section = mahasiswa.get(spec.profile_key)
        section_data = raw_section if isinstance(raw_section, dict) else {}

        payload: dict[str, Any] = dict(spec.static_fields)
        record_id = section_data.get("id")
        if record_id is None:
            record_id = mahasiswa.get("id")
        payload["id"] = "" if record_id is None else record_id

        for field in spec.fields:
            if field in normalized_updates:
                payload[field] = normalized_updates[field]
            else:
                source_key = spec.extract_map.get(field, field)
                existing_val = section_data.get(source_key)
                payload[field] = "" if existing_val is None else existing_val

        if section_key == "informasi_umum" and "agama_id" in normalized_updates and "agama" not in normalized_updates:
            agamas = props.get("agamas")
            if isinstance(agamas, list):
                for item in agamas:
                    if isinstance(item, dict) and str(item.get("id")) == str(payload["agama_id"]):
                        if item.get("agama") is not None:
                            payload["agama"] = item["agama"]
                        break

        result = await self.request_inertia(spec.method, spec.endpoint, json_body=payload)
        return {
            "section": section_key,
            "method": spec.method,
            "endpoint": spec.endpoint,
            "updated_fields": sorted(normalized_updates),
            **result,
        }

    async def upload_profile_photo(
        self,
        file_path: str | None = None,
        *,
        file_base64: str | None = None,
        file_name: str | None = None,
    ) -> dict[str, Any]:
        """Upload a student profile photo to POST /profile/upload_foto."""
        with _open_upload_stream(
            file_path=file_path,
            file_base64=file_base64,
            file_name=file_name,
            allowed_extensions=ALLOWED_IMAGE_EXTENSIONS,
            max_bytes=DEFAULT_MAX_PHOTO_BYTES,
            allowed_upload_dir=self.allowed_upload_dir,
        ) as (upload_name, handle):
            profile = await self.get_profile()
            mahasiswa = profile.get("mahasiswa") or {}
            mahasiswa_id = mahasiswa.get("id")
            if mahasiswa_id is None:
                raise LmsValidationError("Unable to resolve mahasiswa.id from SIAKAD profile.")
            return await self.post_inertia(
                "/profile/upload_foto",
                data={"id": str(mahasiswa_id)},
                files={"foto_mahasiswa": (upload_name, handle)},
            )

    async def get_edom_detail(self, kelas_id: int | str) -> dict[str, Any]:
        """Fetch EDOM questionnaire questions, scale options, and special questions for a class."""
        safe_kelas = _validate_safe_segment(kelas_id, "kelas_id")
        page = await self.get_inertia(f"/akademik/edom/{safe_kelas}")
        props = page.get("props") or {}
        return {
            "component": page.get("component"),
            "kelas_id": kelas_id,
            "kelas": props.get("kelas"),
            "edom": props.get("edom") or [],
            "skala": props.get("skala") or [],
            "pertanyaan_khusus": props.get("pertanyaanKhusus") or [],
        }

    async def submit_edom(
        self,
        *,
        kelas_id: int,
        answers: Sequence[EdomAnswerItem | dict[str, Any]],
        saran: str,
        special_answers: Sequence[EdomSpecialAnswerItem | dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Submit EDOM lecturer evaluation responses to POST /akademik/edom."""
        cleaned_saran = saran.strip()
        if not cleaned_saran:
            raise LmsValidationError("saran cannot be empty.")

        detail = await self.get_edom_detail(kelas_id)
        questions = detail["edom"]
        scales = detail["skala"]
        special_questions = detail["pertanyaan_khusus"]

        scale_by_id = {
            int(item["id"]): item
            for item in scales
            if isinstance(item, dict) and item.get("id") is not None
        }
        parsed_answers = [
            item if isinstance(item, EdomAnswerItem) else EdomAnswerItem.model_validate(item)
            for item in answers
        ]

        tanggapan: dict[str, dict[str, Any]] = {}
        for ans in parsed_answers:
            if ans.question_index < 0 or ans.question_index >= len(questions):
                raise LmsValidationError(
                    f"question_index {ans.question_index} out of range (0..{max(0, len(questions) - 1)})."
                )
            scale = scale_by_id.get(ans.skala_id)
            if scale is None:
                raise LmsValidationError(f"Unknown skala_id: {ans.skala_id}")
            q = questions[ans.question_index]
            tanggapan[str(ans.question_index)] = {
                "pertanyaan": q.get("pertanyaan"),
                "indikator": q.get("indikator"),
                "keterangan": scale.get("keterangan"),
                "skalaId": scale.get("id"),
                "skalaNilai": scale.get("nilai"),
            }

        if len(tanggapan) != len(questions):
            raise LmsValidationError(
                f"Expected answers for all {len(questions)} EDOM questions, got {len(tanggapan)}."
            )

        parsed_special = [
            item if isinstance(item, EdomSpecialAnswerItem) else EdomSpecialAnswerItem.model_validate(item)
            for item in (special_answers or [])
        ]
        if special_questions and len(parsed_special) < len(special_questions):
            raise LmsValidationError(
                f"Expected {len(special_questions)} special_answers for pertanyaan_khusus."
            )

        return await self.post_inertia(
            "/akademik/edom",
            json_body={
                "kelas_id": str(kelas_id),
                "tanggapan": tanggapan,
                "saran": cleaned_saran,
                "pertanyaanKhusus": [item.model_dump() for item in parsed_special],
            },
        )

    async def prepare_krs_submission(
        self,
        mata_kuliah: Sequence[KrsCourseItem | dict[str, Any]],
    ) -> dict[str, Any]:
        """Validate selected KRS courses against active perwalian rules and max SKS."""
        if not mata_kuliah:
            raise LmsValidationError("At least one course must be selected for KRS.")
        parsed = [
            item if isinstance(item, KrsCourseItem) else KrsCourseItem.model_validate(item)
            for item in mata_kuliah
        ]

        plan = await self.get_krs_plan()
        valid = plan.get("valid") or {}
        if not valid.get("status"):
            raise LmsValidationError(
                str(valid.get("message") or "KRS registration period is currently closed.")
            )
        perwalian = plan.get("perwalian")
        if (
            isinstance(perwalian, dict)
            and perwalian.get("status") != "ditolak"
            and perwalian.get("ajukan_ulang") == 0
        ):
            raise LmsValidationError(
                f"KRS already submitted with status {perwalian.get('status')!r} and cannot be resubmitted."
            )

        mahasiswa = plan.get("mahasiswa") or {}
        mahasiswa_id = mahasiswa.get("id")
        if mahasiswa_id is None:
            raise LmsValidationError("Unable to resolve mahasiswa.id from SIAKAD KRS plan.")

        catalog_sks: dict[int, tuple[str, int]] = {}
        for group in plan.get("mata_kuliah") or []:
            if not isinstance(group, dict):
                continue
            for mk in group.get("mata_kuliah") or []:
                if isinstance(mk, dict) and mk.get("mata_kuliah_id") is not None:
                    catalog_sks[int(mk["mata_kuliah_id"])] = (
                        str(mk.get("nama_mata_kuliah") or ""),
                        int(mk.get("sks") or 0),
                    )

        total_sks = 0
        resolved_courses: list[dict[str, Any]] = []
        for item in parsed:
            if catalog_sks and item.mata_kuliah_id not in catalog_sks:
                raise LmsValidationError(
                    f"mata_kuliah_id {item.mata_kuliah_id} is not in the available KRS catalog."
                )
            name, sks = catalog_sks.get(item.mata_kuliah_id, ("", 0))
            total_sks += sks
            resolved_courses.append(
                {
                    "mata_kuliah_id": item.mata_kuliah_id,
                    "semester": item.semester,
                    "nama_mata_kuliah": name,
                    "sks": sks,
                }
            )

        max_sks = int(plan.get("maksimal_sks_perwalian") or 24)
        if total_sks > max_sks:
            raise LmsValidationError(
                f"Selected total {total_sks} SKS exceeds maksimal_sks_perwalian ({max_sks} SKS)."
            )

        return {
            "mahasiswa_id": mahasiswa_id,
            "total_sks": total_sks,
            "maksimal_sks": max_sks,
            "mata_kuliah": [item.model_dump() for item in parsed],
            "resolved_courses": resolved_courses,
        }

    async def submit_krs(
        self,
        *,
        mata_kuliah: Sequence[KrsCourseItem | dict[str, Any]],
        keterangan: str = "",
    ) -> dict[str, Any]:
        """Submit KRS course contract to POST /akademik/kartu_rencana_studi."""
        prepared = await self.prepare_krs_submission(mata_kuliah)
        return await self.post_inertia(
            "/akademik/kartu_rencana_studi",
            json_body={
                "mahasiswa_id": prepared["mahasiswa_id"],
                "mata_kuliah": prepared["mata_kuliah"],
                "keterangan": keterangan.strip(),
            },
        )

    async def get_research_form(self) -> dict[str, Any]:
        """Fetch research proposal submission form status and available categories."""
        page = await self.get_inertia("/akademik/penelitian/pengajuan")
        props = page.get("props") or {}
        if page.get("component") == "HomeGate/Index" or page.get("url") == "/gate":
            return {
                "open": False,
                "message": "Research proposal submission is currently closed or unavailable.",
            }
        return {
            "open": True,
            "component": page.get("component"),
            "kategori": props.get("kategori"),
            "pengaturan": props.get("pengaturan"),
        }

    async def submit_research(
        self,
        *,
        judul_penelitian: str,
        kategori: str,
        file_path: str | None = None,
        file_base64: str | None = None,
        file_name: str | None = None,
    ) -> dict[str, Any]:
        """Submit a research / thesis proposal PDF to POST /akademik/penelitian/pengajuan."""
        cleaned_title = judul_penelitian.strip()
        cleaned_category = kategori.strip()
        if not cleaned_title or not cleaned_category:
            raise LmsValidationError("judul_penelitian and kategori are required.")
        with _open_upload_stream(
            file_path=file_path,
            file_base64=file_base64,
            file_name=file_name,
            allowed_extensions=ALLOWED_RESEARCH_EXTENSIONS,
            max_bytes=DEFAULT_MAX_RESEARCH_BYTES,
            allowed_upload_dir=self.allowed_upload_dir,
        ) as (upload_name, handle):
            return await self.post_inertia(
                "/akademik/penelitian/pengajuan",
                data={
                    "judul_penelitian": cleaned_title,
                    "kategori": cleaned_category,
                },
                files={"proposal": (upload_name, handle)},
            )

    async def get_exam_card(
        self, *, periode_akademik_id: int, jenis_kartu: str
    ) -> dict[str, Any]:
        """Generate UTS/UAS exam card preview data via POST /akademik/kartu_ujian/cetak_kartu_ujian."""
        normalized_jenis = jenis_kartu.strip().upper()
        if normalized_jenis not in {"UTS", "UAS"}:
            raise LmsValidationError("jenis_kartu must be 'UTS' or 'UAS'.")
        options = await self.get_exam_card_options()
        if options["is_banned"]:
            raise LmsValidationError(
                "Student is currently restricted from printing exam cards (isBanned=True); contact PUSLIA."
            )
        result = await self.post_inertia(
            "/akademik/kartu_ujian/cetak_kartu_ujian",
            json_body={
                "is_all": False,
                "periode_akademik_id": str(periode_akademik_id),
                "jenis_kartu": normalized_jenis,
                "prodi_id": options.get("prodi_id"),
                "mahasiswa_id": options.get("mahasiswa_id"),
            },
            include_props=True,
        )
        props = result.pop("props", {})
        return {
            **result,
            "periode_akademik_id": periode_akademik_id,
            "jenis_kartu": normalized_jenis,
            "data": props.get("data"),
            "pengaturan": props.get("pengaturan"),
        }

    async def _build_dhs_request_body(
        self, semesters: Sequence[int] | None = None
    ) -> dict[str, Any]:
        grades = await self.get_grades()
        khs = grades.get("khs") or {}
        nim = khs.get("nim") or grades.get("nim")
        khs_rows = khs.get("khs") or []
        if not nim or not isinstance(khs_rows, list) or not khs_rows:
            raise LmsValidationError("Unable to resolve nim and semester KHS entries from SIAKAD.")

        wanted = {int(s) for s in semesters} if semesters else None
        selected = [
            {
                "semester": row["semester"],
                "tahun_akademik": row["tahun_akademik"],
            }
            for row in khs_rows
            if isinstance(row, dict)
            and row.get("semester") is not None
            and row.get("tahun_akademik") is not None
            and (wanted is None or int(row["semester"]) in wanted)
        ]
        if not selected:
            raise LmsValidationError("No matching semesters found in KHS data.")

        return {
            "nim": nim,
            "semester": selected,
            "from_mhs": True,
        }

    async def fetch_dhs_bytes(
        self,
        *,
        semesters: Sequence[int] | None = None,
        target_filename: str | None = None,
    ) -> tuple[bytes, str, str]:
        """Fetch Daftar Hasil Studi (DHS) payload bytes without writing to disk."""
        body = await self._build_dhs_request_body(semesters)
        return await self.post_download_bytes(
            "/admin/laporan/khs/download_dhs",
            json_body=body,
            allow_html=True,
            target_filename=target_filename,
            fallback_filename="DHS.pdf",
        )

    async def download_dhs(
        self,
        *,
        semesters: Sequence[int] | None = None,
        filename: str | None = None,
        overwrite: bool = False,
        cache_max_files: int | None = None,
        cache_max_bytes: int | None = None,
    ) -> dict[str, Any]:
        """Download Daftar Hasil Studi (DHS) report via POST /admin/laporan/khs/download_dhs."""
        body = await self._build_dhs_request_body(semesters)
        return await self.post_download(
            "/admin/laporan/khs/download_dhs",
            json_body=body,
            target_filename=filename,
            allow_html=True,
            overwrite=overwrite,
            cache_max_files=cache_max_files,
            cache_max_bytes=cache_max_bytes,
        )

    async def get_payment_form(self, tagihan_id: int | str) -> dict[str, Any]:
        """Fetch payment submission form metadata (banks, payment methods, open bills, deposit)."""
        safe_id = _validate_safe_segment(tagihan_id, "tagihan_id")
        page = await self.get_inertia(f"/akademik/tagihan/bayar/{safe_id}")
        props = page.get("props") or {}
        return {
            "component": page.get("component"),
            "bank": props.get("bank") or [],
            "metode_pembayaran": props.get("metodePembayaran") or [],
            "mahasiswa": props.get("mahasiswa"),
            "transaksi_keuangan": props.get("transaksiKeuangan") or [],
            "deposit": props.get("deposit"),
        }

    async def prepare_payment(
        self,
        *,
        tagihan_payments: Sequence[PaymentAllocationItem | dict[str, Any]],
        metode_pembayaran_id: int,
        tanggal_bayar: str,
        file_path: str | None = None,
        file_base64: str | None = None,
        file_name: str | None = None,
        total_bayar: int | None = None,
        deposit_amount: int = 0,
        bank_id: int | None = None,
        no_ref: str = "",
    ) -> dict[str, Any]:
        """Validate payment allocations, proof file, and balances prior to submission."""
        if not tagihan_payments:
            raise LmsValidationError("At least one tagihan payment allocation is required.")
        cleaned_date = tanggal_bayar.strip()
        if not cleaned_date:
            raise LmsValidationError("tanggal_bayar (YYYY-MM-DD) is required.")
        if deposit_amount < 0:
            raise LmsValidationError("deposit_amount cannot be negative.")

        parsed_allocs = [
            item
            if isinstance(item, PaymentAllocationItem)
            else PaymentAllocationItem.model_validate(item)
            for item in tagihan_payments
        ]
        # Validate upload source early before hitting SIAKAD payment form.
        with _open_upload_stream(
            file_path=file_path,
            file_base64=file_base64,
            file_name=file_name,
            allowed_extensions=ALLOWED_PAYMENT_PROOF_EXTENSIONS,
            max_bytes=DEFAULT_MAX_PAYMENT_PROOF_BYTES,
            allowed_upload_dir=self.allowed_upload_dir,
        ) as (proof_filename, _stream):
            pass

        form = await self.get_payment_form(parsed_allocs[0].tagihan_id)
        mahasiswa = form.get("mahasiswa") or {}
        mahasiswa_id = mahasiswa.get("id")
        if mahasiswa_id is None:
            raise LmsValidationError("Unable to resolve mahasiswa.id from payment form.")

        deposit_obj = form.get("deposit")
        available_deposit = (
            int(float(deposit_obj.get("nominal_deposit") or 0))
            if isinstance(deposit_obj, dict)
            else 0
        )
        if deposit_amount > available_deposit:
            raise LmsValidationError(
                f"deposit_amount ({deposit_amount}) exceeds available deposit ({available_deposit})."
            )

        bill_rows = {
            int(row["id"]): row
            for row in (form.get("transaksi_keuangan") or [])
            if isinstance(row, dict) and row.get("id") is not None
        }
        periode_id: Any = ""
        total_tagihan = 0
        for alloc in parsed_allocs:
            row = bill_rows.get(alloc.tagihan_id)
            if row is not None:
                remaining = int(float(row.get("nominal") or 0))
                if alloc.nominal > remaining:
                    raise LmsValidationError(
                        f"Allocation ({alloc.nominal}) exceeds remaining balance ({remaining}) for tagihan_id {alloc.tagihan_id}."
                    )
                if not periode_id and row.get("periode_akademik_id") is not None:
                    periode_id = row["periode_akademik_id"]
            total_tagihan += alloc.nominal

        required_cash = max(0, total_tagihan - deposit_amount)
        resolved_total_bayar = required_cash if total_bayar is None else total_bayar
        if resolved_total_bayar < required_cash:
            raise LmsValidationError(
                f"total_bayar ({resolved_total_bayar}) must be >= total_tagihan - deposit_amount ({required_cash})."
            )
        total_saldo = max(0, resolved_total_bayar - required_cash)

        return {
            "mahasiswa_id": mahasiswa_id,
            "periode_akademik_id": periode_id,
            "tanggal_bayar": cleaned_date,
            "metode_pembayaran_id": metode_pembayaran_id,
            "bank_id": "" if bank_id is None else bank_id,
            "allocations": [item.model_dump() for item in parsed_allocs],
            "total_tagihan": total_tagihan,
            "total_bayar": resolved_total_bayar,
            "total_bayar_deposit": deposit_amount,
            "total_deposit": available_deposit,
            "total_saldo": total_saldo,
            "no_ref": no_ref.strip(),
            "proof_filename": proof_filename,
        }

    async def submit_payment(
        self,
        *,
        tagihan_payments: Sequence[PaymentAllocationItem | dict[str, Any]],
        metode_pembayaran_id: int,
        tanggal_bayar: str,
        file_path: str | None = None,
        file_base64: str | None = None,
        file_name: str | None = None,
        total_bayar: int | None = None,
        deposit_amount: int = 0,
        bank_id: int | None = None,
        no_ref: str = "",
    ) -> dict[str, Any]:
        """Submit payment confirmation and proof to POST /akademik/tagihan/bayar."""
        prepared = await self.prepare_payment(
            tagihan_payments=tagihan_payments,
            metode_pembayaran_id=metode_pembayaran_id,
            tanggal_bayar=tanggal_bayar,
            file_path=file_path,
            file_base64=file_base64,
            file_name=file_name,
            total_bayar=total_bayar,
            deposit_amount=deposit_amount,
            bank_id=bank_id,
            no_ref=no_ref,
        )
        fields: dict[str, Any] = {
            "mahasiswa_id": str(prepared["mahasiswa_id"]),
            "penerima": "mahasiswa",
            "periode_akademik_id": str(prepared["periode_akademik_id"]),
            "tanggal_bayar": prepared["tanggal_bayar"],
            "metode_pembayaran_id": str(prepared["metode_pembayaran_id"]),
            "bank_id": str(prepared["bank_id"]),
            "total_tagihan": str(prepared["total_tagihan"]),
            "total_bayar": str(prepared["total_bayar"]),
            "total_saldo": str(prepared["total_saldo"]),
            "total_bayar_deposit": str(prepared["total_bayar_deposit"]),
            "total_deposit": str(prepared["total_deposit"]),
            "no_ref": prepared["no_ref"],
            "id_tagihan[]": [str(alloc["tagihan_id"]) for alloc in prepared["allocations"]],
            "nominal_pembayaran[]": [str(alloc["nominal"]) for alloc in prepared["allocations"]],
        }

        with _open_upload_stream(
            file_path=file_path,
            file_base64=file_base64,
            file_name=file_name,
            allowed_extensions=ALLOWED_PAYMENT_PROOF_EXTENSIONS,
            max_bytes=DEFAULT_MAX_PAYMENT_PROOF_BYTES,
            allowed_upload_dir=self.allowed_upload_dir,
        ) as (upload_name, handle):
            return await self.post_inertia(
                "/akademik/tagihan/bayar",
                data=fields,
                files={"file_bukti": (upload_name, handle)},
            )

    async def cancel_payment(self, payment_id: int | str) -> dict[str, Any]:
        """Cancel an unconfirmed payment via DELETE /akademik/riwayat_pembayaran/{id}."""
        safe_id = _validate_safe_segment(payment_id, "payment_id")
        return await self.delete_inertia(f"/akademik/riwayat_pembayaran/{safe_id}")
