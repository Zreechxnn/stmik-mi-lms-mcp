"""Async HTTP client for STMIK-MI LMS (Laravel + Sanctum + Inertia.js)."""

from __future__ import annotations

import asyncio
import html
import json
import re
from collections.abc import Sequence
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urljoin, urlparse

import httpx
from pydantic import BaseModel, Field

from .config import (
    ALLOWED_ASSIGNMENT_EXTENSIONS,
    ALLOWED_EXAM_EXTENSIONS,
    DEFAULT_MAX_ASSIGNMENT_BYTES,
    DEFAULT_MAX_EXAM_BYTES,
    DEFAULT_MAX_QUIZ_BYTES,
    Settings,
    is_allowed_stmik_url,
    validate_upload_file,
)
from .session_store import SessionData, SessionStore

_DATA_PAGE_RE = re.compile(r'data-page="([^"]+)"')
_FILENAME_STAR_RE = re.compile(r"filename\*\s*=\s*UTF-8''([^;]+)", re.IGNORECASE)
_FILENAME_PLAIN_RE = re.compile(r'filename\s*=\s*"?([^";]+)"?', re.IGNORECASE)
_INVALID_WIN_CHARS_RE = re.compile(r'[<>:"/\\|?*\x00-\x1f]')
_EXAM_BATCH_CHUNK_SIZE = 5
_EXAM_CHUNK_PAUSE_SECONDS = 0.05
_RATE_LIMIT_MAX_RETRIES = 2
_RATE_LIMIT_MAX_WAIT_SECONDS = 3.0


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


class ExamOptionAnswer(BaseModel):
    """Single multiple-choice answer entry for batch CBT Virtual Room saving."""

    id_soal: int | str = Field(description="Question ID (id_soal) from lms_enter_exam_room.")
    id_option: int | str = Field(description="Selected option ID (option_id) from lms_enter_exam_room.")
    saved_id: int | str | None = Field(
        default=None,
        description="Optional existing saved_id from lms_enter_exam_room when updating an answer.",
    )


class LmsClient:
    """HTTP client encapsulating Laravel Sanctum CSRF, Inertia JSON, and auto-reauth."""

    def __init__(self, settings: Settings, store: SessionStore) -> None:
        self.settings = settings
        self.store = store
        self._session: SessionData = store.load()
        self._http: httpx.AsyncClient | None = None
        # Lock order invariant: _mutation_lock -> _auth_lock (never reverse).
        self._auth_lock = asyncio.Lock()
        self._mutation_lock = asyncio.Lock()
        self._auth_generation = 0

    def _cookie_domain(self) -> str:
        return urlparse(self.settings.base_url).hostname or "lms.stmik-mi.ac.id"

    def _ensure_http(self) -> httpx.AsyncClient:
        if self._http is None:
            self._http = httpx.AsyncClient(
                timeout=self.settings.request_timeout_seconds,
                follow_redirects=False,
                headers={"User-Agent": "stmik-mi-lms-mcp/0.1.0"},
            )
            domain = self._cookie_domain()
            for name, value in self._session.cookies.items():
                self._http.cookies.set(name, value, domain=domain, path="/")
        return self._http

    def reload_session_from_store(self) -> None:
        """Refresh in-memory cookies after external login (e.g., Firefox SSO)."""
        self._session = self.store.load()
        self._auth_generation += 1
        if self._http is not None:
            self._http.cookies.clear()
            domain = self._cookie_domain()
            for name, value in self._session.cookies.items():
                self._http.cookies.set(name, value, domain=domain, path="/")

    async def aclose(self) -> None:
        """Close the underlying HTTP connection pool."""
        if self._http is not None:
            await self._http.aclose()
            self._http = None

    def _persist_cookies(self, http: httpx.AsyncClient) -> None:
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
        self.store.save(self._session)

    def _xsrf_header(self, http: httpx.AsyncClient) -> dict[str, str]:
        raw = http.cookies.get("XSRF-TOKEN", domain=self._cookie_domain()) or (
            self._session.cookies.get("XSRF-TOKEN")
        )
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
            else urljoin(f"{self.settings.base_url}/", url_or_path.lstrip("/"))
        )
        if not is_allowed_stmik_url(resolved):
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
        http = self._ensure_http()
        current_method = method.upper()
        current_url = self._resolve_lms_url(url_or_path)
        current_params = params
        current_json = json_body
        current_data = data
        current_files = files

        for _ in range(6):
            req_headers = dict(headers or {})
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
                raise LmsHttpError(f"Network error contacting LMS: {exc}") from exc

            self._persist_cookies(http)

            if response.status_code in {301, 302, 303, 307, 308}:
                location = response.headers.get("location")
                if not location:
                    return response
                next_url = self._resolve_lms_url(urljoin(current_url, location))
                if _is_login_url(next_url) and not allow_login_redirect:
                    raise SessionExpiredError(
                        "LMS session expired or unauthenticated. Use lms_login_google or lms_login_credentials."
                    )
                if response.status_code in {301, 302, 303} and current_method != "GET":
                    current_method = "GET"
                    current_params = None
                    current_json = None
                    current_data = None
                    current_files = None
                current_url = next_url
                continue

            if response.status_code == 409:
                inertia_loc = response.headers.get("x-inertia-location")
                if inertia_loc:
                    next_url = self._resolve_lms_url(urljoin(current_url, inertia_loc))
                    if _is_login_url(next_url) and not allow_login_redirect:
                        raise SessionExpiredError(
                            "LMS session expired. Use lms_login_google or lms_login_credentials."
                        )
                return response

            if response.status_code in {401, 419}:
                raise SessionExpiredError(
                    f"LMS rejected request with HTTP {response.status_code} (session/CSRF expired)."
                )

            return response

        raise LmsHttpError("Too many redirects while contacting LMS.")

    def _parse_inertia_response(self, response: httpx.Response) -> dict[str, Any]:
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
            self.store.save(self._session)

        return page

    async def _refresh_inertia_version(self) -> None:
        response = await self._send_same_origin("GET", "/gate")
        self._parse_inertia_response(response)

    async def _with_reauth(self, operation: Any) -> Any:
        gen_before = self._auth_generation
        try:
            return await operation()
        except SessionExpiredError:
            if not (self.settings.email and self.settings.password):
                raise
            async with self._auth_lock:
                if self._auth_generation == gen_before:
                    await self._login_with_credentials_unlocked(
                        self.settings.email, self.settings.password
                    )
            return await operation()

    async def _login_with_credentials_unlocked(
        self, email: str, password: str, remember: bool = True
    ) -> dict[str, Any]:
        if not email or not password:
            raise LmsAuthError("Email and password are required for credential login.")

        await self._send_same_origin("GET", "/sanctum/csrf-cookie", allow_login_redirect=True)
        login_page_resp = await self._send_same_origin(
            "GET", "/login", allow_login_redirect=True
        )
        self._parse_inertia_response(login_page_resp)

        resp = await self._send_same_origin(
            "POST",
            "/login",
            headers=self._inertia_headers(),
            json_body={"email": email, "password": password, "remember": remember},
            allow_login_redirect=True,
        )
        page = self._parse_inertia_response(resp)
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
        """Log out from LMS and clear local session storage."""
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
                self._auth_generation += 1
                self.store.clear()
                if self._http is not None:
                    self._http.cookies.clear()
        return {"logged_out": True}

    async def get_inertia(self, path: str) -> dict[str, Any]:
        """Fetch an authenticated Inertia route and return its parsed page JSON."""

        async def _run() -> dict[str, Any]:
            resp = await self._send_same_origin("GET", path, headers=self._inertia_headers())
            if resp.status_code == 409:
                await self._refresh_inertia_version()
                resp = await self._send_same_origin("GET", path, headers=self._inertia_headers())
            if resp.status_code >= 400:
                raise LmsHttpError(f"GET {path} failed with HTTP {resp.status_code}")
            page = self._parse_inertia_response(resp)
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

    async def post_inertia(
        self,
        path: str,
        *,
        json_body: dict[str, Any] | None = None,
        data: dict[str, Any] | None = None,
        files: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Submit an Inertia POST form/payload and validate flash/errors."""

        async def _send_with_rate_limit_retry() -> httpx.Response:
            for attempt in range(_RATE_LIMIT_MAX_RETRIES + 1):
                _rewind_upload_files(files)
                resp = await self._send_same_origin(
                    "POST",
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
                raise LmsHttpError(f"POST {path} failed with HTTP {resp.status_code}")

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

            page = self._parse_inertia_response(resp)
            props = page.get("props") or {}
            errors = props.get("errors") or {}
            if errors:
                raise LmsValidationError(_flatten_validation_errors(errors))
            return {
                "component": page.get("component"),
                "flash": props.get("flash") or {},
                "url": page.get("url"),
            }

        async with self._mutation_lock:
            return await self._with_reauth(_run)

    async def download_file(
        self, url_or_path: str, *, target_filename: str | None = None
    ) -> dict[str, Any]:
        """Download a file from an allowed LMS/SIAKAD endpoint into download_dir."""

        async def _run() -> dict[str, Any]:
            resp = await self._send_same_origin("GET", url_or_path)
            if resp.status_code >= 400:
                raise LmsHttpError(
                    f"Download from {url_or_path} failed with HTTP {resp.status_code}"
                )
            content_type = resp.headers.get("content-type", "").lower()
            if "text/html" in content_type:
                raise LmsHttpError(
                    "Server returned HTML instead of a downloadable file (session may lack access)."
                )

            filename = (
                _sanitize_filename(target_filename)
                if target_filename
                else _extract_filename_from_response(resp, str(resp.url))
            )
            dest_dir = self.settings.download_dir.resolve()
            dest_dir.mkdir(parents=True, exist_ok=True)
            dest_path = (dest_dir / filename).resolve()
            if not dest_path.is_relative_to(dest_dir):
                raise LmsValidationError("Invalid download destination path.")

            if dest_path.exists():
                stem, suffix = dest_path.stem, dest_path.suffix
                counter = 1
                while dest_path.exists():
                    dest_path = (dest_dir / f"{stem}_{counter}{suffix}").resolve()
                    counter += 1

            dest_path.write_bytes(resp.content)
            return {
                "saved_path": str(dest_path),
                "filename": dest_path.name,
                "bytes": len(resp.content),
                "content_type": content_type,
            }

        return await self._with_reauth(_run)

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
        if not cleaned_link and not file_path:
            raise LmsValidationError(
                "Provide at least one of file_path (.pdf) or jawaban_link."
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
        if file_path:
            validated = validate_upload_file(
                file_path,
                allowed_extensions=ALLOWED_EXAM_EXTENSIONS,
                max_bytes=DEFAULT_MAX_EXAM_BYTES,
            )
            with validated.open("rb") as handle:
                return await self.post_inertia(
                    "/ujian/upload_jawaban_ujian",
                    data=base_fields,
                    files={"jawaban_file": (validated.name, handle)},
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
                # Propagate authentication failures immediately instead of repeating requests per item.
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
            if not file_path:
                raise LmsValidationError("file_path is required when jenis_tugas is 'upload'.")
            validated = validate_upload_file(
                file_path,
                allowed_extensions=ALLOWED_ASSIGNMENT_EXTENSIONS,
                max_bytes=DEFAULT_MAX_ASSIGNMENT_BYTES,
            )
            with validated.open("rb") as handle:
                return await self.post_inertia(
                    "/assignment_tugas",
                    data={**base_fields, "link_tugas": ""},
                    files={"file_tugas": (validated.name, handle)},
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
    ) -> dict[str, Any]:
        """Submit a quiz answer via link or file upload to /assignment_kuis."""
        if bool(submitted_link and submitted_link.strip()) == bool(file_path):
            raise LmsValidationError(
                "Provide exactly one of submitted_link or file_path when submitting a quiz."
            )
        if file_path:
            validated = validate_upload_file(
                file_path,
                allowed_extensions=None,
                max_bytes=DEFAULT_MAX_QUIZ_BYTES,
            )
            with validated.open("rb") as handle:
                return await self.post_inertia(
                    "/assignment_kuis",
                    data={
                        "kelas_id": str(kelas_id),
                        "sesi_id": str(sesi_id),
                        "kuis_id": str(kuis_id),
                        "submitted_link": "",
                    },
                    files={"submitted_file": (validated.name, handle)},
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
                page = self._parse_inertia_response(resp)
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
