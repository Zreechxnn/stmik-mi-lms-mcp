"""Async Google Drive REST API v3 storage client for remote HTTP downloads."""

from __future__ import annotations

import asyncio
import mimetypes
import re
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import urlparse

import httpx

from .config import (
    _DRIVE_FOLDER_ID_RE,
    DEFAULT_MAX_DRIVE_UPLOAD_BYTES,
    is_valid_https_url,
    parse_google_drive_token_json,
    sanitize_upload_filename,
)

_DRIVE_FILES_URL = "https://www.googleapis.com/drive/v3/files"
_DRIVE_UPLOAD_URL = "https://www.googleapis.com/upload/drive/v3/files"
_DRIVE_FOLDER_MIME = "application/vnd.google-apps.folder"
_FILE_FIELDS = "id,name,mimeType,size,webViewLink,webContentLink,permissions(id,type,role)"
_SAFE_FOLDER_SEGMENT_RE = re.compile(r"[^A-Za-z0-9._@-]")


class GoogleDriveError(RuntimeError):
    """Raised when Google Drive OAuth2 refresh or file upload operations fail."""


def _escape_drive_query_literal(value: str) -> str:
    return value.replace("\\", "\\\\").replace("'", "\\'")


def _parse_iso_expiry(raw: str | None) -> datetime | None:
    if not raw:
        return None
    cleaned = raw.strip()
    if not cleaned:
        return None
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(cleaned)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _resolve_mime_type(filename: str, content_type: str | None) -> str:
    raw = (content_type or "").split(";", 1)[0].strip().lower()
    if raw and raw != "application/octet-stream":
        return raw
    guessed, _ = mimetypes.guess_type(filename)
    return guessed or "application/octet-stream"


def _extract_drive_error_message(resp: httpx.Response) -> str:
    try:
        body = resp.json()
    except ValueError:
        return f"HTTP {resp.status_code}"
    if isinstance(body, dict):
        err = body.get("error")
        if isinstance(err, dict):
            msg = err.get("message")
            if msg:
                return f"HTTP {resp.status_code}: {str(msg)[:240]}"
        elif isinstance(err, str):
            desc = body.get("error_description")
            detail = f"{err}: {desc}" if desc else err
            return f"HTTP {resp.status_code}: {detail[:240]}"
    return f"HTTP {resp.status_code}"


def build_user_drive_folder_name(user_id: int | None, oauth_email: str | None) -> str:
    """Build a deterministic, query-safe per-user subfolder name inside GoogleDrive__FolderId."""
    if user_id is not None and user_id > 0:
        if oauth_email and oauth_email.strip():
            cleaned = _SAFE_FOLDER_SEGMENT_RE.sub("_", oauth_email.strip().lower()).strip(".")
            if cleaned:
                return f"u{user_id}_{cleaned[:80]}"
        return f"u{user_id}"
    return "u0_owner"


def _is_valid_drive_upload_location(url: str) -> bool:
    if not is_valid_https_url(url):
        return False
    host = (urlparse(url).hostname or "").lower()
    return host == "www.googleapis.com"


class GoogleDriveClient:
    """Minimal async Google Drive v3 client with automatic OAuth2 token refresh."""

    def __init__(
        self,
        *,
        token_json: str,
        root_folder_id: str,
        max_upload_bytes: int = DEFAULT_MAX_DRIVE_UPLOAD_BYTES,
    ) -> None:
        parsed = parse_google_drive_token_json(token_json)
        self._root_folder_id = root_folder_id.strip()
        self._max_upload_bytes = max_upload_bytes
        self._access_token: str | None = parsed["token"]
        self._refresh_token: str | None = parsed["refresh_token"]
        self._client_id: str | None = parsed["client_id"]
        self._client_secret: str | None = parsed["client_secret"]
        self._token_uri: str = parsed["token_uri"]
        self._expires_at: datetime | None = _parse_iso_expiry(parsed["expiry"])

        self._http: httpx.AsyncClient | None = None
        self._token_lock = asyncio.Lock()
        self._folder_cache: dict[str, str] = {}
        self._folder_locks: dict[str, asyncio.Lock] = {}

    def _client(self) -> httpx.AsyncClient:
        if self._http is None or self._http.is_closed:
            self._http = httpx.AsyncClient(
                timeout=httpx.Timeout(60.0, connect=10.0),
                follow_redirects=False,
            )
        return self._http

    async def aclose(self) -> None:
        """Close underlying HTTP connection pool."""
        if self._http is not None and not self._http.is_closed:
            await self._http.aclose()
            self._http = None

    def _has_fresh_token(self, now: datetime | None = None) -> bool:
        if not self._access_token:
            return False
        if self._expires_at is None:
            return False
        current = now or datetime.now(timezone.utc)
        return current < (self._expires_at - timedelta(seconds=60))

    async def _refresh_access_token(self) -> str:
        if not (self._refresh_token and self._client_id and self._client_secret):
            raise GoogleDriveError(
                "Token akses Google Drive kedaluwarsa dan kredensial refresh tidak lengkap."
            )
        client = self._client()
        last_exc: Exception | None = None
        for attempt in range(3):
            try:
                resp = await client.post(
                    self._token_uri,
                    data={
                        "client_id": self._client_id,
                        "client_secret": self._client_secret,
                        "refresh_token": self._refresh_token,
                        "grant_type": "refresh_token",
                    },
                )
            except httpx.HTTPError as exc:
                last_exc = exc
                if attempt < 2:
                    await asyncio.sleep(0.4 * (attempt + 1))
                    continue
                raise GoogleDriveError(
                    f"Gagal menghubungi endpoint refresh token Google Drive ({type(exc).__name__})."
                ) from exc

            if resp.status_code in {429, 500, 502, 503, 504} and attempt < 2:
                await asyncio.sleep(0.6 * (attempt + 1))
                continue

            if resp.status_code >= 400:
                detail = _extract_drive_error_message(resp)
                raise GoogleDriveError(f"Refresh token Google Drive ditolak ({detail}).")

            try:
                data = resp.json()
            except ValueError as exc:
                raise GoogleDriveError("Respons refresh token Google Drive tidak valid.") from exc

            access_token = str(data.get("access_token") or "").strip()
            if not access_token:
                raise GoogleDriveError("Respons refresh token Google Drive tidak memuat access_token.")

            expires_in = int(data.get("expires_in") or 3600)
            self._access_token = access_token
            self._expires_at = datetime.now(timezone.utc) + timedelta(seconds=max(60, expires_in))
            rotated_refresh = data.get("refresh_token")
            if isinstance(rotated_refresh, str) and rotated_refresh.strip():
                self._refresh_token = rotated_refresh.strip()
            return access_token

        raise GoogleDriveError(
            f"Gagal me-refresh token Google Drive ({type(last_exc).__name__ if last_exc else 'unknown'})."
        )

    async def _get_access_token(
        self,
        *,
        force_refresh: bool = False,
        failed_token: str | None = None,
    ) -> str:
        if not force_refresh and self._has_fresh_token():
            assert self._access_token is not None
            return self._access_token

        async with self._token_lock:
            if force_refresh:
                if (
                    failed_token is not None
                    and self._access_token is not None
                    and self._access_token != failed_token
                    and self._has_fresh_token()
                ):
                    return self._access_token
                return await self._refresh_access_token()

            if self._has_fresh_token():
                assert self._access_token is not None
                return self._access_token

            if self._access_token and self._expires_at is None and not self._refresh_token:
                return self._access_token

            return await self._refresh_access_token()

    async def _request_drive(
        self,
        method: str,
        url: str,
        *,
        params: dict[str, str] | None = None,
        json_body: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        content: bytes | None = None,
        use_auth: bool = True,
    ) -> httpx.Response:
        client = self._client()
        refreshed_on_401 = False
        last_exc: Exception | None = None

        for attempt in range(3):
            req_headers = dict(headers or {})
            used_token: str | None = None
            if use_auth:
                used_token = await self._get_access_token()
                req_headers["Authorization"] = f"Bearer {used_token}"

            try:
                resp = await client.request(
                    method,
                    url,
                    params=params,
                    json=json_body,
                    headers=req_headers,
                    content=content,
                )
            except httpx.HTTPError as exc:
                last_exc = exc
                if attempt < 2:
                    await asyncio.sleep(0.4 * (attempt + 1))
                    continue
                raise GoogleDriveError(
                    f"Gagal menghubungi Google Drive API ({type(exc).__name__})."
                ) from exc

            if resp.status_code == 401 and use_auth and not refreshed_on_401 and self._refresh_token:
                refreshed_on_401 = True
                await self._get_access_token(force_refresh=True, failed_token=used_token)
                continue

            if resp.status_code in {429, 500, 502, 503, 504} and attempt < 2:
                await asyncio.sleep(0.6 * (attempt + 1))
                continue

            return resp

        raise GoogleDriveError(
            f"Permintaan ke Google Drive API gagal ({type(last_exc).__name__ if last_exc else 'unknown'})."
        )

    async def _ensure_user_folder(
        self,
        folder_name: str,
        *,
        force_lookup: bool = False,
    ) -> str:
        if not force_lookup and folder_name in self._folder_cache:
            return self._folder_cache[folder_name]

        lock = self._folder_locks.setdefault(folder_name, asyncio.Lock())
        async with lock:
            if force_lookup:
                self._folder_cache.pop(folder_name, None)
            elif folder_name in self._folder_cache:
                return self._folder_cache[folder_name]

            escaped_parent = _escape_drive_query_literal(self._root_folder_id)
            escaped_name = _escape_drive_query_literal(folder_name)
            query = (
                f"'{escaped_parent}' in parents and "
                f"name = '{escaped_name}' and "
                f"mimeType = '{_DRIVE_FOLDER_MIME}' and "
                "trashed = false"
            )
            list_resp = await self._request_drive(
                "GET",
                _DRIVE_FILES_URL,
                params={
                    "q": query,
                    "fields": "files(id,name)",
                    "pageSize": "1",
                    "supportsAllDrives": "true",
                    "includeItemsFromAllDrives": "true",
                },
            )
            if list_resp.status_code >= 400:
                detail = _extract_drive_error_message(list_resp)
                raise GoogleDriveError(
                    f"Gagal memeriksa folder user di Google Drive ({detail})."
                )

            files = (list_resp.json() or {}).get("files") or []
            if files and isinstance(files[0], dict) and files[0].get("id"):
                folder_id = str(files[0]["id"])
                self._folder_cache[folder_name] = folder_id
                return folder_id

            create_resp = await self._request_drive(
                "POST",
                _DRIVE_FILES_URL,
                params={"fields": "id,name", "supportsAllDrives": "true"},
                json_body={
                    "name": folder_name,
                    "mimeType": _DRIVE_FOLDER_MIME,
                    "parents": [self._root_folder_id],
                },
            )
            if create_resp.status_code >= 400:
                detail = _extract_drive_error_message(create_resp)
                raise GoogleDriveError(
                    f"Gagal membuat subfolder user di Google Drive ({detail})."
                )

            created = create_resp.json() or {}
            folder_id = str(created.get("id") or "").strip()
            if not folder_id:
                raise GoogleDriveError("Google Drive tidak mengembalikan ID subfolder baru.")
            self._folder_cache[folder_name] = folder_id
            return folder_id

    async def _find_existing_file(
        self,
        parent_folder_id: str,
        filename: str,
    ) -> tuple[dict[str, Any] | None, bool]:
        """Find an existing non-folder file with matching name; returns (file_dict, parent_not_found)."""
        escaped_parent = _escape_drive_query_literal(parent_folder_id)
        escaped_name = _escape_drive_query_literal(filename)
        query = (
            f"'{escaped_parent}' in parents and "
            f"name = '{escaped_name}' and "
            f"mimeType != '{_DRIVE_FOLDER_MIME}' and "
            "trashed = false"
        )
        resp = await self._request_drive(
            "GET",
            _DRIVE_FILES_URL,
            params={
                "q": query,
                "orderBy": "modifiedTime desc",
                "pageSize": "1",
                "fields": f"files({_FILE_FIELDS})",
                "supportsAllDrives": "true",
                "includeItemsFromAllDrives": "true",
            },
        )
        if resp.status_code == 404:
            return None, True
        if resp.status_code >= 400:
            detail = _extract_drive_error_message(resp)
            raise GoogleDriveError(
                f"Gagal mencari file eksisting di Google Drive ({detail})."
            )
        files = (resp.json() or {}).get("files") or []
        if files and isinstance(files[0], dict) and files[0].get("id"):
            return files[0], False
        return None, False

    async def _resumable_upload(
        self,
        *,
        existing_file_id: str | None,
        parent_folder_id: str,
        filename: str,
        mime_type: str,
        raw_bytes: bytes,
    ) -> dict[str, Any]:
        if existing_file_id is not None:
            method = "PATCH"
            init_url = f"{_DRIVE_UPLOAD_URL}/{existing_file_id}"
            metadata: dict[str, Any] = {"name": filename, "mimeType": mime_type}
        else:
            method = "POST"
            init_url = _DRIVE_UPLOAD_URL
            metadata = {
                "name": filename,
                "parents": [parent_folder_id],
                "mimeType": mime_type,
            }

        init_resp = await self._request_drive(
            method,
            init_url,
            params={
                "uploadType": "resumable",
                "supportsAllDrives": "true",
                "fields": _FILE_FIELDS,
            },
            json_body=metadata,
            headers={
                "X-Upload-Content-Type": mime_type,
                "X-Upload-Content-Length": str(len(raw_bytes)),
            },
        )
        if init_resp.status_code >= 400:
            detail = _extract_drive_error_message(init_resp)
            raise GoogleDriveError(
                f"Gagal memulai unggah file ke Google Drive ({detail})."
            )

        upload_location = str(init_resp.headers.get("location") or "").strip()
        if not upload_location or not _is_valid_drive_upload_location(upload_location):
            raise GoogleDriveError(
                "Google Drive tidak mengembalikan URI sesi unggah resumable yang valid."
            )

        put_resp = await self._request_drive(
            "PUT",
            upload_location,
            headers={
                "Content-Type": mime_type,
                "Content-Length": str(len(raw_bytes)),
            },
            content=raw_bytes,
            use_auth=False,
        )
        if put_resp.status_code >= 400:
            detail = _extract_drive_error_message(put_resp)
            raise GoogleDriveError(f"Gagal mengunggah isi file ke Google Drive ({detail}).")

        uploaded = put_resp.json() or {}
        if not isinstance(uploaded, dict) or not uploaded.get("id"):
            raise GoogleDriveError("Google Drive tidak mengembalikan metadata file hasil unggah.")
        return uploaded

    async def _ensure_anyone_reader(
        self,
        file_id: str,
        existing_permissions: Any,
    ) -> None:
        if isinstance(existing_permissions, list):
            for perm in existing_permissions:
                if (
                    isinstance(perm, dict)
                    and perm.get("type") == "anyone"
                    and perm.get("role") in {"reader", "writer", "owner"}
                ):
                    return

        perm_resp = await self._request_drive(
            "POST",
            f"{_DRIVE_FILES_URL}/{file_id}/permissions",
            params={"supportsAllDrives": "true"},
            json_body={
                "type": "anyone",
                "role": "reader",
                "allowFileDiscovery": False,
            },
        )
        if perm_resp.status_code >= 400:
            detail = _extract_drive_error_message(perm_resp)
            raise GoogleDriveError(
                f"File terunggah tetapi gagal mengatur izin tautan publik Drive ({detail})."
            )

    async def upload_file(
        self,
        *,
        raw_bytes: bytes,
        filename: str,
        content_type: str | None = None,
        user_id: int | None = None,
        oauth_email: str | None = None,
    ) -> dict[str, Any]:
        """Upload or overwrite a file in the user's Drive subfolder and return public share links."""
        if len(raw_bytes) > self._max_upload_bytes:
            limit_mb = self._max_upload_bytes / (1024 * 1024)
            raise ValueError(
                f"Ukuran file ({len(raw_bytes)} bytes) melebihi batas unggah Google Drive ({limit_mb:.1f} MiB)."
            )

        safe_name = sanitize_upload_filename(filename)
        effective_mime = _resolve_mime_type(safe_name, content_type)
        folder_name = build_user_drive_folder_name(user_id, oauth_email)

        user_folder_id = await self._ensure_user_folder(folder_name)
        existing_file, parent_not_found = await self._find_existing_file(user_folder_id, safe_name)
        if parent_not_found:
            user_folder_id = await self._ensure_user_folder(folder_name, force_lookup=True)
            existing_file, _ = await self._find_existing_file(user_folder_id, safe_name)

        existing_id = str(existing_file["id"]) if existing_file else None
        try:
            uploaded = await self._resumable_upload(
                existing_file_id=existing_id,
                parent_folder_id=user_folder_id,
                filename=safe_name,
                mime_type=effective_mime,
                raw_bytes=raw_bytes,
            )
        except GoogleDriveError as exc:
            if existing_id is None and "HTTP 404" in str(exc):
                user_folder_id = await self._ensure_user_folder(folder_name, force_lookup=True)
                uploaded = await self._resumable_upload(
                    existing_file_id=None,
                    parent_folder_id=user_folder_id,
                    filename=safe_name,
                    mime_type=effective_mime,
                    raw_bytes=raw_bytes,
                )
            else:
                raise

        file_id = str(uploaded["id"])
        existing_perms = uploaded.get("permissions") or (
            existing_file.get("permissions") if existing_file else None
        )
        await self._ensure_anyone_reader(file_id, existing_perms)

        drive_url = str(
            uploaded.get("webViewLink") or f"https://drive.google.com/file/d/{file_id}/view"
        )
        drive_download_url = str(
            uploaded.get("webContentLink")
            or f"https://drive.google.com/uc?export=download&id={file_id}"
        )
        return {
            "storage": "google_drive",
            "filename": str(uploaded.get("name") or safe_name),
            "bytes": len(raw_bytes),
            "content_type": effective_mime,
            "drive_file_id": file_id,
            "drive_folder_id": user_folder_id,
            "drive_url": drive_url,
            "drive_download_url": drive_download_url,
            "overwritten": existing_id is not None,
        }

    async def download_file(self, file_id: str, *, max_bytes: int) -> tuple[str, bytes]:
        """Download a file's filename and bytes from Google Drive by file_id."""
        cleaned_id = file_id.strip()
        if not _DRIVE_FOLDER_ID_RE.fullmatch(cleaned_id):
            raise GoogleDriveError(f"Format drive_file_id tidak valid: {file_id!r}")

        meta_resp = await self._request_drive(
            "GET",
            f"{_DRIVE_FILES_URL}/{cleaned_id}",
            params={"fields": "id,name,size,mimeType", "supportsAllDrives": "true"},
        )
        if meta_resp.status_code >= 400:
            raise GoogleDriveError(
                f"Gagal membaca metadata file Google Drive ({_extract_drive_error_message(meta_resp)})."
            )
        meta = meta_resp.json() or {}
        raw_name = str(meta.get("name") or f"{cleaned_id}.bin")
        safe_name = sanitize_upload_filename(raw_name)
        declared_size = meta.get("size")
        if declared_size is not None:
            try:
                if int(declared_size) > max_bytes:
                    limit_mb = max_bytes / (1024 * 1024)
                    raise ValueError(
                        f"File '{safe_name}' ({declared_size} bytes) exceeds the {limit_mb:.1f} MB limit."
                    )
            except (TypeError, ValueError) as exc:
                if "exceeds" in str(exc):
                    raise

        media_resp = await self._request_drive(
            "GET",
            f"{_DRIVE_FILES_URL}/{cleaned_id}",
            params={"alt": "media", "supportsAllDrives": "true"},
        )
        if media_resp.status_code >= 400:
            raise GoogleDriveError(
                f"Gagal mengunduh file Google Drive ({_extract_drive_error_message(media_resp)})."
            )
        raw_bytes = media_resp.content
        if len(raw_bytes) > max_bytes:
            limit_mb = max_bytes / (1024 * 1024)
            raise ValueError(
                f"File '{safe_name}' ({len(raw_bytes)} bytes) exceeds the {limit_mb:.1f} MB limit."
            )
        return safe_name, raw_bytes
