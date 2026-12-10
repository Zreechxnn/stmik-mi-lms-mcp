"""Per-user isolated LMS + SIAKAD toolkit orchestration and multi-tenant manager."""

from __future__ import annotations

import asyncio
import contextvars
import hashlib
import re
import time
from collections import OrderedDict
from collections.abc import Sequence
from pathlib import Path
from typing import Any, Literal
from urllib.parse import parse_qs, urlencode, urlparse

import httpx

from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.provider import AccessToken

from .auth_firefox import FirefoxAuthService, login_via_firefox
from .client import (
    EdomAnswerItem,
    EdomSpecialAnswerItem,
    ExamOptionAnswer,
    KrsCourseItem,
    LmsAuthError,
    LmsClient,
    LmsError,
    LmsHttpError,
    LmsValidationError,
    PaymentAllocationItem,
    SessionExpiredError,
    SiakadClient,
)
from .config import (
    ALLOWED_ASSIGNMENT_EXTENSIONS,
    ALLOWED_DOCUMENT_EXTENSIONS,
    DEFAULT_MAX_ASSIGNMENT_BYTES,
    Settings,
    decode_base64_upload,
    extract_hostname,
    sanitize_upload_filename,
    validate_public_https_url,
    validate_upload_file,
)
from .crypto import SecretBox
from .db import (
    AppDatabase,
    DatabaseLmsFileStoreAdapter,
    DatabaseRagStoreAdapter,
    LmsFileStore,
    PostgresAsyncSessionStore,
    PostgresCredentialProvider,
    SqliteLmsFileStore,
)
from .doc_reader import OcrMode, extract_document_text, paginate_extracted_text
from .drive_storage import GoogleDriveClient
from .embeddings import EmbeddingAndVisionClient
from .lms_files import discover_class_documents
from .rag import (
    RagQuotaExceededError,
    RagService,
    RagSourceKind,
    RagStore,
    SearchMode,
    SqliteRagStore,
)
from .session_store import (
    AsyncSessionStore,
    CredentialProvider,
    InMemoryCredentialProvider,
    SessionStore,
)

ProfileSection = Literal[
    "informasi_umum",
    "administrasi",
    "kontak",
    "pekerjaan",
    "domisili",
    "domisili_ktp",
    "ayah_kandung",
    "ibu_kandung",
    "sekolah_asal",
]
DownloadKind = Literal["auto", "materi", "rps", "tugas", "pengumuman"]

_MAX_CACHED_TOOLKITS = 128


def _user_download_subdir(base_dir: Path, user_id: int) -> Path:
    digest = hashlib.sha256(f"user:{user_id}".encode("utf-8")).hexdigest()[:16]
    return (base_dir / f"u_{digest}").resolve()


class LmsToolkit:
    """Service layer backing MCP tool calls for STMIK-MI LMS and SIAKAD."""

    def __init__(
        self,
        settings: Settings | None = None,
        *,
        store: SessionStore | AsyncSessionStore | None = None,
        credentials: CredentialProvider | None = None,
        user_id: int | None = None,
        oauth_email: str | None = None,
        download_dir: Path | None = None,
        allowed_upload_dir: Path | None = None,
        remote_http_mode: bool = False,
        drive_client: GoogleDriveClient | None = None,
        rag_store: RagStore | None = None,
        file_store: LmsFileStore | None = None,
    ) -> None:
        self.settings = settings or Settings()
        self.store: Any = store or SessionStore(self.settings.session_path)
        self.credentials: CredentialProvider = credentials or InMemoryCredentialProvider()
        self.user_id = user_id
        self.oauth_email = oauth_email
        self.download_dir = download_dir or self.settings.download_dir
        self.allowed_upload_dir = allowed_upload_dir
        self.remote_http_mode = remote_http_mode
        self._owns_drive_client = False
        if drive_client is not None:
            self.drive_client: GoogleDriveClient | None = drive_client
        elif remote_http_mode and self.settings.google_drive_enabled:
            assert self.settings.google_drive_token_json is not None
            assert self.settings.google_drive_folder_id is not None
            self.drive_client = GoogleDriveClient(
                token_json=self.settings.google_drive_token_json,
                root_folder_id=self.settings.google_drive_folder_id,
                max_upload_bytes=self.settings.google_drive_max_upload_bytes,
            )
            self._owns_drive_client = True
        else:
            self.drive_client = None

        self.client = LmsClient(
            self.settings,
            self.store,
            credentials=self.credentials,
            download_dir=self.download_dir,
            allowed_upload_dir=self.allowed_upload_dir,
        )
        self.siakad = SiakadClient(
            self.settings,
            self.store,
            credentials=self.credentials,
            download_dir=self.download_dir,
            allowed_upload_dir=self.allowed_upload_dir,
        )
        self.ai_client = EmbeddingAndVisionClient(self.settings)
        self.rag_store: RagStore = rag_store or SqliteRagStore(self.settings.resolved_rag_db_path)
        self.file_store: LmsFileStore = file_store or SqliteLmsFileStore(
            self.settings.resolved_rag_db_path, user_id=self.user_id or 0
        )
        self.rag = RagService(self.settings, self.rag_store, self.ai_client)

    async def aclose(self) -> None:
        """Close underlying HTTP resources."""
        await self.client.aclose()
        await self.siakad.aclose()
        await self.ai_client.aclose()
        if self._owns_drive_client and self.drive_client is not None:
            await self.drive_client.aclose()

    async def refresh_sessions(self) -> None:
        """Reload both LMS and SIAKAD sessions from persistent storage."""
        await self.client.ensure_session_loaded(force_refresh=True)
        await self.siakad.ensure_session_loaded(force_refresh=True)

    def sync_runtime_urls(self) -> None:
        """Propagate refreshed DB app_settings URLs to LMS/SIAKAD HTTP clients."""
        self.client.base_url = self.settings.base_url.rstrip("/")
        self.siakad.base_url = self.settings.siakad_base_url.rstrip("/")

    async def _siakad_auth_summary(self) -> dict[str, Any]:
        if not await self.siakad.async_has_session_or_credentials():
            return {"authenticated": False}
        try:
            gate = await self.siakad.get_inertia("/gate")
        except LmsError as exc:
            return {"authenticated": False, "error": str(exc)}
        user = ((gate.get("props") or {}).get("auth") or {}).get("user") or {}
        return {
            "authenticated": True,
            "component": gate.get("component"),
            "user": {
                "id": user.get("id"),
                "name": user.get("name"),
                "email": user.get("email"),
                "nim": user.get("nim"),
                "type_user_id": user.get("type_user_id"),
                "roles": user.get("roles"),
            },
        }

    async def auth_status(self) -> dict[str, Any]:
        """Return current authentication state for LMS and SIAKAD, plus perwalian status."""
        siakad_status = await self._siakad_auth_summary()
        has_creds = await self.credentials.has_credentials()
        default_email = await self.credentials.default_email()
        oauth_info = (
            {
                "oauth_email": self.oauth_email,
                "lms_email": default_email,
            }
            if self.oauth_email
            else None
        )

        try:
            gate = await self.client.get_inertia("/gate")
        except SessionExpiredError:
            guidance = (
                "Not authenticated. Call lms_login_credentials with your LMS/SIAKAD password."
                if self.remote_http_mode
                else "Not authenticated. Call lms_login_google (Mozilla Firefox SSO) or lms_login_credentials."
            )
            payload: dict[str, Any] = {
                "authenticated": False,
                "has_saved_credentials": has_creds,
                "siakad": siakad_status,
                "message": guidance,
            }
            if oauth_info is not None:
                payload["oauth_user"] = oauth_info
            return payload

        props = gate.get("props") or {}
        auth_user = (props.get("auth") or {}).get("user") or {}
        mahasiswa = props.get("mahasiswa") or {}
        info: dict[str, Any] = {}
        try:
            raw_info = await self.client.get_json("/akademik/mahasiswa/informasi_kelas")
            if isinstance(raw_info, dict):
                info = raw_info
        except LmsError:
            info = {}

        result: dict[str, Any] = {
            "authenticated": True,
            "has_saved_credentials": has_creds,
            "component": gate.get("component"),
            "user": {
                "id": auth_user.get("id"),
                "name": auth_user.get("name"),
                "email": auth_user.get("email"),
                "type_user_id": auth_user.get("type_user_id"),
                "roles": auth_user.get("roles"),
            },
            "mahasiswa": mahasiswa,
            "perwalian": info.get("perwalian"),
            "siakad": siakad_status,
        }
        if oauth_info is not None:
            result["oauth_user"] = oauth_info
        return result

    async def login_google(
        self,
        *,
        auto_google: bool = True,
        timeout_seconds: int = 180,
        service: FirefoxAuthService = "both",
    ) -> dict[str, Any]:
        """Run interactive Google SSO login using Mozilla Firefox and reload sessions."""
        if self.remote_http_mode or not isinstance(self.store, SessionStore):
            raise RuntimeError(
                "Interactive Google SSO via Mozilla Firefox is only supported in local stdio mode. "
                "Use lms_login_credentials (or reconnect OAuth to link your LMS account)."
            )
        result = await login_via_firefox(
            self.settings,
            self.store,
            auto_google=auto_google,
            timeout_seconds=timeout_seconds,
            service=service,
        )
        self.client.reload_session_from_store()
        self.siakad.reload_session_from_store()
        return result

    async def login_credentials(
        self,
        email: str | None = None,
        password: str | None = None,
        target: Literal["lms", "siakad", "both"] = "both",
        save_credentials: bool = True,
    ) -> dict[str, Any]:
        """Log in using explicit credentials, per-user OAuth DB credentials, or local .env."""
        saved_email, saved_password = await self.credentials.get_credentials()
        default_email = await self.credentials.default_email()
        explicit_email = email.strip() if email and email.strip() else None
        target_email = (explicit_email or default_email or "").strip()

        if explicit_email and saved_email and explicit_email.lower() != saved_email.lower() and not password:
            raise LmsValidationError(
                "Password is required when logging in with a different email address."
            )

        target_password = password or saved_password or ""
        if target == "lms":
            res = await self.client.login_with_credentials(target_email, target_password)
        elif target == "siakad":
            res = await self.siakad.login_with_credentials(target_email, target_password)
        else:
            lms_res, siakad_res = await asyncio.gather(
                self.client.login_with_credentials(target_email, target_password),
                self.siakad.login_with_credentials(target_email, target_password),
            )
            res = {
                "authenticated": True,
                "user": lms_res.get("user") or siakad_res.get("user"),
                "component": lms_res.get("component"),
                "lms": lms_res,
                "siakad": siakad_res,
            }

        if save_credentials and password:
            await self.credentials.save_credentials(target_email, target_password)
        return res

    async def logout(
        self,
        target: Literal["lms", "siakad", "both"] = "both",
        forget_credentials: bool = False,
    ) -> dict[str, Any]:
        """Log out from LMS and/or SIAKAD and clear saved session cookies."""
        if target == "lms":
            result = await self.client.logout()
            if forget_credentials:
                await self.credentials.clear_credentials()
                result["credentials_cleared"] = True
            return result
        if target == "siakad":
            result = await self.siakad.logout()
            if forget_credentials:
                await self.credentials.clear_credentials()
                result["credentials_cleared"] = True
            return result

        warnings: list[str] = []
        for label, portal in (("lms", self.client), ("siakad", self.siakad)):
            try:
                await portal.logout()
            except LmsError as exc:
                warnings.append(f"{label}: {exc}")

        if isinstance(self.store, SessionStore):
            self.store.clear()
        else:
            await self.store.clear()

        if forget_credentials:
            await self.credentials.clear_credentials()

        result = {"logged_out": True, "targets": ["lms", "siakad"]}
        if forget_credentials:
            result["credentials_cleared"] = True
        if warnings:
            result["warnings"] = warnings
        return result

    async def get_dashboard(self) -> dict[str, Any]:
        """Fetch student dashboard summary, active tasks, forums, and announcements."""
        gate = await self.client.get_inertia("/gate")
        info = await self.client.get_json("/akademik/mahasiswa/informasi_kelas")
        announcements = await self.client.get_json("/pengumuman_kelas/get_pengumuman_kelas")
        props = gate.get("props") or {}
        return {
            "user": (props.get("auth") or {}).get("user"),
            "mahasiswa": props.get("mahasiswa"),
            "perwalian": info.get("perwalian") if isinstance(info, dict) else None,
            "total_tugas": info.get("totalTugas") if isinstance(info, dict) else [],
            "total_forum": info.get("totalForum") if isinstance(info, dict) else [],
            "announcements": announcements,
        }

    async def get_weekly_schedule(self) -> dict[str, Any]:
        """Fetch current week's lecture schedule and attendance readiness."""
        page = await self.client.get_inertia("/akademik/jadwal_mingguan")
        jadwal = await self.client.get_json("/akademik/mahasiswa/weekly_jadwal")
        props = page.get("props") or {}
        return {
            "perwalian": props.get("perwalian"),
            "jadwal": jadwal if isinstance(jadwal, list) else [],
        }

    async def list_classes(self) -> dict[str, Any]:
        """Fetch all enrolled classes for the active academic semester."""
        page = await self.client.get_inertia("/akademik/kelas_kuliah")
        props = page.get("props") or {}
        return {
            "perwalian": props.get("perwalian"),
            "kelas": props.get("kelas") or [],
        }

    async def get_class_detail(
        self, kelas_id: int, sesi_number: int | None = None
    ) -> dict[str, Any]:
        """Fetch class details, attendance recap, sessions, and class announcements."""
        page = await self.client.get_inertia(f"/kelas/{int(kelas_id)}")
        announcements = await self.client.get_json(
            f"/pengumuman_kelas/get_pengumuman_kelas_by_id/{int(kelas_id)}"
        )
        props = page.get("props") or {}
        kelas = dict(props.get("kelas") or {})
        sessions = kelas.get("sesi") or []

        if sesi_number is not None and isinstance(sessions, list):
            filtered = [
                item
                for idx, item in enumerate(sessions, start=1)
                if isinstance(item, dict)
                and (item.get("sesi") == sesi_number or idx == sesi_number)
            ]
            kelas["sesi"] = filtered

        return {
            "kelas": kelas,
            "total_kehadiran": props.get("totalKehadiran"),
            "submitted_tugas": props.get("submittedTugas"),
            "count_presensi": props.get("countPresensi"),
            "laporan_presensi": props.get("laporanPresensi"),
            "siakad_app": props.get("siakadApp"),
            "announcements": announcements,
        }

    async def get_exam_detail(self, sesi_id: int, jenis_pertemuan: str) -> dict[str, Any]:
        """Fetch UTS/UAS exam metadata JSON for a meeting session."""
        data = await self.client.get_exam_detail(sesi_id, jenis_pertemuan)
        return {
            "sesi_id": sesi_id,
            "jenis_pertemuan": jenis_pertemuan.lower(),
            "data": data,
        }

    async def get_exam_submission(
        self, kelas_id: int, nomor_ujian: str
    ) -> dict[str, Any]:
        """Fetch current upload/link exam submission status and score."""
        data = await self.client.get_exam_submission(kelas_id, nomor_ujian)
        return {
            "kelas_id": kelas_id,
            "nomor_ujian": nomor_ujian,
            "submitted": bool(data),
            "submission": data,
        }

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
        """Submit or update an upload/link exam answer."""
        return await self.client.submit_exam_upload(
            ujian=ujian,
            sesi_id=sesi_id,
            kelas_id=kelas_id,
            kode_soal=kode_soal,
            nomor_ujian=nomor_ujian,
            media_ujian=media_ujian,
            jawaban_link=jawaban_link,
            file_path=file_path,
            file_base64=file_base64,
            file_name=file_name,
        )

    async def enter_exam_room(self, nomor_ujian: str, kelas_id: int) -> dict[str, Any]:
        """Enter the CBT Virtual Room to read questions, options, and timer."""
        return await self.client.enter_exam_room(nomor_ujian, kelas_id)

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
        """Save a single answer choice in the CBT Virtual Room."""
        return await self.client.save_exam_option(
            kelas_id=kelas_id,
            nomor_ujian=nomor_ujian,
            id_soal=id_soal,
            id_option=id_option,
            kode_soal=kode_soal,
            saved_id=saved_id,
        )

    async def save_exam_options(
        self,
        *,
        kelas_id: int,
        nomor_ujian: str,
        kode_soal: str,
        answers: Sequence[ExamOptionAnswer],
        continue_on_error: bool = True,
    ) -> dict[str, Any]:
        """Save multiple answer choices sequentially in the CBT Virtual Room."""
        return await self.client.save_exam_options(
            kelas_id=kelas_id,
            nomor_ujian=nomor_ujian,
            kode_soal=kode_soal,
            answers=answers,
            continue_on_error=continue_on_error,
        )

    async def submit_exam_room(
        self,
        *,
        nomor_ujian: str,
        kelas_id: int,
        kode_soal: str,
        confirm_permanent_submit: bool = False,
    ) -> dict[str, Any]:
        """Finalize CBT Virtual Room submission only when explicitly confirmed."""
        if not confirm_permanent_submit:
            room = await self.client.enter_exam_room(nomor_ujian, kelas_id)
            return {
                "submitted": False,
                "confirmation_required": True,
                "nomor_ujian": nomor_ujian,
                "kelas_id": kelas_id,
                "kode_soal": kode_soal,
                "total_questions": room["total_questions"],
                "answered_count": room["answered_count"],
                "unanswered_count": room["unanswered_count"],
                "message": (
                    "Final submission permanently locks exam answers and cannot be undone. "
                    "Review answered_count vs unanswered_count and re-call with "
                    "confirm_permanent_submit=True to finalize."
                ),
            }
        result = await self.client.submit_exam_room(
            nomor_ujian=nomor_ujian,
            kelas_id=kelas_id,
            kode_soal=kode_soal,
        )
        return {"submitted": True, **result}

    async def get_krs_history(self, periode_id: int | None = None) -> dict[str, Any]:
        """Fetch multi-semester KRS history from SIAKAD, falling back to LMS active semester."""
        if periode_id is not None:
            return await self.siakad.get_krs_history(periode_id=periode_id)

        if await self.siakad.async_has_session_or_credentials():
            try:
                return await self.siakad.get_krs_history()
            except SessionExpiredError:
                pass

        try:
            history = await self.client.get_json("/akademik/kartu_rencana_studi/riwayat_krs")
            return {"source": "riwayat_krs", "data": history}
        except LmsHttpError as exc:
            if "HTTP 404" not in str(exc):
                raise
            info = await self.client.get_json("/akademik/mahasiswa/informasi_kelas")
            classes_page = await self.client.get_inertia("/akademik/kelas_kuliah")
            props = classes_page.get("props") or {}
            return {
                "source": "active_semester_fallback",
                "note": (
                    "Multi-semester riwayat_krs endpoint is not exposed on the LMS portal "
                    "(hosted on SIAKAD); returning current semester perwalian and enrolled courses."
                ),
                "perwalian": (info.get("perwalian") if isinstance(info, dict) else None)
                or props.get("perwalian"),
                "kelas": props.get("kelas") or [],
            }

    async def get_profile(self) -> dict[str, Any]:
        """Fetch student profile, perwalian summary, and Surat Izin Ujian status."""
        gate_page = await self.client.get_inertia("/gate")
        permit_page = await self.client.get_inertia("/surat_izin_ujian")
        info: dict[str, Any] = {}
        try:
            raw_info = await self.client.get_json("/akademik/mahasiswa/informasi_kelas")
            if isinstance(raw_info, dict):
                info = raw_info
        except LmsError:
            info = {}

        gate_props = gate_page.get("props") or {}
        permit_props = permit_page.get("props") or {}
        return {
            "user": (gate_props.get("auth") or {}).get("user"),
            "mahasiswa": gate_props.get("mahasiswa"),
            "perwalian": info.get("perwalian"),
            "surat_izin_ujian": permit_props.get("existingSurat") or [],
        }

    async def _resolve_portal_client(
        self,
        url_or_path: str,
        source: Literal["auto", "lms", "siakad"] = "auto",
    ) -> tuple[str, LmsClient | SiakadClient]:
        use_siakad = False
        if source == "siakad":
            use_siakad = True
        elif source == "auto":
            siakad_host = extract_hostname(self.settings.siakad_base_url)
            target_host = (
                (urlparse(url_or_path).hostname or "").lower()
                if url_or_path.startswith("http")
                else ""
            )
            if (
                target_host
                and target_host == siakad_host
                and await self.siakad.async_has_session_or_credentials()
            ):
                use_siakad = True
        if use_siakad:
            return "siakad", self.siakad
        return "lms", self.client

    async def _resolve_class_download_target(
        self,
        *,
        url_or_path: str | None = None,
        source: Literal["auto", "lms", "siakad"] = "auto",
        kelas_id: int | None = None,
        sesi_number: int | None = None,
        kind: DownloadKind = "auto",
    ) -> tuple[str, Literal["auto", "lms", "siakad"], str | None, str | None, int | None]:
        """Resolve an explicit URL/path or discover a class attachment by kelas_id/sesi/kind."""
        if url_or_path and url_or_path.strip():
            return url_or_path.strip(), source, None, None, sesi_number
        if kelas_id is None:
            raise LmsValidationError(
                "Berikan url_or_path atau kelas_id (opsional dengan sesi_number dan kind) untuk mengunduh file."
            )

        effective_sesi = None if kind in {"rps", "pengumuman"} else sesi_number
        discovery = await self.list_class_files(
            kelas_id=kelas_id,
            sesi_number=effective_sesi,
            include_inline_prompts=False,
            include_announcements=kind in {"auto", "pengumuman"},
        )
        files = discovery.get("files") or []
        if kind != "auto":
            candidates = [f for f in files if f.get("source_kind") == kind]
        elif sesi_number is not None:
            materi_hits = [
                f
                for f in files
                if f.get("source_kind") == "materi" and f.get("sesi_number") == sesi_number
            ]
            candidates = materi_hits or [f for f in files if f.get("sesi_number") == sesi_number]
        else:
            candidates = list(files)

        if not candidates:
            raise LmsValidationError(
                f"Tidak ditemukan file untuk kelas_id={kelas_id}, sesi_number={sesi_number}, kind={kind!r}."
            )

        if len(candidates) > 1 and kind != "rps":
            preview = "; ".join(
                f"sesi={item.get('sesi_number')} kind={item.get('source_kind')} "
                f"title={item.get('title')!r} url={item.get('url_or_path')}"
                for item in candidates[:6]
            )
            raise LmsValidationError(
                f"Ditemukan {len(candidates)} file yang cocok untuk kelas_id={kelas_id}. "
                f"Tentukan sesi_number, kind, atau url_or_path spesifik: {preview}"
            )

        chosen = candidates[0]
        hint = str(chosen.get("filename_hint") or "").strip() or None
        resolved_kind = str(chosen.get("source_kind") or "") or None
        raw_sesi = chosen.get("sesi_number")
        resolved_sesi = int(raw_sesi) if isinstance(raw_sesi, int) else sesi_number
        return str(chosen["url_or_path"]), source, hint, resolved_kind, resolved_sesi

    async def download_file(
        self,
        url_or_path: str | None = None,
        filename: str | None = None,
        source: Literal["auto", "lms", "siakad"] = "auto",
        *,
        kelas_id: int | None = None,
        sesi_number: int | None = None,
        kind: DownloadKind = "auto",
    ) -> dict[str, Any]:
        """Download material, RPS, assignment/announcement attachment, or SIAKAD file."""
        target_ref, resolved_source, fallback_hint, resolved_kind, resolved_sesi = (
            await self._resolve_class_download_target(
                url_or_path=url_or_path,
                source=source,
                kelas_id=kelas_id,
                sesi_number=sesi_number,
                kind=kind,
            )
        )
        portal_name, portal_client = await self._resolve_portal_client(target_ref, resolved_source)

        if not self.remote_http_mode:
            return await portal_client.download_file(
                target_ref,
                target_filename=filename,
                fallback_filename=fallback_hint,
            )

        if portal_name == "lms" or resolved_source != "siakad":
            file_url = portal_client._resolve_lms_url(target_ref)
            raw_name = (
                (filename or "").strip()
                or (fallback_hint or "").strip()
                or Path(urlparse(file_url).path).name
                or "dokumen"
            )
            resolved_name = sanitize_upload_filename(raw_name)
            saved = await self.file_store.save_file_url(
                file_url=file_url,
                filename=resolved_name,
                kelas_id=kelas_id,
                sesi_number=resolved_sesi,
                source_kind=resolved_kind,
                source_portal=portal_name,
            )
            return {
                "storage": "lms_url",
                "file_url": saved.file_url,
                "filename": saved.filename,
                "source": portal_name,
                "kelas_id": saved.kelas_id,
                "sesi_number": saved.sesi_number,
                "source_kind": saved.source_kind,
                "saved_to_db": True,
                "record_id": saved.id,
            }

        if self.drive_client is None:
            raise LmsValidationError(
                "Penyimpanan Google Drive belum dikonfigurasi pada server HTTP ini "
                "(atur GoogleDrive__TokenJson dan GoogleDrive__FolderId di environment)."
            )

        raw_bytes, resolved_name, content_type = await portal_client.fetch_download_bytes(
            target_ref,
            max_bytes=self.settings.google_drive_max_upload_bytes,
            target_filename=filename,
            fallback_filename=fallback_hint,
        )
        return await self.drive_client.upload_file(
            raw_bytes=raw_bytes,
            filename=resolved_name,
            content_type=content_type,
            user_id=self.user_id,
            oauth_email=self.oauth_email,
        )

    async def list_class_files(
        self,
        kelas_id: int,
        sesi_number: int | None = None,
        include_inline_prompts: bool = True,
        include_announcements: bool = True,
    ) -> dict[str, Any]:
        """Discover lecturer files, RPS, inline task prompts, external links, and announcements."""
        detail = await self.get_class_detail(kelas_id=kelas_id, sesi_number=sesi_number)
        discovery = discover_class_documents(
            detail,
            self.settings,
            include_inline_prompts=include_inline_prompts,
            include_announcements=include_announcements,
        )
        return discovery.to_dict()

    async def read_document(
        self,
        *,
        url_or_path: str | None = None,
        file_path: str | None = None,
        file_base64: str | None = None,
        file_name: str | None = None,
        source: Literal["auto", "lms", "siakad"] = "auto",
        kelas_id: int | None = None,
        sesi_number: int | None = None,
        source_kind: RagSourceKind = "dokumen",
        title: str | None = None,
        offset_chars: int = 0,
        max_chars: int = 24000,
        index_for_rag: bool = True,
        ocr_mode: OcrMode = "auto",
    ) -> dict[str, Any]:
        """Fetch/open a lecturer or uploaded document, extract text (with optional OCR), and index to RAG."""
        provided = [
            bool(url_or_path and url_or_path.strip()),
            bool(file_path and file_path.strip()),
            bool(file_base64 and file_base64.strip()),
        ]
        if sum(provided) != 1:
            raise LmsValidationError(
                "Berikan tepat satu sumber dokumen: url_or_path (LMS/SIAKAD), file_path (lokal), atau file_base64 + file_name."
            )

        content_type = ""
        source_ref: str | None = None
        if file_base64 and file_base64.strip():
            try:
                resolved_name, raw_bytes = decode_base64_upload(
                    file_base64,
                    file_name,
                    allowed_extensions=ALLOWED_DOCUMENT_EXTENSIONS,
                    max_bytes=self.settings.rag_max_file_bytes,
                )
            except ValueError as exc:
                raise LmsValidationError(str(exc)) from exc
            source_ref = None
        elif file_path and file_path.strip():
            try:
                validated = validate_upload_file(
                    file_path,
                    allowed_extensions=ALLOWED_DOCUMENT_EXTENSIONS,
                    max_bytes=self.settings.rag_max_file_bytes,
                    allowed_dir=self.allowed_upload_dir,
                )
            except ValueError as exc:
                raise LmsValidationError(str(exc)) from exc
            resolved_name = file_name.strip() if file_name and file_name.strip() else validated.name
            raw_bytes = await asyncio.to_thread(validated.read_bytes)
            source_ref = validated.name if self.remote_http_mode else str(validated)
        else:
            assert url_or_path is not None
            clean_ref = url_or_path.strip()
            _, portal_client = await self._resolve_portal_client(clean_ref, source)
            allow_html = clean_ref.lower().split("?", 1)[0].endswith((".html", ".htm"))
            raw_bytes, fetched_name, content_type = await portal_client.fetch_download_bytes(
                clean_ref,
                allow_html=allow_html,
                max_bytes=self.settings.rag_max_file_bytes,
            )
            resolved_name = file_name.strip() if file_name and file_name.strip() else fetched_name
            source_ref = clean_ref

        try:
            extracted = await extract_document_text(
                raw_bytes,
                resolved_name,
                content_type=content_type,
                ocr_client=self.ai_client,
                ocr_mode=ocr_mode,
                max_bytes=self.settings.rag_max_file_bytes,
            )
        except ValueError as exc:
            raise LmsValidationError(str(exc)) from exc

        doc_title = (title or "").strip() or Path(extracted.filename).stem or extracted.filename
        rag_status: dict[str, Any] = {"indexed": False}
        if index_for_rag and extracted.text:
            try:
                rag_status = await self.rag.index_extracted_document(
                    extracted,
                    title=doc_title,
                    source_kind=source_kind,
                    source_url=source_ref,
                    kelas_id=kelas_id,
                    sesi_number=sesi_number,
                )
            except RagQuotaExceededError as exc:
                rag_status = {"indexed": False, "quota_exceeded": True, "warning": str(exc)}

        page_view = paginate_extracted_text(
            extracted.text,
            offset_chars=offset_chars,
            max_chars=max_chars,
        )
        return {
            "filename": extracted.filename,
            "title": doc_title,
            "format": extracted.format,
            "mime_type": extracted.mime_type,
            "bytes": extracted.size_bytes,
            "content_sha256": extracted.content_sha256,
            "page_count": extracted.page_count,
            "char_count": extracted.char_count,
            "extraction_method": extracted.extraction_method,
            "used_ocr": extracted.used_ocr,
            "ocr_recommended": extracted.ocr_recommended,
            "warnings": extracted.warnings,
            "rag_status": rag_status,
            **page_view,
        }

    async def index_class_materials(
        self,
        *,
        kelas_id: int,
        sesi_number: int | None = None,
        include_inline_prompts: bool = True,
        include_announcements: bool = True,
        max_files: int = 25,
        force_reindex: bool = False,
        ocr_mode: OcrMode = "auto",
    ) -> dict[str, Any]:
        """Discover, download, extract, and index all lecturer materials and assignments for a class."""
        detail = await self.get_class_detail(kelas_id=kelas_id, sesi_number=sesi_number)
        discovery = discover_class_documents(
            detail,
            self.settings,
            include_inline_prompts=include_inline_prompts,
            include_announcements=include_announcements,
        )

        indexed_docs: list[dict[str, Any]] = []
        skipped_unchanged: list[dict[str, Any]] = []
        errors: list[dict[str, Any]] = []

        for inline_item in discovery.inline_texts:
            try:
                res = await self.rag.index_inline_text(
                    source_key=inline_item.source_key,
                    title=inline_item.title,
                    text=inline_item.text,
                    source_kind=inline_item.source_kind,  # type: ignore[arg-type]
                    kelas_id=inline_item.kelas_id,
                    course_name=inline_item.course_name,
                    sesi_number=inline_item.sesi_number,
                    force_reindex=force_reindex,
                )
                if res.get("indexed"):
                    indexed_docs.append(res["document"])
                elif res.get("skipped_unchanged"):
                    skipped_unchanged.append(res["document"])
            except RagQuotaExceededError as exc:
                errors.append({"title": inline_item.title, "error": str(exc)})
                break

        target_files = discovery.files[: max(0, max_files)]
        sem = asyncio.Semaphore(3)

        async def _process_file(item: Any) -> tuple[str, Any]:
            async with sem:
                _, portal_client = await self._resolve_portal_client(
                    item.url_or_path,
                    "siakad" if item.portal == "siakad" else "lms",
                )
                allow_html = item.url_or_path.lower().split("?", 1)[0].endswith((".html", ".htm"))
                raw_bytes, fetched_name, content_type = await portal_client.fetch_download_bytes(
                    item.url_or_path,
                    allow_html=allow_html,
                    max_bytes=self.settings.rag_max_file_bytes,
                    fallback_filename=item.filename_hint,
                )
                filename = fetched_name or item.filename_hint
                extracted = await extract_document_text(
                    raw_bytes,
                    filename,
                    content_type=content_type,
                    ocr_client=self.ai_client,
                    ocr_mode=ocr_mode,
                    max_bytes=self.settings.rag_max_file_bytes,
                )
                if item.inline_text and item.inline_text not in extracted.text:
                    extracted.text = f"{item.inline_text}\n\n{extracted.text}".strip()
                    extracted.char_count = len(extracted.text)
                res = await self.rag.index_extracted_document(
                    extracted,
                    title=item.title,
                    source_kind=item.source_kind,
                    source_url=item.url_or_path,
                    kelas_id=item.kelas_id,
                    course_name=item.course_name,
                    sesi_number=item.sesi_number,
                    force_reindex=force_reindex,
                )
                return ("ok", res)

        for item in target_files:
            try:
                _, res = await _process_file(item)
                if res.get("indexed"):
                    indexed_docs.append(res["document"])
                elif res.get("skipped_unchanged"):
                    skipped_unchanged.append(res["document"])
                elif res.get("skipped_empty"):
                    errors.append(
                        {
                            "title": item.title,
                            "url_or_path": item.url_or_path,
                            "error": "; ".join(res.get("warnings") or ["Dokumen kosong."]),
                        }
                    )
            except (SessionExpiredError, LmsAuthError):
                raise
            except (LmsError, ValueError) as exc:
                errors.append(
                    {
                        "title": item.title,
                        "url_or_path": item.url_or_path,
                        "error": str(exc),
                    }
                )
                if isinstance(exc, RagQuotaExceededError):
                    break

        return {
            "kelas_id": kelas_id,
            "course_name": discovery.course_name,
            "sesi_number": sesi_number,
            "embedding_provider": self.ai_client.embedding_provider,
            "embedding_model": self.ai_client.embedding_model_key,
            "indexed_count": len(indexed_docs),
            "skipped_unchanged_count": len(skipped_unchanged),
            "truncated_files_count": max(0, len(discovery.files) - len(target_files)),
            "external_links": discovery.external_links,
            "error_count": len(errors),
            "indexed_documents": indexed_docs,
            "errors": errors,
        }

    async def search_materials(
        self,
        *,
        query: str,
        kelas_id: int | None = None,
        source_kind: RagSourceKind | None = None,
        limit: int = 8,
        search_mode: SearchMode = "hybrid",
        include_neighbors: bool = True,
    ) -> dict[str, Any]:
        """Search across indexed lecturer materials, assignments, RPS, and announcements via RAG."""
        try:
            return await self.rag.search(
                query=query,
                kelas_id=kelas_id,
                source_kind=source_kind,
                limit=limit,
                search_mode=search_mode,
                include_neighbors=include_neighbors,
            )
        except ValueError as exc:
            raise LmsValidationError(str(exc)) from exc

    async def list_indexed_materials(
        self,
        *,
        kelas_id: int | None = None,
        source_kind: RagSourceKind | None = None,
        limit: int = 50,
    ) -> dict[str, Any]:
        """List documents indexed in the active user's RAG store and show quota usage."""
        return await self.rag.list_documents(
            kelas_id=kelas_id, source_kind=source_kind, limit=limit
        )

    async def delete_indexed_materials(
        self,
        *,
        document_id: int | None = None,
        kelas_id: int | None = None,
        clear_all: bool = False,
        confirm_delete: bool = False,
    ) -> dict[str, Any]:
        """Delete one indexed document, a class's index, or clear the user's RAG index."""
        if document_id is None and kelas_id is None and not clear_all:
            raise LmsValidationError(
                "Berikan document_id, kelas_id, atau clear_all=True."
            )
        if (clear_all or kelas_id is not None) and not confirm_delete:
            return {
                "deleted": False,
                "confirmation_required": True,
                "message": (
                    "Penghapusan massal berdasarkan kelas atau seluruh indeks memerlukan confirm_delete=True."
                ),
            }
        deleted_count = await self.rag.delete_documents(
            document_id=document_id,
            kelas_id=kelas_id,
            clear_all=clear_all,
        )
        return {
            "deleted": deleted_count > 0,
            "deleted_count": deleted_count,
            "document_id": document_id,
            "kelas_id": kelas_id,
            "clear_all": clear_all,
        }

    async def _fetch_remote_assignment_bytes(
        self,
        *,
        file_url: str | None = None,
        drive_file_id: str | None = None,
        file_name: str | None = None,
    ) -> tuple[str, bytes]:
        if drive_file_id and drive_file_id.strip():
            if self.drive_client is None:
                raise LmsValidationError(
                    "Google Drive storage is not configured on this server for drive_file_id."
                )
            resolved_name, raw_bytes = await self.drive_client.download_file(
                drive_file_id.strip(),
                max_bytes=DEFAULT_MAX_ASSIGNMENT_BYTES,
            )
            final_name = (
                sanitize_upload_filename(file_name)
                if file_name and file_name.strip()
                else resolved_name
            )
            return final_name, raw_bytes

        assert file_url is not None
        cleaned_url = file_url.strip()
        if self.drive_client is not None:
            parsed_drive = urlparse(cleaned_url)
            if (parsed_drive.hostname or "").lower() == "drive.google.com":
                drive_match = re.search(r"/file/d/([A-Za-z0-9_-]{4,128})", parsed_drive.path)
                extracted_id = (
                    drive_match.group(1)
                    if drive_match
                    else (parse_qs(parsed_drive.query).get("id") or [None])[0]
                )
                if extracted_id:
                    resolved_name, raw_bytes = await self.drive_client.download_file(
                        extracted_id,
                        max_bytes=DEFAULT_MAX_ASSIGNMENT_BYTES,
                    )
                    final_name = (
                        sanitize_upload_filename(file_name)
                        if file_name and file_name.strip()
                        else resolved_name
                    )
                    return final_name, raw_bytes

        try:
            safe_url = validate_public_https_url(cleaned_url)
        except ValueError as exc:
            raise LmsValidationError(str(exc)) from exc

        chunks: list[bytes] = []
        total = 0
        async with httpx.AsyncClient(follow_redirects=True, timeout=30.0) as http_client:
            async with http_client.stream("GET", safe_url) as resp:
                try:
                    validate_public_https_url(str(resp.url))
                except ValueError as exc:
                    raise LmsValidationError(str(exc)) from exc
                if resp.status_code >= 400:
                    raise LmsHttpError(
                        f"Failed to download file_url (HTTP {resp.status_code})."
                    )
                content_length = resp.headers.get("content-length")
                if content_length:
                    try:
                        if int(content_length) > DEFAULT_MAX_ASSIGNMENT_BYTES:
                            limit_mb = DEFAULT_MAX_ASSIGNMENT_BYTES / (1024 * 1024)
                            raise LmsValidationError(
                                f"Remote file exceeds the {limit_mb:.1f} MB upload limit."
                            )
                    except ValueError as exc:
                        if "exceeds" in str(exc):
                            raise
                async for chunk in resp.aiter_bytes():
                    total += len(chunk)
                    if total > DEFAULT_MAX_ASSIGNMENT_BYTES:
                        limit_mb = DEFAULT_MAX_ASSIGNMENT_BYTES / (1024 * 1024)
                        raise LmsValidationError(
                            f"Remote file exceeds the {limit_mb:.1f} MB upload limit."
                        )
                    chunks.append(chunk)

                inferred_name = None
                if file_name and file_name.strip():
                    inferred_name = file_name.strip()
                else:
                    disp = resp.headers.get("content-disposition") or ""
                    cd_match = re.search(r'filename\*?=(?:UTF-8\'\')?"?([^";\r\n]+)"?', disp, re.I)
                    if cd_match:
                        inferred_name = cd_match.group(1).strip()
                    else:
                        path_name = Path(urlparse(str(resp.url)).path).name
                        if path_name:
                            inferred_name = path_name

        final_name = sanitize_upload_filename(inferred_name or "assignment.pdf")
        return final_name, b"".join(chunks)

    def _build_assignment_upload_portal_response(
        self,
        *,
        tugas_id: int,
        kelas_id: int,
        sesi_id: int,
    ) -> dict[str, Any] | None:
        if not self.remote_http_mode or not self.settings.mcp_public_url:
            return None
        secret = self.settings.effective_encryption_secret
        if not secret or len(secret.strip()) < 16:
            return None
        token = SecretBox(secret).sign_upload_token(
            {
                "user_id": int(self.user_id or 0),
                "tugas_id": tugas_id,
                "kelas_id": kelas_id,
                "sesi_id": sesi_id,
            },
            ttl_seconds=900,
        )
        base_url = str(self.settings.mcp_public_url).rstrip("/")
        return {
            "status": "awaiting_file",
            "message": (
                "File belum diterima. Gunakan upload_url atau api_upload_endpoint untuk mengunggah tugas langsung ke LMS."
            ),
            "upload_url": f"{base_url}/assignment-upload?{urlencode({'t': token})}",
            "api_upload_endpoint": f"{base_url}/api/assignments/upload",
            "expires_in_seconds": 900,
            "tugas_id": tugas_id,
            "kelas_id": kelas_id,
            "sesi_id": sesi_id,
            "allowed_extensions": sorted(ALLOWED_ASSIGNMENT_EXTENSIONS),
            "max_bytes": DEFAULT_MAX_ASSIGNMENT_BYTES,
            "instructions": (
                "Jika agent bisa mengirim HTTP multipart/form-data, POST fields "
                "(tugas_id, kelas_id, sesi_id, file_tugas) ke api_upload_endpoint dengan Authorization Bearer token. "
                "Jika tidak, tampilkan upload_url ke mahasiswa agar bisa drop/pilih file dan langsung diupload ke LMS."
            ),
        }

    async def submit_assignment(
        self,
        *,
        tugas_id: int,
        kelas_id: int,
        sesi_id: int,
        jenis_tugas: str | None = None,
        link_tugas: str | None = None,
        file_path: str | None = None,
        file_base64: str | None = None,
        file_name: str | None = None,
        file_bytes: bytes | None = None,
        file_url: str | None = None,
        drive_file_id: str | None = None,
    ) -> dict[str, Any]:
        """Submit an assignment (link or file upload)."""
        has_inline_file = bool(
            (file_path and file_path.strip())
            or (file_base64 and file_base64.strip())
            or file_bytes is not None
        )
        has_remote_ref = bool((file_url and file_url.strip()) or (drive_file_id and drive_file_id.strip()))
        mode = jenis_tugas.strip().lower() if (jenis_tugas and jenis_tugas.strip()) else None

        if mode is None:
            if has_inline_file or has_remote_ref:
                mode = "upload"
            elif link_tugas and link_tugas.strip():
                mode = "link"
            else:
                portal = self._build_assignment_upload_portal_response(
                    tugas_id=tugas_id, kelas_id=kelas_id, sesi_id=sesi_id
                )
                if portal is not None:
                    return portal
                mode = "upload"

        if mode == "upload":
            if has_remote_ref and not has_inline_file:
                resolved_name, fetched_bytes = await self._fetch_remote_assignment_bytes(
                    file_url=file_url,
                    drive_file_id=drive_file_id,
                    file_name=file_name,
                )
                return await self.client.submit_assignment(
                    tugas_id=tugas_id,
                    kelas_id=kelas_id,
                    sesi_id=sesi_id,
                    jenis_tugas="upload",
                    file_bytes=fetched_bytes,
                    file_name=resolved_name,
                )
            if not has_inline_file and not has_remote_ref:
                portal = self._build_assignment_upload_portal_response(
                    tugas_id=tugas_id, kelas_id=kelas_id, sesi_id=sesi_id
                )
                if portal is not None:
                    return portal

        return await self.client.submit_assignment(
            tugas_id=tugas_id,
            kelas_id=kelas_id,
            sesi_id=sesi_id,
            jenis_tugas=mode,
            link_tugas=link_tugas,
            file_path=file_path,
            file_base64=file_base64,
            file_name=file_name,
            file_bytes=file_bytes,
        )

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
        """Submit a quiz answer (link or file upload)."""
        return await self.client.submit_quiz(
            kuis_id=kuis_id,
            kelas_id=kelas_id,
            sesi_id=sesi_id,
            submitted_link=submitted_link,
            file_path=file_path,
            file_base64=file_base64,
            file_name=file_name,
        )

    async def post_forum(
        self, *, forum_id: int, kelas_id: int, sesi_id: int, comment: str
    ) -> dict[str, Any]:
        """Post a comment in a class session forum."""
        return await self.client.post_forum(
            forum_id=forum_id,
            kelas_id=kelas_id,
            sesi_id=sesi_id,
            comment=comment,
        )

    async def record_attendance(
        self, *, kelas_id: int, sesi_id: int, qrcode: str | None = None
    ) -> dict[str, Any]:
        """Record student self-attendance or QR-code attendance."""
        return await self.client.record_attendance(
            kelas_id=kelas_id,
            sesi_id=sesi_id,
            qrcode=qrcode,
        )

    async def siakad_get_dashboard(self) -> dict[str, Any]:
        """Fetch SIAKAD student dashboard (IPK, IPS history, bills summary, announcements)."""
        return await self.siakad.get_dashboard()

    async def siakad_get_grades(self) -> dict[str, Any]:
        """Fetch SIAKAD course grades, KHS summary, and EDOM status."""
        return await self.siakad.get_grades()

    async def siakad_get_krs_history(self, periode_id: int | None = None) -> dict[str, Any]:
        """Fetch multi-semester KRS history and periods from SIAKAD."""
        return await self.siakad.get_krs_history(periode_id=periode_id)

    async def siakad_get_krs_plan(self) -> dict[str, Any]:
        """Fetch current-semester KRS registration / Perwalian plan from SIAKAD."""
        return await self.siakad.get_krs_plan()

    async def siakad_get_schedule(self) -> dict[str, Any]:
        """Fetch semester course schedule from SIAKAD."""
        return await self.siakad.get_schedule()

    async def siakad_get_bills(
        self, *, page: int = 1, per_page: int = 30, keyword: str | None = None
    ) -> dict[str, Any]:
        """Fetch paginated student tuition bills from SIAKAD."""
        return await self.siakad.get_bills(page=page, per_page=per_page, keyword=keyword)

    async def siakad_get_bill_detail(self, tagihan_id: int) -> dict[str, Any]:
        """Fetch a single tuition bill and linked payments from SIAKAD."""
        return await self.siakad.get_bill_detail(tagihan_id)

    async def siakad_get_payment_history(
        self,
        *,
        page: int = 1,
        per_page: int = 30,
        keyword: str | None = None,
        payment_id: int | None = None,
    ) -> dict[str, Any]:
        """Fetch student payment history or single payment detail from SIAKAD."""
        if payment_id is not None:
            return await self.siakad.get_payment_detail(payment_id)
        return await self.siakad.get_payment_history(
            page=page, per_page=per_page, keyword=keyword
        )

    async def siakad_get_exam_card_options(self) -> dict[str, Any]:
        """Fetch exam card eligibility and available academic periods from SIAKAD."""
        return await self.siakad.get_exam_card_options()

    async def siakad_get_profile(self) -> dict[str, Any]:
        """Fetch full student biodata from SIAKAD."""
        return await self.siakad.get_profile()

    async def siakad_get_research(self) -> dict[str, Any]:
        """Fetch student research / thesis records from SIAKAD."""
        return await self.siakad.get_research()

    async def submit_exam_permit(
        self,
        *,
        kelas_id: int,
        keterangan: str,
        signature_png_base64: str,
        nim: str | None = None,
        nama_mahasiswa: str | None = None,
    ) -> dict[str, Any]:
        """Submit an exam permit request (Surat Izin Ujian) on LMS."""
        return await self.client.submit_exam_permit(
            kelas_id=kelas_id,
            keterangan=keterangan,
            signature_png_base64=signature_png_base64,
            nim=nim,
            nama_mahasiswa=nama_mahasiswa,
        )

    async def siakad_update_profile(
        self, *, section: ProfileSection, updates: dict[str, Any]
    ) -> dict[str, Any]:
        """Partially update a student biodata section on SIAKAD."""
        return await self.siakad.update_profile_section(section, updates)

    async def siakad_upload_profile_photo(
        self,
        file_path: str | None = None,
        *,
        file_base64: str | None = None,
        file_name: str | None = None,
    ) -> dict[str, Any]:
        """Upload a student profile photo to SIAKAD."""
        return await self.siakad.upload_profile_photo(
            file_path,
            file_base64=file_base64,
            file_name=file_name,
        )

    async def siakad_get_edom(self, kelas_id: int) -> dict[str, Any]:
        """Fetch EDOM questionnaire details for a class on SIAKAD."""
        return await self.siakad.get_edom_detail(kelas_id)

    async def siakad_submit_edom(
        self,
        *,
        kelas_id: int,
        answers: Sequence[EdomAnswerItem | dict[str, Any]],
        saran: str,
        special_answers: Sequence[EdomSpecialAnswerItem | dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Submit EDOM lecturer evaluation responses on SIAKAD."""
        return await self.siakad.submit_edom(
            kelas_id=kelas_id,
            answers=answers,
            saran=saran,
            special_answers=special_answers,
        )

    async def siakad_submit_krs(
        self,
        *,
        mata_kuliah: Sequence[KrsCourseItem | dict[str, Any]],
        keterangan: str = "",
        confirm_submit: bool = False,
    ) -> dict[str, Any]:
        """Validate or submit a KRS course contract on SIAKAD."""
        if not confirm_submit:
            prepared = await self.siakad.prepare_krs_submission(mata_kuliah)
            return {
                "submitted": False,
                "confirmation_required": True,
                "mahasiswa_id": prepared["mahasiswa_id"],
                "total_sks": prepared["total_sks"],
                "maksimal_sks": prepared["maksimal_sks"],
                "selected_courses": prepared["resolved_courses"],
                "keterangan": keterangan.strip(),
                "message": (
                    "Review selected_courses and total_sks, then re-call with "
                    "confirm_submit=True to submit KRS."
                ),
            }
        result = await self.siakad.submit_krs(
            mata_kuliah=mata_kuliah,
            keterangan=keterangan,
        )
        return {"submitted": True, **result}

    async def siakad_get_research_form(self) -> dict[str, Any]:
        """Fetch research proposal submission window and categories on SIAKAD."""
        return await self.siakad.get_research_form()

    async def siakad_submit_research(
        self,
        *,
        judul_penelitian: str,
        kategori: str,
        file_path: str | None = None,
        file_base64: str | None = None,
        file_name: str | None = None,
    ) -> dict[str, Any]:
        """Submit a research / thesis proposal PDF on SIAKAD."""
        return await self.siakad.submit_research(
            judul_penelitian=judul_penelitian,
            kategori=kategori,
            file_path=file_path,
            file_base64=file_base64,
            file_name=file_name,
        )

    async def siakad_get_exam_card(
        self, *, periode_akademik_id: int, jenis_kartu: Literal["UTS", "UAS"]
    ) -> dict[str, Any]:
        """Generate UTS/UAS exam card preview data on SIAKAD."""
        return await self.siakad.get_exam_card(
            periode_akademik_id=periode_akademik_id,
            jenis_kartu=jenis_kartu,
        )

    async def siakad_download_dhs(
        self,
        *,
        semesters: Sequence[int] | None = None,
        filename: str | None = None,
    ) -> dict[str, Any]:
        """Download Daftar Hasil Studi (DHS) report from SIAKAD."""
        if not self.remote_http_mode:
            return await self.siakad.download_dhs(
                semesters=semesters,
                filename=filename,
            )

        if self.drive_client is None:
            raise LmsValidationError(
                "Penyimpanan Google Drive belum dikonfigurasi pada server HTTP ini "
                "(atur GoogleDrive__TokenJson dan GoogleDrive__FolderId di environment)."
            )

        raw_bytes, resolved_name, content_type = await self.siakad.fetch_dhs_bytes(
            semesters=semesters,
            max_bytes=self.settings.google_drive_max_upload_bytes,
            target_filename=filename,
        )
        return await self.drive_client.upload_file(
            raw_bytes=raw_bytes,
            filename=resolved_name,
            content_type=content_type,
            user_id=self.user_id,
            oauth_email=self.oauth_email,
        )

    async def siakad_get_payment_form(self, tagihan_id: int) -> dict[str, Any]:
        """Fetch payment submission form options for an invoice on SIAKAD."""
        return await self.siakad.get_payment_form(tagihan_id)

    async def siakad_submit_payment(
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
        confirm_submit: bool = False,
    ) -> dict[str, Any]:
        """Validate or submit a tuition payment confirmation on SIAKAD."""
        if not confirm_submit:
            prepared = await self.siakad.prepare_payment(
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
            proof_filename = prepared.pop("proof_filename")
            return {
                "submitted": False,
                "confirmation_required": True,
                **prepared,
                "file_bukti": proof_filename,
                "message": (
                    "Review payment allocations and total_bayar, then re-call with "
                    "confirm_submit=True to submit."
                ),
            }
        result = await self.siakad.submit_payment(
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
        return {"submitted": True, **result}

    async def siakad_cancel_payment(
        self, *, payment_id: int, confirm_cancel: bool = False
    ) -> dict[str, Any]:
        """Inspect or cancel an unconfirmed payment record on SIAKAD."""
        if not confirm_cancel:
            detail = await self.siakad.get_payment_detail(payment_id)
            return {
                "cancelled": False,
                "confirmation_required": True,
                "payment_id": payment_id,
                "transaksi_keuangan": detail.get("transaksi_keuangan"),
                "message": (
                    "Cancelling permanently deletes this unconfirmed payment record. "
                    "Re-call with confirm_cancel=True to proceed."
                ),
            }
        result = await self.siakad.cancel_payment(payment_id)
        return {"cancelled": True, "payment_id": payment_id, **result}


_APP_SETTINGS_TTL_SECONDS = 60.0


class ToolkitManager:
    """Routes each MCP tool request to an isolated per-user or owner LmsToolkit."""

    def __init__(
        self,
        settings: Settings | None = None,
        *,
        db: AppDatabase | None = None,
        drive_client: GoogleDriveClient | None = None,
    ) -> None:
        self.settings = settings or Settings()
        self.db = db
        if drive_client is not None:
            self.drive_client: GoogleDriveClient | None = drive_client
        elif self.settings.google_drive_enabled:
            assert self.settings.google_drive_token_json is not None
            assert self.settings.google_drive_folder_id is not None
            self.drive_client = GoogleDriveClient(
                token_json=self.settings.google_drive_token_json,
                root_folder_id=self.settings.google_drive_folder_id,
                max_upload_bytes=self.settings.google_drive_max_upload_bytes,
            )
        else:
            self.drive_client = None

        self._lock = asyncio.Lock()
        self._settings_lock = asyncio.Lock()
        self._last_settings_sync: float = 0.0
        self._local_toolkit: LmsToolkit | None = None
        self._static_toolkit: LmsToolkit | None = None
        self._owner_user_id: int | None = None
        self._user_toolkits: OrderedDict[tuple[int, bool], LmsToolkit] = OrderedDict()

    async def sync_app_settings(self, *, force: bool = False) -> None:
        """Load runtime portal and RAG settings from PostgreSQL mcp_app_settings with TTL cache."""
        if self.db is None:
            return
        now = time.monotonic()
        if not force and (now - self._last_settings_sync) < _APP_SETTINGS_TTL_SECONDS:
            return
        async with self._settings_lock:
            now = time.monotonic()
            if not force and (now - self._last_settings_sync) < _APP_SETTINGS_TTL_SECONDS:
                return
            db_values = await self.db.load_app_settings()
            if db_values:
                self.settings.apply_db_app_settings(db_values)
            self._last_settings_sync = time.monotonic()
            for tk in self._user_toolkits.values():
                tk.sync_runtime_urls()
            if self._local_toolkit is not None:
                self._local_toolkit.sync_runtime_urls()
            if self._static_toolkit is not None:
                self._static_toolkit.sync_runtime_urls()

    def _get_local_toolkit(self) -> LmsToolkit:
        if self._local_toolkit is None:
            remote_mode = self.settings.mcp_transport != "stdio"
            self._local_toolkit = LmsToolkit(
                self.settings,
                user_id=0,
                remote_http_mode=remote_mode,
                allowed_upload_dir=self.settings.download_dir if remote_mode else None,
                drive_client=self.drive_client if remote_mode else None,
            )
        return self._local_toolkit

    def _get_static_toolkit(self) -> LmsToolkit:
        if self._static_toolkit is None:
            self._static_toolkit = LmsToolkit(
                self.settings,
                user_id=0,
                remote_http_mode=True,
                allowed_upload_dir=self.settings.download_dir,
                drive_client=self.drive_client,
            )
        return self._static_toolkit

    async def _get_owner_toolkit(self, *, remote_mode: bool) -> LmsToolkit:
        if self.db is None:
            return self._get_static_toolkit() if remote_mode else self._get_local_toolkit()
        if self._owner_user_id is None:
            owner = await self.db.get_or_create_owner_user()
            self._owner_user_id = owner.id
        return await self.get_toolkit_for_user_id(
            self._owner_user_id,
            remote_http_mode=remote_mode,
        )

    async def get_toolkit_for_user_id(
        self, user_id: int, *, remote_http_mode: bool = True
    ) -> LmsToolkit:
        """Resolve or create an isolated LmsToolkit strictly bound to user_id."""
        if self.db is None:
            if user_id == 0:
                return self._get_static_toolkit() if remote_http_mode else self._get_local_toolkit()
            raise RuntimeError("Database backend is not initialized for multi-user mode.")

        await self.sync_app_settings()
        user = await self.db.get_user_by_id(user_id)
        if user is None:
            raise PermissionError("Authenticated user not found.")

        evicted: LmsToolkit | None = None
        cache_key = (user.id, remote_http_mode)
        async with self._lock:
            cached = self._user_toolkits.get(cache_key)
            if cached is not None:
                self._user_toolkits.move_to_end(cache_key)
                cached.sync_runtime_urls()
                if self.settings.mcp_stateless_http:
                    await cached.refresh_sessions()
                return cached

            user_dl_dir = _user_download_subdir(self.settings.download_dir, user.id)
            toolkit = LmsToolkit(
                self.settings,
                store=PostgresAsyncSessionStore(self.db, user.id),
                credentials=PostgresCredentialProvider(
                    self.db,
                    user.id,
                    fallback_email=user.lms_email
                    or (None if user.oauth_email == "owner@local.mcp" else user.oauth_email),
                ),
                user_id=user.id,
                oauth_email=user.oauth_email,
                download_dir=user_dl_dir,
                allowed_upload_dir=user_dl_dir if remote_http_mode else None,
                remote_http_mode=remote_http_mode,
                drive_client=self.drive_client if remote_http_mode else None,
                rag_store=DatabaseRagStoreAdapter(self.db, user.id),
                file_store=DatabaseLmsFileStoreAdapter(self.db, user.id),
            )
            self._user_toolkits[cache_key] = toolkit
            if len(self._user_toolkits) > _MAX_CACHED_TOOLKITS:
                _, evicted = self._user_toolkits.popitem(last=False)

        if evicted is not None:
            await evicted.aclose()
        return toolkit

    async def get_toolkit_for_token(self, token: AccessToken | None) -> LmsToolkit:
        """Resolve the isolated LmsToolkit for the current MCP request's AccessToken."""
        await self.sync_app_settings()
        if token is None:
            if self.settings.mcp_transport == "stdio" or self.settings.mcp_allow_unauthenticated:
                remote_mode = self.settings.mcp_transport != "stdio"
                return await self._get_owner_toolkit(remote_mode=remote_mode)
            raise PermissionError("Authentication required for HTTP MCP requests.")

        if token.subject == "static-bearer":
            return await self._get_owner_toolkit(remote_mode=True)

        if self.db is None:
            raise RuntimeError("Database backend is required for OAuth users.")

        claims = token.claims or {}
        raw_uid = claims.get("uid")
        user_id: int | None = int(raw_uid) if raw_uid is not None else None
        if user_id is None and token.subject:
            user = await self.db.get_user_by_oauth_email(token.subject)
            if user is not None:
                user_id = user.id

        if user_id is None:
            raise PermissionError("Unable to resolve OAuth user record.")

        return await self.get_toolkit_for_user_id(user_id)

    async def get_current_toolkit(self) -> LmsToolkit:
        """Resolve LmsToolkit from the active MCP auth_context_var."""
        return await self.get_toolkit_for_token(get_access_token())

    async def aclose(self) -> None:
        """Close all cached HTTP client pools."""
        async with self._lock:
            toolkits: list[LmsToolkit] = list(self._user_toolkits.values())
            self._user_toolkits.clear()
            if self._local_toolkit is not None:
                toolkits.append(self._local_toolkit)
                self._local_toolkit = None
            if self._static_toolkit is not None:
                toolkits.append(self._static_toolkit)
                self._static_toolkit = None
        for tk in toolkits:
            await tk.aclose()
        if self.drive_client is not None:
            await self.drive_client.aclose()


_active_toolkit_manager_var: contextvars.ContextVar[ToolkitManager | None] = (
    contextvars.ContextVar("active_toolkit_manager", default=None)
)


def get_active_toolkit_manager() -> ToolkitManager | None:
    """Return the per-app ToolkitManager bound to the active ASGI HTTP request, if any."""
    return _active_toolkit_manager_var.get()


def set_active_toolkit_manager(
    manager: ToolkitManager,
) -> contextvars.Token[ToolkitManager | None]:
    """Bind a ToolkitManager to the current asyncio request context."""
    return _active_toolkit_manager_var.set(manager)


def reset_active_toolkit_manager(
    token: contextvars.Token[ToolkitManager | None],
) -> None:
    """Restore the previous ToolkitManager binding."""
    _active_toolkit_manager_var.reset(token)
