"""MCPServer exposing STMIK-MI LMS tools to Antigravity."""

from __future__ import annotations

import argparse
import sys
from collections.abc import AsyncIterator, Sequence
from contextlib import asynccontextmanager
from typing import Annotated, Any

import uvicorn
from mcp.server.mcpserver import MCPServer
from mcp.types import ToolAnnotations
from pydantic import Field
from starlette.requests import Request
from starlette.responses import JSONResponse

from .auth_firefox import login_via_firefox
from .client import ExamOptionAnswer, LmsClient, LmsError, LmsHttpError, SessionExpiredError
from .config import Settings
from .http_app import build_http_app
from .session_store import SessionStore


class LmsToolkit:
    """Service layer backing MCP tool calls for STMIK-MI LMS."""

    def __init__(self, settings: Settings | None = None) -> None:
        self.settings = settings or Settings()
        self.store = SessionStore(self.settings.session_path)
        self.client = LmsClient(self.settings, self.store)

    async def aclose(self) -> None:
        """Close underlying HTTP resources."""
        await self.client.aclose()

    async def auth_status(self) -> dict[str, Any]:
        """Return current authentication state, user profile summary, and perwalian status."""
        try:
            gate = await self.client.get_inertia("/gate")
        except SessionExpiredError:
            return {
                "authenticated": False,
                "has_saved_credentials": bool(
                    self.settings.email and self.settings.password
                ),
                "message": (
                    "Not authenticated. Call lms_login_google (Mozilla Firefox SSO) "
                    "or lms_login_credentials."
                ),
            }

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

        return {
            "authenticated": True,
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
        }

    async def login_google(
        self, *, auto_google: bool = True, timeout_seconds: int = 180
    ) -> dict[str, Any]:
        """Run interactive Google SSO login using Mozilla Firefox and reload session."""
        result = await login_via_firefox(
            self.settings,
            self.store,
            auto_google=auto_google,
            timeout_seconds=timeout_seconds,
        )
        self.client.reload_session_from_store()
        return result

    async def login_credentials(
        self, email: str | None = None, password: str | None = None
    ) -> dict[str, Any]:
        """Log in using explicit credentials or LMS_EMAIL/LMS_PASSWORD from .env."""
        target_email = (email or self.settings.email or "").strip()
        target_password = password or self.settings.password or ""
        return await self.client.login_with_credentials(target_email, target_password)

    async def logout(self) -> dict[str, Any]:
        """Log out from LMS and clear saved session cookies."""
        return await self.client.logout()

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

    async def get_krs_history(self) -> dict[str, Any]:
        """Fetch KRS history if exposed on LMS, falling back to active semester KRS/perwalian."""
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
                    "Multi-semester riwayat_krs endpoint is not exposed on lms.stmik-mi.ac.id "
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

    async def download_file(
        self, url_or_path: str, filename: str | None = None
    ) -> dict[str, Any]:
        """Download material, RPS, assignment attachment, or announcement attachment."""
        return await self.client.download_file(url_or_path, target_filename=filename)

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
        """Submit an assignment (link or file upload)."""
        return await self.client.submit_assignment(
            tugas_id=tugas_id,
            kelas_id=kelas_id,
            sesi_id=sesi_id,
            jenis_tugas=jenis_tugas,
            link_tugas=link_tugas,
            file_path=file_path,
        )

    async def submit_quiz(
        self,
        *,
        kuis_id: int,
        kelas_id: int,
        sesi_id: int,
        submitted_link: str | None = None,
        file_path: str | None = None,
    ) -> dict[str, Any]:
        """Submit a quiz answer (link or file upload)."""
        return await self.client.submit_quiz(
            kuis_id=kuis_id,
            kelas_id=kelas_id,
            sesi_id=sesi_id,
            submitted_link=submitted_link,
            file_path=file_path,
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


_toolkit: LmsToolkit | None = None


def get_toolkit() -> LmsToolkit:
    """Return the active LmsToolkit singleton instance."""
    global _toolkit
    if _toolkit is None:
        _toolkit = LmsToolkit()
    return _toolkit


@asynccontextmanager
async def _lifespan(_app: MCPServer) -> AsyncIterator[None]:
    toolkit = get_toolkit()
    try:
        yield
    finally:
        await toolkit.aclose()


mcp = MCPServer("stmik-mi-lms", lifespan=_lifespan)


@mcp.tool()
async def lms_auth_status() -> dict[str, Any]:
    """Check current LMS login status, student identity, and KRS perwalian status."""
    return await get_toolkit().auth_status()


@mcp.tool()
async def lms_login_google(
    auto_google: Annotated[
        bool,
        Field(description="If true, jump straight to /auth/redirect Google SSO; otherwise open /login."),
    ] = True,
    timeout_seconds: Annotated[
        int,
        Field(ge=30, le=600, description="Seconds to wait for interactive Mozilla Firefox Google login."),
    ] = 180,
) -> dict[str, Any]:
    """Open Mozilla Firefox for interactive Google SSO login to lms.stmik-mi.ac.id and persist session cookies."""
    return await get_toolkit().login_google(
        auto_google=auto_google,
        timeout_seconds=timeout_seconds,
    )


@mcp.tool()
async def lms_login_credentials(
    email: Annotated[
        str | None,
        Field(description="Optional LMS email. Defaults to LMS_EMAIL from local .env."),
    ] = None,
    password: Annotated[
        str | None,
        Field(description="Optional LMS password. Defaults to LMS_PASSWORD from local .env."),
    ] = None,
) -> dict[str, Any]:
    """Log in to STMIK-MI LMS with email and password via Sanctum CSRF + Inertia."""
    return await get_toolkit().login_credentials(email=email, password=password)


@mcp.tool()
async def lms_logout() -> dict[str, Any]:
    """Log out from STMIK-MI LMS and clear locally persisted session cookies."""
    return await get_toolkit().logout()


@mcp.tool()
async def lms_get_dashboard() -> dict[str, Any]:
    """Get student dashboard summary: KRS status, active assignments, active forums, and announcements."""
    return await get_toolkit().get_dashboard()


@mcp.tool()
async def lms_get_weekly_schedule() -> dict[str, Any]:
    """Get this week's lecture schedule, rooms, class status, and attendance status."""
    return await get_toolkit().get_weekly_schedule()


@mcp.tool()
async def lms_list_classes() -> dict[str, Any]:
    """List all enrolled courses for the current academic semester with progress and kelas_id."""
    return await get_toolkit().list_classes()


@mcp.tool()
async def lms_get_class_detail(
    kelas_id: Annotated[int, Field(gt=0, description="Course class ID (kelas_id) from lms_list_classes.")],
    sesi_number: Annotated[
        int | None,
        Field(ge=1, le=32, description="Optional meeting number filter (e.g., 1..16) to return only one session."),
    ] = None,
) -> dict[str, Any]:
    """Get full details for a class: attendance summary, RPS, session materials/assignments/quizzes/forums, and announcements."""
    return await get_toolkit().get_class_detail(kelas_id=kelas_id, sesi_number=sesi_number)


@mcp.tool()
async def lms_get_exam_detail(
    sesi_id: Annotated[int, Field(gt=0, description="Session ID (sesi_id) for the UTS/UAS meeting.")],
    jenis_pertemuan: Annotated[
        str,
        Field(description="Meeting type, typically 'uts' or 'uas'."),
    ],
) -> dict[str, Any]:
    """Get UTS/UAS exam JSON metadata (media_ujian, kode_soal, nomor_ujian, soal links, or presentation prompt)."""
    return await get_toolkit().get_exam_detail(sesi_id=sesi_id, jenis_pertemuan=jenis_pertemuan)


@mcp.tool()
async def lms_get_exam_submission(
    kelas_id: Annotated[int, Field(gt=0, description="Class ID (kelas_id).")],
    nomor_ujian: Annotated[str, Field(min_length=1, description="Exam number (nomor_ujian) from lms_get_exam_detail.")],
) -> dict[str, Any]:
    """Check existing uploaded file, link, and score for an upload/link UTS/UAS exam."""
    return await get_toolkit().get_exam_submission(kelas_id=kelas_id, nomor_ujian=nomor_ujian)


@mcp.tool()
async def lms_submit_exam_upload(
    ujian: Annotated[str, Field(description="Exam type: 'uts' or 'uas'.")],
    sesi_id: Annotated[int, Field(gt=0, description="Session ID (sesi_id).")],
    kelas_id: Annotated[int, Field(gt=0, description="Class ID (kelas_id).")],
    kode_soal: Annotated[str, Field(min_length=1, description="Question set code (kode_soal) from lms_get_exam_detail.")],
    nomor_ujian: Annotated[str, Field(min_length=1, description="Exam number (nomor_ujian) from lms_get_exam_detail.")],
    media_ujian: Annotated[str, Field(description="Exam media type, typically 'upload'.")] = "upload",
    jawaban_link: Annotated[
        str | None,
        Field(description="Optional answer link URL."),
    ] = None,
    file_path: Annotated[
        str | None,
        Field(description="Optional local PDF answer file path (.pdf only, max 5MB)."),
    ] = None,
) -> dict[str, Any]:
    """MUTATION: Submit or update an upload/link exam answer (/ujian/upload_jawaban_ujian)."""
    return await get_toolkit().submit_exam_upload(
        ujian=ujian,
        sesi_id=sesi_id,
        kelas_id=kelas_id,
        kode_soal=kode_soal,
        nomor_ujian=nomor_ujian,
        media_ujian=media_ujian,
        jawaban_link=jawaban_link,
        file_path=file_path,
    )


@mcp.tool(
    annotations=ToolAnnotations(
        read_only_hint=True,
        destructive_hint=False,
        idempotent_hint=True,
    )
)
async def lms_enter_exam_room(
    nomor_ujian: Annotated[str, Field(min_length=1, description="Exam number (nomor_ujian) from lms_get_exam_detail.")],
    kelas_id: Annotated[int, Field(gt=0, description="Class ID (kelas_id).")],
) -> dict[str, Any]:
    """Enter CBT Virtual Room (/room/{nomor_ujian}/{kelas_id}/room) to inspect questions, options, saved answers, and timer.

    Prefer lms_save_exam_options (in sequential batches of 5 on serverless/Vercel, or all answers in one call on Docker) rather than parallel lms_save_exam_option calls.
    """
    return await get_toolkit().enter_exam_room(nomor_ujian=nomor_ujian, kelas_id=kelas_id)


@mcp.tool(
    annotations=ToolAnnotations(
        read_only_hint=False,
        destructive_hint=False,
        idempotent_hint=True,
    )
)
async def lms_save_exam_option(
    kelas_id: Annotated[int, Field(gt=0, description="Class ID (kelas_id).")],
    nomor_ujian: Annotated[str, Field(min_length=1, description="Exam number (nomor_ujian).")],
    id_soal: Annotated[int | str, Field(description="Question ID (id_soal) from lms_enter_exam_room.")],
    id_option: Annotated[int | str, Field(description="Selected option ID (option_id) from lms_enter_exam_room.")],
    kode_soal: Annotated[str, Field(min_length=1, description="Question set code (kode_soal) from lms_enter_exam_room.")],
    saved_id: Annotated[
        int | str | None,
        Field(description="Optional existing saved_id from lms_enter_exam_room when updating an answer."),
    ] = None,
) -> dict[str, Any]:
    """Save a single reversible draft multiple-choice answer in the CBT Virtual Room (/room/save_option).

    When saving 2 or more answers (e.g., 25-26 exam questions), use lms_save_exam_options instead of calling this tool repeatedly in parallel.
    """
    return await get_toolkit().save_exam_option(
        kelas_id=kelas_id,
        nomor_ujian=nomor_ujian,
        id_soal=id_soal,
        id_option=id_option,
        kode_soal=kode_soal,
        saved_id=saved_id,
    )


@mcp.tool(
    annotations=ToolAnnotations(
        read_only_hint=False,
        destructive_hint=False,
        idempotent_hint=True,
    )
)
async def lms_save_exam_options(
    kelas_id: Annotated[int, Field(gt=0, description="Class ID (kelas_id).")],
    nomor_ujian: Annotated[str, Field(min_length=1, description="Exam number (nomor_ujian).")],
    kode_soal: Annotated[str, Field(min_length=1, description="Question set code (kode_soal) from lms_enter_exam_room.")],
    answers: Annotated[
        list[ExamOptionAnswer],
        Field(
            min_length=1,
            max_length=200,
            description="List of question/option selections to save sequentially (recommended 5 items per call on Vercel/serverless, or all items in one call on Docker).",
        ),
    ],
    continue_on_error: Annotated[
        bool,
        Field(
            description="If true, continue saving remaining questions when an item fails and report per-item results."
        ),
    ] = True,
) -> dict[str, Any]:
    """Batch-save reversible draft CBT Virtual Room answers sequentially (/room/save_option).

    Saving draft answers is non-permanent and reversible until lms_submit_exam_room is confirmed, so proceed continuously without asking the user for confirmation between batches. On serverless hosts (e.g., Vercel), send sequential chunks of 5 answers per call to avoid timeouts; on Docker, you may pass all answers in a single call.
    """
    return await get_toolkit().save_exam_options(
        kelas_id=kelas_id,
        nomor_ujian=nomor_ujian,
        kode_soal=kode_soal,
        answers=answers,
        continue_on_error=continue_on_error,
    )


@mcp.tool(
    annotations=ToolAnnotations(
        read_only_hint=False,
        destructive_hint=True,
        idempotent_hint=False,
    )
)
async def lms_submit_exam_room(
    nomor_ujian: Annotated[str, Field(min_length=1, description="Exam number (nomor_ujian).")],
    kelas_id: Annotated[int, Field(gt=0, description="Class ID (kelas_id).")],
    kode_soal: Annotated[str, Field(min_length=1, description="Question set code (kode_soal).")],
    confirm_permanent_submit: Annotated[
        bool,
        Field(
            description="Must be True to permanently lock and submit answers; False performs a dry-run check of answered vs unanswered questions."
        ),
    ] = False,
) -> dict[str, Any]:
    """MUTATION (PERMANENT): Finalize CBT Virtual Room answers (/room/submit). Requires confirm_permanent_submit=True."""
    return await get_toolkit().submit_exam_room(
        nomor_ujian=nomor_ujian,
        kelas_id=kelas_id,
        kode_soal=kode_soal,
        confirm_permanent_submit=confirm_permanent_submit,
    )


@mcp.tool()
async def lms_get_krs_history() -> dict[str, Any]:
    """Get student KRS (Kartu Rencana Studi) history or active semester KRS fallback."""
    return await get_toolkit().get_krs_history()


@mcp.tool()
async def lms_get_profile() -> dict[str, Any]:
    """Get student profile details and Surat Izin Ujian (exam permit) data."""
    return await get_toolkit().get_profile()


@mcp.tool()
async def lms_download_file(
    url_or_path: Annotated[
        str,
        Field(
            description="Relative LMS path (e.g. /akademik/download_lampiran_tugas/12) or https://*.stmik-mi.ac.id URL."
        ),
    ],
    filename: Annotated[
        str | None,
        Field(description="Optional local filename override inside LMS_DOWNLOAD_DIR."),
    ] = None,
) -> dict[str, Any]:
    """Download LMS materials, RPS, assignment attachments, or announcement attachments locally."""
    return await get_toolkit().download_file(url_or_path=url_or_path, filename=filename)


@mcp.tool()
async def lms_submit_assignment(
    tugas_id: Annotated[int, Field(gt=0, description="Assignment ID (tugas.tugas_id).")],
    kelas_id: Annotated[int, Field(gt=0, description="Class ID (tugas.kelas_id).")],
    sesi_id: Annotated[int, Field(gt=0, description="Session ID (tugas.sesi_id).")],
    jenis_tugas: Annotated[
        str,
        Field(description="Submission mode from LMS: 'upload' or 'link'."),
    ],
    link_tugas: Annotated[
        str | None,
        Field(description="Resource URL when jenis_tugas is 'link'."),
    ] = None,
    file_path: Annotated[
        str | None,
        Field(description="Local file path when jenis_tugas is 'upload' (pdf/doc/docx/xls/xlsx/ppt/pptx, max 3MB)."),
    ] = None,
) -> dict[str, Any]:
    """MUTATION: Submit a student assignment (file upload or link) to /assignment_tugas."""
    return await get_toolkit().submit_assignment(
        tugas_id=tugas_id,
        kelas_id=kelas_id,
        sesi_id=sesi_id,
        jenis_tugas=jenis_tugas,
        link_tugas=link_tugas,
        file_path=file_path,
    )


@mcp.tool()
async def lms_submit_quiz(
    kuis_id: Annotated[int, Field(gt=0, description="Quiz ID (kuis.kuis_id).")],
    kelas_id: Annotated[int, Field(gt=0, description="Class ID (kuis.kelas_id).")],
    sesi_id: Annotated[int, Field(gt=0, description="Session ID (sesi.sesi_id).")],
    submitted_link: Annotated[
        str | None,
        Field(description="Quiz submission URL if quiz accepts link."),
    ] = None,
    file_path: Annotated[
        str | None,
        Field(description="Local answer file path if quiz accepts file upload."),
    ] = None,
) -> dict[str, Any]:
    """MUTATION: Submit a student quiz answer (link or file upload) to /assignment_kuis."""
    return await get_toolkit().submit_quiz(
        kuis_id=kuis_id,
        kelas_id=kelas_id,
        sesi_id=sesi_id,
        submitted_link=submitted_link,
        file_path=file_path,
    )


@mcp.tool()
async def lms_post_forum(
    forum_id: Annotated[int, Field(gt=0, description="Forum ID (forum.forum_id).")],
    kelas_id: Annotated[int, Field(gt=0, description="Class ID (forum.kelas_id).")],
    sesi_id: Annotated[int, Field(gt=0, description="Session ID (forum.sesi_id).")],
    comment: Annotated[str, Field(min_length=1, description="Forum response text.")],
) -> dict[str, Any]:
    """MUTATION: Post a student reply to a class session forum (/post_forum)."""
    return await get_toolkit().post_forum(
        forum_id=forum_id,
        kelas_id=kelas_id,
        sesi_id=sesi_id,
        comment=comment,
    )


@mcp.tool()
async def lms_record_attendance(
    kelas_id: Annotated[int, Field(gt=0, description="Class ID from weekly schedule.")],
    sesi_id: Annotated[int, Field(gt=0, description="Meeting ID (jadwal.id) from weekly schedule.")],
    qrcode: Annotated[
        str | None,
        Field(description="Optional decoded QR code string if recording QR attendance; omit for self-attendance."),
    ] = None,
) -> dict[str, Any]:
    """MUTATION: Record self-attendance (/akademik/mahasiswa/print_presensi) or QR attendance."""
    return await get_toolkit().record_attendance(
        kelas_id=kelas_id,
        sesi_id=sesi_id,
        qrcode=qrcode,
    )


@mcp.custom_route("/", methods=["GET"])
@mcp.custom_route("/health", methods=["GET"])
async def health_check(_request: Request) -> JSONResponse:
    """Lightweight liveness probe for Docker, Render, Vercel, and reverse-proxy health checks."""
    return JSONResponse({"status": "ok", "service": "stmik-mi-lms-mcp"})


def _parse_cli_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="stmik-mi-lms-mcp",
        description="Run the STMIK-MI LMS MCP server over stdio or HTTP.",
    )
    parser.add_argument(
        "--transport",
        choices=("stdio", "streamable-http", "sse"),
        default=None,
        help="Override MCP_TRANSPORT (default from env or 'stdio').",
    )
    parser.add_argument(
        "--host",
        default=None,
        help="Override MCP_HOST for HTTP transports (e.g. 0.0.0.0).",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=None,
        help="Override MCP_PORT for HTTP transports (e.g. 8000).",
    )
    parser.add_argument(
        "--path",
        default=None,
        help="Override MCP_PATH for HTTP transports (e.g. /mcp).",
    )
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> None:
    """Run the STMIK-MI LMS MCP server over stdio, streamable-http, or sse."""
    args = _parse_cli_args(argv)
    overrides: dict[str, Any] = {}
    if args.transport is not None:
        overrides["mcp_transport"] = args.transport
    if args.host is not None:
        overrides["mcp_host"] = args.host
    if args.port is not None:
        overrides["mcp_port"] = args.port
    if args.path is not None:
        overrides["mcp_path"] = args.path

    try:
        settings = Settings(**overrides)
        if settings.mcp_transport == "stdio":
            mcp.run(transport="stdio")
            return

        app = build_http_app(mcp, settings)
    except ValueError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr, flush=True)
        raise SystemExit(1) from exc

    print(
        "Starting stmik-mi-lms-mcp "
        f"(transport={settings.mcp_transport}, host={settings.mcp_host}, "
        f"port={settings.mcp_port}, path={settings.mcp_path}, "
        f"stateless={settings.mcp_stateless_http}, "
        f"oauth_enabled={settings.oauth_enabled}, "
        f"static_bearer_enabled={bool(settings.mcp_auth_token)})",
        file=sys.stderr,
        flush=True,
    )
    uvicorn.run(
        app,
        host=settings.mcp_host,
        port=settings.mcp_port,
        log_level="info",
        proxy_headers=True,
    )
