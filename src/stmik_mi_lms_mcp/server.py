"""MCPServer exposing STMIK-MI LMS and SIAKAD tools over stdio and remote HTTP."""

from __future__ import annotations

import argparse
import asyncio
import base64
import json
import mimetypes
import sys
from collections.abc import AsyncIterator, Sequence
from contextlib import asynccontextmanager
from typing import Annotated, Any, Literal
from urllib.parse import unquote

import uvicorn
from mcp.server.mcpserver import MCPServer
from mcp.types import (
    BlobResourceContents,
    CallToolResult,
    EmbeddedResource,
    ResourceLink,
    TextContent,
    ToolAnnotations,
)
from pydantic import Field
from starlette.requests import Request
from starlette.responses import JSONResponse

from .auth_firefox import FirefoxAuthService
from .client import (
    EdomAnswerItem,
    EdomSpecialAnswerItem,
    ExamOptionAnswer,
    KrsCourseItem,
    PaymentAllocationItem,
)
from .config import Settings
from .db import PostgresDatabase
from .doc_reader import OcrMode
from .rag import RagSourceKind, SearchMode
from .toolkit import (
    DownloadDelivery,
    DownloadKind,
    LmsToolkit,
    ProfileSection,
    ToolkitManager,
    get_active_toolkit_manager,
)

_toolkit: LmsToolkit | None = None
_stdio_db: PostgresDatabase | None = None
_stdio_manager: ToolkitManager | None = None


def get_toolkit() -> LmsToolkit:
    """Return the fallback local LmsToolkit singleton instance (when no DB configured)."""
    global _toolkit
    if _toolkit is None:
        _toolkit = LmsToolkit()
    return _toolkit


async def _resolve_toolkit() -> LmsToolkit:
    """Resolve isolated per-user toolkit in HTTP mode, or DB owner / local toolkit in stdio."""
    global _stdio_db, _stdio_manager
    manager = get_active_toolkit_manager()
    if manager is not None:
        return await manager.get_current_toolkit()

    if _stdio_manager is not None:
        return await _stdio_manager._get_owner_toolkit(remote_mode=False)

    settings = Settings()
    if settings.database_url:
        _stdio_db = PostgresDatabase(settings)
        await _stdio_db.ensure_schema()
        _stdio_manager = ToolkitManager(settings, db=_stdio_db)
        await _stdio_manager.sync_app_settings(force=True)
        return await _stdio_manager._get_owner_toolkit(remote_mode=False)

    return get_toolkit()


@asynccontextmanager
async def _lifespan(_app: MCPServer) -> AsyncIterator[None]:
    global _stdio_db, _stdio_manager
    try:
        yield
    finally:
        if _stdio_manager is not None:
            await _stdio_manager.aclose()
            _stdio_manager = None
        if _stdio_db is not None:
            await _stdio_db.close()
            _stdio_db = None
        if _toolkit is not None:
            await _toolkit.aclose()


mcp = MCPServer("stmik-mi-lms", lifespan=_lifespan)

_READ_ONLY_TOOL = ToolAnnotations(
    read_only_hint=True,
    destructive_hint=False,
    idempotent_hint=True,
)
_IDEMPOTENT_WRITE_TOOL = ToolAnnotations(
    read_only_hint=False,
    destructive_hint=False,
    idempotent_hint=True,
)
_NON_IDEMPOTENT_WRITE_TOOL = ToolAnnotations(
    read_only_hint=False,
    destructive_hint=False,
    idempotent_hint=False,
)
_DESTRUCTIVE_WRITE_TOOL = ToolAnnotations(
    read_only_hint=False,
    destructive_hint=True,
    idempotent_hint=False,
)


@mcp.tool(annotations=_READ_ONLY_TOOL)
async def lms_auth_status() -> dict[str, Any]:
    """Check current LMS and SIAKAD login status, student identity, and KRS perwalian status."""
    return await (await _resolve_toolkit()).auth_status()


@mcp.tool(annotations=_NON_IDEMPOTENT_WRITE_TOOL)
async def lms_login_google(
    auto_google: Annotated[
        bool,
        Field(description="If true, jump straight to /auth/redirect Google SSO; otherwise open /login."),
    ] = True,
    timeout_seconds: Annotated[
        int,
        Field(ge=30, le=600, description="Seconds to wait for interactive Mozilla Firefox Google login."),
    ] = 180,
    service: Annotated[
        FirefoxAuthService,
        Field(description="Portal(s) to authenticate via Google SSO: 'lms', 'siakad', or 'both' (default)."),
    ] = "both",
) -> dict[str, Any]:
    """Open Mozilla Firefox for interactive Google SSO login to LMS and/or SIAKAD (local stdio mode only)."""
    return await (await _resolve_toolkit()).login_google(
        auto_google=auto_google,
        timeout_seconds=timeout_seconds,
        service=service,
    )


@mcp.tool(annotations=_IDEMPOTENT_WRITE_TOOL)
async def lms_login_credentials(
    email: Annotated[
        str | None,
        Field(
            description="Optional LMS/SIAKAD email. Defaults to your linked email stored in PostgreSQL."
        ),
    ] = None,
    password: Annotated[
        str | None,
        Field(
            description="LMS/SIAKAD password. Stored encrypted per OAuth user when save_credentials=True."
        ),
    ] = None,
    target: Annotated[
        Literal["lms", "siakad", "both"],
        Field(description="Portal(s) to log into: 'lms', 'siakad', or 'both' (default)."),
    ] = "both",
    save_credentials: Annotated[
        bool,
        Field(description="Persist verified credentials encrypted in PostgreSQL for auto-reauth in OAuth mode."),
    ] = True,
) -> dict[str, Any]:
    """Log in to STMIK-MI LMS and/or SIAKAD with email and password via Sanctum CSRF + Inertia."""
    return await (await _resolve_toolkit()).login_credentials(
        email=email,
        password=password,
        target=target,
        save_credentials=save_credentials,
    )


@mcp.tool(annotations=_IDEMPOTENT_WRITE_TOOL)
async def lms_logout(
    target: Annotated[
        Literal["lms", "siakad", "both"],
        Field(description="Portal(s) to log out from: 'lms', 'siakad', or 'both' (default)."),
    ] = "both",
    forget_credentials: Annotated[
        bool,
        Field(description="If true, also remove saved encrypted LMS credentials from the database."),
    ] = False,
) -> dict[str, Any]:
    """Log out from STMIK-MI LMS and/or SIAKAD and clear persisted session cookies."""
    return await (await _resolve_toolkit()).logout(
        target=target,
        forget_credentials=forget_credentials,
    )


@mcp.tool(annotations=_READ_ONLY_TOOL)
async def lms_get_dashboard() -> dict[str, Any]:
    """Get student dashboard summary: KRS status, active assignments, active forums, and announcements."""
    return await (await _resolve_toolkit()).get_dashboard()


@mcp.tool(annotations=_READ_ONLY_TOOL)
async def lms_get_weekly_schedule() -> dict[str, Any]:
    """Get this week's lecture schedule, rooms, class status, and attendance status."""
    return await (await _resolve_toolkit()).get_weekly_schedule()


@mcp.tool(annotations=_READ_ONLY_TOOL)
async def lms_list_classes() -> dict[str, Any]:
    """List all enrolled courses for the current academic semester with progress and kelas_id."""
    return await (await _resolve_toolkit()).list_classes()


@mcp.tool(annotations=_READ_ONLY_TOOL)
async def lms_get_class_detail(
    kelas_id: Annotated[int, Field(gt=0, description="Course class ID (kelas_id) from lms_list_classes.")],
    sesi_number: Annotated[
        int | None,
        Field(ge=1, le=32, description="Optional meeting number filter (e.g., 1..16) to return only one session."),
    ] = None,
) -> dict[str, Any]:
    """Get full details for a class: attendance summary, RPS, session materials/assignments/quizzes/forums, and announcements."""
    return await (await _resolve_toolkit()).get_class_detail(kelas_id=kelas_id, sesi_number=sesi_number)


@mcp.tool(annotations=_READ_ONLY_TOOL)
async def lms_get_exam_detail(
    sesi_id: Annotated[int, Field(gt=0, description="Session ID (sesi_id) for the UTS/UAS meeting.")],
    jenis_pertemuan: Annotated[
        str,
        Field(description="Meeting type, typically 'uts' or 'uas'."),
    ],
) -> dict[str, Any]:
    """Get UTS/UAS exam JSON metadata (media_ujian, kode_soal, nomor_ujian, soal links, or presentation prompt)."""
    return await (await _resolve_toolkit()).get_exam_detail(sesi_id=sesi_id, jenis_pertemuan=jenis_pertemuan)


@mcp.tool(annotations=_READ_ONLY_TOOL)
async def lms_get_exam_submission(
    kelas_id: Annotated[int, Field(gt=0, description="Class ID (kelas_id).")],
    nomor_ujian: Annotated[str, Field(min_length=1, description="Exam number (nomor_ujian) from lms_get_exam_detail.")],
) -> dict[str, Any]:
    """Check existing uploaded file, link, and score for an upload/link UTS/UAS exam."""
    return await (await _resolve_toolkit()).get_exam_submission(kelas_id=kelas_id, nomor_ujian=nomor_ujian)


@mcp.tool(annotations=_IDEMPOTENT_WRITE_TOOL)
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
        Field(description="Local PDF path (stdio mode; restricted to user workspace in remote HTTP mode)."),
    ] = None,
    file_base64: Annotated[
        str | None,
        Field(description="Base64-encoded PDF answer content for remote clients (.pdf only, max 5MB)."),
    ] = None,
    file_name: Annotated[
        str | None,
        Field(description="Filename (e.g. 'jawaban.pdf') when providing file_base64."),
    ] = None,
) -> dict[str, Any]:
    """MUTATION: Submit or update an upload/link exam answer (/ujian/upload_jawaban_ujian)."""
    return await (await _resolve_toolkit()).submit_exam_upload(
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


@mcp.tool(annotations=_READ_ONLY_TOOL)
async def lms_enter_exam_room(
    nomor_ujian: Annotated[str, Field(min_length=1, description="Exam number (nomor_ujian) from lms_get_exam_detail.")],
    kelas_id: Annotated[int, Field(gt=0, description="Class ID (kelas_id).")],
) -> dict[str, Any]:
    """Enter CBT Virtual Room (/room/{nomor_ujian}/{kelas_id}/room) to inspect questions, options, saved answers, and timer.

    Prefer lms_save_exam_options (in sequential batches of 5 on serverless/Vercel, or all answers in one call on Docker) rather than parallel lms_save_exam_option calls.
    """
    return await (await _resolve_toolkit()).enter_exam_room(nomor_ujian=nomor_ujian, kelas_id=kelas_id)


@mcp.tool(annotations=_IDEMPOTENT_WRITE_TOOL)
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
    return await (await _resolve_toolkit()).save_exam_option(
        kelas_id=kelas_id,
        nomor_ujian=nomor_ujian,
        id_soal=id_soal,
        id_option=id_option,
        kode_soal=kode_soal,
        saved_id=saved_id,
    )


@mcp.tool(annotations=_IDEMPOTENT_WRITE_TOOL)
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
    return await (await _resolve_toolkit()).save_exam_options(
        kelas_id=kelas_id,
        nomor_ujian=nomor_ujian,
        kode_soal=kode_soal,
        answers=answers,
        continue_on_error=continue_on_error,
    )


@mcp.tool(annotations=_DESTRUCTIVE_WRITE_TOOL)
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
    return await (await _resolve_toolkit()).submit_exam_room(
        nomor_ujian=nomor_ujian,
        kelas_id=kelas_id,
        kode_soal=kode_soal,
        confirm_permanent_submit=confirm_permanent_submit,
    )


@mcp.tool(annotations=_READ_ONLY_TOOL)
async def lms_get_krs_history(
    periode_id: Annotated[
        int | None,
        Field(gt=0, description="Optional SIAKAD academic period ID (from periode_akademik) to view a specific semester KRS."),
    ] = None,
) -> dict[str, Any]:
    """Get multi-semester KRS (Kartu Rencana Studi) history from SIAKAD, falling back to active semester on LMS."""
    return await (await _resolve_toolkit()).get_krs_history(periode_id=periode_id)


@mcp.tool(annotations=_READ_ONLY_TOOL)
async def lms_get_profile() -> dict[str, Any]:
    """Get student profile details and Surat Izin Ujian (exam permit) data."""
    return await (await _resolve_toolkit()).get_profile()


def _build_download_tool_result(
    payload: dict[str, Any],
    *,
    delivery: DownloadDelivery,
    raw_bytes: bytes | None,
    resource_uri: str,
) -> CallToolResult:
    """Format download metadata as CallToolResult with ResourceLink or EmbeddedResource."""
    text_payload = (
        {k: v for k, v in payload.items() if k != "file_base64"}
        if delivery == "resource"
        else payload
    )
    content: list[TextContent | EmbeddedResource | ResourceLink] = [
        TextContent(type="text", text=json.dumps(text_payload))
    ]
    filename = str(payload["filename"])
    raw_ct = str(payload.get("content_type") or "").split(";")[0].strip()
    guessed_ct, _ = mimetypes.guess_type(filename)
    content_type = (
        guessed_ct
        if (not raw_ct or raw_ct == "application/octet-stream") and guessed_ct
        else (raw_ct or "application/octet-stream")
    )

    if delivery in {"resource", "both"} and raw_bytes is not None:
        encoded = base64.b64encode(raw_bytes).decode("ascii")
        content.append(
            EmbeddedResource(
                type="resource",
                resource=BlobResourceContents(
                    uri=resource_uri,
                    mimeType=content_type,
                    blob=encoded,
                ),
            )
        )
    elif delivery in {"auto", "url"}:
        content.append(
            ResourceLink(
                type="resource_link",
                uri=resource_uri,
                name=filename,
                mimeType=content_type,
                size=int(payload["bytes"]),
                description="Direct MCP binary resource for this document.",
            )
        )
    return CallToolResult(content=content, structuredContent=payload)


@mcp.tool(annotations=_NON_IDEMPOTENT_WRITE_TOOL)
async def lms_download_file(
    url_or_path: Annotated[
        str | None,
        Field(
            description="Relative LMS/SIAKAD path (e.g. /akademik/download_lampiran_tugas/12) or HTTPS URL on the configured LMS/SIAKAD host. Optional when kelas_id is provided."
        ),
    ] = None,
    filename: Annotated[
        str | None,
        Field(description="Optional local filename override inside your download workspace."),
    ] = None,
    source: Annotated[
        Literal["auto", "lms", "siakad"],
        Field(description="Portal session to use for downloading: 'auto' (detect host), 'lms', or 'siakad'."),
    ] = "auto",
    kelas_id: Annotated[
        int | None,
        Field(gt=0, description="Optional course class ID to resolve and download a class file directly without url_or_path."),
    ] = None,
    sesi_number: Annotated[
        int | None,
        Field(ge=1, le=32, description="Optional meeting number (1..32) used with kelas_id."),
    ] = None,
    kind: Annotated[
        DownloadKind,
        Field(description="File category when resolving via kelas_id: 'auto', 'materi', 'rps', 'tugas', or 'pengumuman'."),
    ] = "auto",
    delivery: Annotated[
        DownloadDelivery,
        Field(
            description="Delivery format: 'auto' (signed download_url + ResourceLink in HTTP mode, saved_path in stdio), 'url', 'base64' (inline file_base64 JSON), 'resource' (MCP EmbeddedResource binary blob), or 'both'."
        ),
    ] = "auto",
) -> CallToolResult:
    """Download LMS or SIAKAD materials, RPS, attachments, or documents for direct LLM or user delivery."""
    toolkit = await _resolve_toolkit()
    payload, raw_bytes, resource_uri = await toolkit.download_file_for_tool(
        url_or_path=url_or_path,
        filename=filename,
        source=source,
        kelas_id=kelas_id,
        sesi_number=sesi_number,
        kind=kind,
        delivery=delivery,
    )
    return _build_download_tool_result(
        payload,
        delivery=delivery,
        raw_bytes=raw_bytes,
        resource_uri=resource_uri,
    )


@mcp.tool(annotations=_IDEMPOTENT_WRITE_TOOL)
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
        Field(description="Local file path when jenis_tugas is 'upload' (stdio mode; restricted in remote HTTP mode)."),
    ] = None,
    file_base64: Annotated[
        str | None,
        Field(description="Base64-encoded file content when jenis_tugas is 'upload' (pdf/doc/docx/xls/xlsx/ppt/pptx, max 3MB)."),
    ] = None,
    file_name: Annotated[
        str | None,
        Field(description="Filename (e.g. 'tugas.pdf') when providing file_base64."),
    ] = None,
) -> dict[str, Any]:
    """MUTATION: Submit a student assignment (file upload or link) to /assignment_tugas."""
    return await (await _resolve_toolkit()).submit_assignment(
        tugas_id=tugas_id,
        kelas_id=kelas_id,
        sesi_id=sesi_id,
        jenis_tugas=jenis_tugas,
        link_tugas=link_tugas,
        file_path=file_path,
        file_base64=file_base64,
        file_name=file_name,
    )


@mcp.tool(annotations=_IDEMPOTENT_WRITE_TOOL)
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
        Field(description="Local answer file path (stdio mode; restricted in remote HTTP mode)."),
    ] = None,
    file_base64: Annotated[
        str | None,
        Field(description="Base64-encoded quiz answer content for remote clients (max 10MB)."),
    ] = None,
    file_name: Annotated[
        str | None,
        Field(description="Filename when providing file_base64."),
    ] = None,
) -> dict[str, Any]:
    """MUTATION: Submit a student quiz answer (link or file upload) to /assignment_kuis."""
    return await (await _resolve_toolkit()).submit_quiz(
        kuis_id=kuis_id,
        kelas_id=kelas_id,
        sesi_id=sesi_id,
        submitted_link=submitted_link,
        file_path=file_path,
        file_base64=file_base64,
        file_name=file_name,
    )


@mcp.tool(annotations=_NON_IDEMPOTENT_WRITE_TOOL)
async def lms_post_forum(
    forum_id: Annotated[int, Field(gt=0, description="Forum ID (forum.forum_id).")],
    kelas_id: Annotated[int, Field(gt=0, description="Class ID (forum.kelas_id).")],
    sesi_id: Annotated[int, Field(gt=0, description="Session ID (forum.sesi_id).")],
    comment: Annotated[str, Field(min_length=1, description="Forum response text.")],
) -> dict[str, Any]:
    """MUTATION: Post a student reply to a class session forum (/post_forum)."""
    return await (await _resolve_toolkit()).post_forum(
        forum_id=forum_id,
        kelas_id=kelas_id,
        sesi_id=sesi_id,
        comment=comment,
    )


@mcp.tool(annotations=_IDEMPOTENT_WRITE_TOOL)
async def lms_record_attendance(
    kelas_id: Annotated[int, Field(gt=0, description="Class ID from weekly schedule.")],
    sesi_id: Annotated[int, Field(gt=0, description="Meeting ID (jadwal.id) from weekly schedule.")],
    qrcode: Annotated[
        str | None,
        Field(description="Optional decoded QR code string if recording QR attendance; omit for self-attendance."),
    ] = None,
) -> dict[str, Any]:
    """MUTATION: Record self-attendance (/akademik/mahasiswa/print_presensi) or QR attendance."""
    return await (await _resolve_toolkit()).record_attendance(
        kelas_id=kelas_id,
        sesi_id=sesi_id,
        qrcode=qrcode,
    )


@mcp.tool(annotations=_NON_IDEMPOTENT_WRITE_TOOL)
async def lms_submit_exam_permit(
    kelas_id: Annotated[int, Field(gt=0, description="Course class ID (kelas_id).")],
    keterangan: Annotated[str, Field(min_length=1, description="Reason/explanation for the exam permit request.")],
    signature_png_base64: Annotated[
        str,
        Field(min_length=1, description="Base64-encoded PNG signature (raw base64 or data:image/png;base64,...)."),
    ],
    nim: Annotated[str | None, Field(description="Optional student NIM (auto-resolved from LMS /gate if omitted).")] = None,
    nama_mahasiswa: Annotated[str | None, Field(description="Optional student name (auto-resolved from LMS /gate if omitted).")] = None,
) -> dict[str, Any]:
    """MUTATION: Submit a student Surat Izin Ujian (exam permit) request on LMS (/post/surat_izin_ujian)."""
    return await (await _resolve_toolkit()).submit_exam_permit(
        kelas_id=kelas_id,
        keterangan=keterangan,
        signature_png_base64=signature_png_base64,
        nim=nim,
        nama_mahasiswa=nama_mahasiswa,
    )


@mcp.tool(annotations=_READ_ONLY_TOOL)
async def siakad_get_dashboard() -> dict[str, Any]:
    """Get SIAKAD student dashboard: IPK, IPS per-semester history, Pembimbing Akademik, bills summary, and announcements."""
    return await (await _resolve_toolkit()).siakad_get_dashboard()


@mcp.tool(annotations=_READ_ONLY_TOOL)
async def siakad_get_grades() -> dict[str, Any]:
    """Get SIAKAD course grades (UTS, UAS, final score, grade), KHS per-semester summary, and EDOM status."""
    return await (await _resolve_toolkit()).siakad_get_grades()


@mcp.tool(annotations=_READ_ONLY_TOOL)
async def siakad_get_krs_history(
    periode_id: Annotated[
        int | None,
        Field(gt=0, description="Optional academic period ID (from periode_akademik list) to inspect a past semester KRS."),
    ] = None,
) -> dict[str, Any]:
    """Get multi-semester KRS history and available academic periods directly from SIAKAD."""
    return await (await _resolve_toolkit()).siakad_get_krs_history(periode_id=periode_id)


@mcp.tool(annotations=_READ_ONLY_TOOL)
async def siakad_get_krs_plan() -> dict[str, Any]:
    """Get current-semester KRS registration / Perwalian status, max SKS limit, and available courses on SIAKAD."""
    return await (await _resolve_toolkit()).siakad_get_krs_plan()


@mcp.tool(annotations=_READ_ONLY_TOOL)
async def siakad_get_schedule() -> dict[str, Any]:
    """Get enrolled semester class schedule cards (course, class, day, time, room) from SIAKAD."""
    return await (await _resolve_toolkit()).siakad_get_schedule()


@mcp.tool(annotations=_READ_ONLY_TOOL)
async def siakad_get_bills(
    page: Annotated[int, Field(ge=1, description="Pagination page number (>= 1).")] = 1,
    per_page: Annotated[
        int,
        Field(ge=1, le=100, description="Number of invoices per page (1..100)."),
    ] = 30,
    keyword: Annotated[
        str | None,
        Field(description="Optional search keyword to filter invoices by code, type, or description."),
    ] = None,
) -> dict[str, Any]:
    """Get paginated student tuition bills and unpaid balances from SIAKAD (/akademik/tagihan)."""
    return await (await _resolve_toolkit()).siakad_get_bills(page=page, per_page=per_page, keyword=keyword)


@mcp.tool(annotations=_READ_ONLY_TOOL)
async def siakad_get_bill_detail(
    tagihan_id: Annotated[int, Field(gt=0, description="Invoice ID (id) from siakad_get_bills.")],
) -> dict[str, Any]:
    """Get detailed tuition invoice metadata and linked payments from SIAKAD."""
    return await (await _resolve_toolkit()).siakad_get_bill_detail(tagihan_id=tagihan_id)


@mcp.tool(annotations=_READ_ONLY_TOOL)
async def siakad_get_payment_history(
    page: Annotated[int, Field(ge=1, description="Pagination page number (>= 1).")] = 1,
    per_page: Annotated[
        int,
        Field(ge=1, le=100, description="Number of payment records per page (1..100)."),
    ] = 30,
    keyword: Annotated[
        str | None,
        Field(description="Optional search keyword to filter payments."),
    ] = None,
    payment_id: Annotated[
        int | None,
        Field(gt=0, description="Optional specific payment ID to fetch full receipt details instead of the list."),
    ] = None,
) -> dict[str, Any]:
    """Get student payment history or a single payment receipt detail from SIAKAD (/akademik/riwayat_pembayaran)."""
    return await (await _resolve_toolkit()).siakad_get_payment_history(
        page=page,
        per_page=per_page,
        keyword=keyword,
        payment_id=payment_id,
    )


@mcp.tool(annotations=_READ_ONLY_TOOL)
async def siakad_get_exam_card_options() -> dict[str, Any]:
    """Get UTS/UAS exam card printing eligibility and available academic periods from SIAKAD."""
    return await (await _resolve_toolkit()).siakad_get_exam_card_options()


@mcp.tool(annotations=_READ_ONLY_TOOL)
async def siakad_get_profile() -> dict[str, Any]:
    """Get full student biodata profile from SIAKAD (/profile/profile_mahasiswa)."""
    return await (await _resolve_toolkit()).siakad_get_profile()


@mcp.tool(annotations=_READ_ONLY_TOOL)
async def siakad_get_research() -> dict[str, Any]:
    """Get student research / thesis records from SIAKAD (/akademik/penelitian)."""
    return await (await _resolve_toolkit()).siakad_get_research()


@mcp.tool(annotations=_IDEMPOTENT_WRITE_TOOL)
async def siakad_update_profile(
    section: Annotated[
        ProfileSection,
        Field(description="Biodata tab section to update on SIAKAD."),
    ],
    updates: Annotated[
        dict[str, Any],
        Field(description="Partial dict of field updates for that section; existing fields are preserved automatically."),
    ],
) -> dict[str, Any]:
    """MUTATION: Update a student biodata section on SIAKAD (POST informasi_umum or PATCH administrasi/kontak/pekerjaan/domisili/orangtua/sekolah_asal)."""
    return await (await _resolve_toolkit()).siakad_update_profile(section=section, updates=updates)


@mcp.tool(annotations=_IDEMPOTENT_WRITE_TOOL)
async def siakad_upload_profile_photo(
    file_path: Annotated[
        str | None,
        Field(description="Local image file path (.jpg/.jpeg/.png/.webp, max 2MB; stdio mode)."),
    ] = None,
    file_base64: Annotated[
        str | None,
        Field(description="Base64-encoded image content for remote clients (.jpg/.jpeg/.png/.webp, max 2MB)."),
    ] = None,
    file_name: Annotated[
        str | None,
        Field(description="Filename (e.g. 'foto.jpg') when providing file_base64."),
    ] = None,
) -> dict[str, Any]:
    """MUTATION: Upload a new student profile photo on SIAKAD (/profile/upload_foto)."""
    return await (await _resolve_toolkit()).siakad_upload_profile_photo(
        file_path=file_path,
        file_base64=file_base64,
        file_name=file_name,
    )


@mcp.tool(annotations=_READ_ONLY_TOOL)
async def siakad_get_edom(
    kelas_id: Annotated[int, Field(gt=0, description="Course class ID (kelas_id) from siakad_get_grades kontrak_kuliah.")],
) -> dict[str, Any]:
    """Get EDOM (Evaluasi Dosen oleh Mahasiswa) questions, rating scales, and special questions for a class."""
    return await (await _resolve_toolkit()).siakad_get_edom(kelas_id=kelas_id)


@mcp.tool(annotations=_IDEMPOTENT_WRITE_TOOL)
async def siakad_submit_edom(
    kelas_id: Annotated[int, Field(gt=0, description="Course class ID (kelas_id).")],
    answers: Annotated[
        list[EdomAnswerItem],
        Field(min_length=1, description="Ratings for each EDOM question index (0..N-1) with skala_id from siakad_get_edom."),
    ],
    saran: Annotated[str, Field(min_length=1, description="Required constructive feedback (Saran & Kesan).")],
    special_answers: Annotated[
        list[EdomSpecialAnswerItem] | None,
        Field(description="Answers for pertanyaan_khusus if present on siakad_get_edom."),
    ] = None,
) -> dict[str, Any]:
    """MUTATION: Submit EDOM lecturer evaluation responses on SIAKAD (/akademik/edom)."""
    return await (await _resolve_toolkit()).siakad_submit_edom(
        kelas_id=kelas_id,
        answers=answers,
        saran=saran,
        special_answers=special_answers,
    )


@mcp.tool(annotations=_NON_IDEMPOTENT_WRITE_TOOL)
async def siakad_submit_krs(
    mata_kuliah: Annotated[
        list[KrsCourseItem],
        Field(min_length=1, description="Selected courses ({mata_kuliah_id, semester}) from siakad_get_krs_plan."),
    ],
    keterangan: Annotated[str, Field(description="Optional note if contracting courses outside current semester.")] = "",
    confirm_submit: Annotated[
        bool,
        Field(description="Must be True to submit KRS; False performs a dry-run validation and SKS summary."),
    ] = False,
) -> dict[str, Any]:
    """MUTATION: Validate or submit a KRS course contract on SIAKAD (/akademik/kartu_rencana_studi). Requires confirm_submit=True."""
    return await (await _resolve_toolkit()).siakad_submit_krs(
        mata_kuliah=mata_kuliah,
        keterangan=keterangan,
        confirm_submit=confirm_submit,
    )


@mcp.tool(annotations=_READ_ONLY_TOOL)
async def siakad_get_research_form() -> dict[str, Any]:
    """Check whether research proposal submission is open on SIAKAD and list available categories."""
    return await (await _resolve_toolkit()).siakad_get_research_form()


@mcp.tool(annotations=_NON_IDEMPOTENT_WRITE_TOOL)
async def siakad_submit_research(
    judul_penelitian: Annotated[str, Field(min_length=1, description="Research / thesis proposal title.")],
    kategori: Annotated[str, Field(min_length=1, description="Research category from siakad_get_research_form.")],
    file_path: Annotated[
        str | None,
        Field(description="Local proposal PDF path (.pdf only, max 5MB; stdio mode)."),
    ] = None,
    file_base64: Annotated[
        str | None,
        Field(description="Base64-encoded proposal PDF for remote clients (.pdf only, max 5MB)."),
    ] = None,
    file_name: Annotated[
        str | None,
        Field(description="Filename (e.g. 'proposal.pdf') when providing file_base64."),
    ] = None,
) -> dict[str, Any]:
    """MUTATION: Submit a student research / thesis proposal PDF on SIAKAD (/akademik/penelitian/pengajuan)."""
    return await (await _resolve_toolkit()).siakad_submit_research(
        judul_penelitian=judul_penelitian,
        kategori=kategori,
        file_path=file_path,
        file_base64=file_base64,
        file_name=file_name,
    )


@mcp.tool(annotations=_READ_ONLY_TOOL)
async def siakad_get_exam_card(
    periode_akademik_id: Annotated[int, Field(gt=0, description="Academic period ID from siakad_get_exam_card_options.")],
    jenis_kartu: Annotated[Literal["UTS", "UAS"], Field(description="Exam card type: 'UTS' or 'UAS'.")],
) -> dict[str, Any]:
    """Generate UTS/UAS exam card preview data on SIAKAD (POST /akademik/kartu_ujian/cetak_kartu_ujian)."""
    return await (await _resolve_toolkit()).siakad_get_exam_card(
        periode_akademik_id=periode_akademik_id,
        jenis_kartu=jenis_kartu,
    )


@mcp.tool(annotations=_NON_IDEMPOTENT_WRITE_TOOL)
async def siakad_download_dhs(
    semesters: Annotated[
        list[int] | None,
        Field(description="Optional list of semester numbers to include (defaults to all semesters in KHS)."),
    ] = None,
    filename: Annotated[
        str | None,
        Field(description="Optional local filename override inside your download workspace."),
    ] = None,
    delivery: Annotated[
        DownloadDelivery,
        Field(
            description="Delivery format: 'auto' (signed download_url in HTTP mode, saved_path in stdio), 'url', 'base64', 'resource' (MCP EmbeddedResource), or 'both'."
        ),
    ] = "auto",
) -> CallToolResult:
    """Download student Daftar Hasil Studi (DHS) report from SIAKAD (POST /admin/laporan/khs/download_dhs)."""
    toolkit = await _resolve_toolkit()
    payload, raw_bytes, resource_uri = await toolkit.siakad_download_dhs_for_tool(
        semesters=semesters,
        filename=filename,
        delivery=delivery,
    )
    return _build_download_tool_result(
        payload,
        delivery=delivery,
        raw_bytes=raw_bytes,
        resource_uri=resource_uri,
    )


@mcp.tool(annotations=_READ_ONLY_TOOL)
async def siakad_get_payment_form(
    tagihan_id: Annotated[int, Field(gt=0, description="Unpaid invoice ID from siakad_get_bills.")],
) -> dict[str, Any]:
    """Get payment submission form metadata (banks, payment methods, open invoices, deposit) for an invoice."""
    return await (await _resolve_toolkit()).siakad_get_payment_form(tagihan_id=tagihan_id)


@mcp.tool(annotations=_NON_IDEMPOTENT_WRITE_TOOL)
async def siakad_submit_payment(
    tagihan_payments: Annotated[
        list[PaymentAllocationItem],
        Field(min_length=1, description="List of {tagihan_id, nominal} allocations."),
    ],
    metode_pembayaran_id: Annotated[int, Field(gt=0, description="Payment method ID from siakad_get_payment_form.")],
    tanggal_bayar: Annotated[str, Field(min_length=1, description="Payment date in YYYY-MM-DD format.")],
    file_path: Annotated[
        str | None,
        Field(description="Local transfer proof file (.jpg/.jpeg/.png/.pdf, max 5MB; stdio mode)."),
    ] = None,
    file_base64: Annotated[
        str | None,
        Field(description="Base64-encoded transfer proof for remote clients (.jpg/.jpeg/.png/.pdf, max 5MB)."),
    ] = None,
    file_name: Annotated[
        str | None,
        Field(description="Filename (e.g. 'bukti.jpg') when providing file_base64."),
    ] = None,
    total_bayar: Annotated[int | None, Field(ge=0, description="Optional cash transfer amount (defaults to total_tagihan - deposit_amount).")] = None,
    deposit_amount: Annotated[int, Field(ge=0, description="Optional deposit balance to apply.")] = 0,
    bank_id: Annotated[int | None, Field(gt=0, description="Optional bank ID from siakad_get_payment_form.")] = None,
    no_ref: Annotated[str, Field(description="Optional transfer reference number.")] = "",
    confirm_submit: Annotated[
        bool,
        Field(description="Must be True to submit payment confirmation; False performs a dry-run validation."),
    ] = False,
) -> dict[str, Any]:
    """MUTATION: Validate or submit a tuition payment confirmation with proof upload on SIAKAD (/akademik/tagihan/bayar). Requires confirm_submit=True."""
    return await (await _resolve_toolkit()).siakad_submit_payment(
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
        confirm_submit=confirm_submit,
    )


@mcp.tool(annotations=_DESTRUCTIVE_WRITE_TOOL)
async def siakad_cancel_payment(
    payment_id: Annotated[int, Field(gt=0, description="Unconfirmed payment ID from siakad_get_payment_history.")],
    confirm_cancel: Annotated[
        bool,
        Field(description="Must be True to delete the unconfirmed payment; False performs a dry-run inspection."),
    ] = False,
) -> dict[str, Any]:
    """MUTATION (DESTRUCTIVE): Cancel/delete an unconfirmed payment record on SIAKAD (DELETE /akademik/riwayat_pembayaran/{id}). Requires confirm_cancel=True."""
    return await (await _resolve_toolkit()).siakad_cancel_payment(
        payment_id=payment_id,
        confirm_cancel=confirm_cancel,
    )


@mcp.tool(annotations=_READ_ONLY_TOOL)
async def lms_list_class_files(
    kelas_id: Annotated[int, Field(gt=0, description="Course class ID (kelas_id) from lms_list_classes.")],
    sesi_number: Annotated[
        int | None,
        Field(ge=1, le=32, description="Optional meeting number filter (e.g. 1..16)."),
    ] = None,
    include_inline_prompts: Annotated[
        bool,
        Field(description="Include inline material descriptions and assignment instructions without attachments."),
    ] = True,
    include_announcements: Annotated[
        bool,
        Field(description="Include class announcements and announcement attachments."),
    ] = True,
) -> dict[str, Any]:
    """List normalized lecturer materials, assignments, RPS, quizzes, exam files, external links, and announcements for a class."""
    return await (await _resolve_toolkit()).list_class_files(
        kelas_id=kelas_id,
        sesi_number=sesi_number,
        include_inline_prompts=include_inline_prompts,
        include_announcements=include_announcements,
    )


@mcp.tool(annotations=_READ_ONLY_TOOL)
async def lms_read_document(
    url_or_path: Annotated[
        str | None,
        Field(description="Relative LMS/SIAKAD path (e.g. /download_materi/10/1) or allowed HTTPS URL."),
    ] = None,
    file_path: Annotated[
        str | None,
        Field(description="Local file path (unrestricted in stdio mode; scoped to user workspace in remote HTTP mode)."),
    ] = None,
    file_base64: Annotated[
        str | None,
        Field(description="Optional Base64-encoded document content from remote web clients."),
    ] = None,
    file_name: Annotated[
        str | None,
        Field(description="Filename (required when providing file_base64, e.g. 'materi.pdf')."),
    ] = None,
    source: Annotated[
        Literal["auto", "lms", "siakad"],
        Field(description="Portal session to use when fetching url_or_path: 'auto', 'lms', or 'siakad'."),
    ] = "auto",
    kelas_id: Annotated[
        int | None,
        Field(gt=0, description="Optional course class ID to tag this document in the RAG index."),
    ] = None,
    sesi_number: Annotated[
        int | None,
        Field(ge=1, le=32, description="Optional meeting number tag for RAG metadata."),
    ] = None,
    source_kind: Annotated[
        RagSourceKind,
        Field(description="Document category for RAG metadata: 'materi', 'tugas', 'rps', 'kuis', 'ujian', 'pengumuman', or 'dokumen'."),
    ] = "dokumen",
    title: Annotated[
        str | None,
        Field(description="Optional human-readable title override for the document."),
    ] = None,
    offset_chars: Annotated[
        int,
        Field(ge=0, description="Character offset for reading long documents in pages."),
    ] = 0,
    max_chars: Annotated[
        int,
        Field(ge=500, le=100000, description="Maximum characters returned per call (default 24000)."),
    ] = 24000,
    index_for_rag: Annotated[
        bool,
        Field(description="Automatically chunk and store this document in your isolated RAG index for follow-up queries."),
    ] = True,
    ocr_mode: Annotated[
        OcrMode,
        Field(description="Vision OCR behavior for images or scanned PDFs: 'auto', 'always', or 'never'."),
    ] = "auto",
) -> dict[str, Any]:
    """Read and extract text from a lecturer PDF, DOCX, PPTX, XLSX, TXT/HTML, or scanned/image file (and optionally index into RAG)."""
    return await (await _resolve_toolkit()).read_document(
        url_or_path=url_or_path,
        file_path=file_path,
        file_base64=file_base64,
        file_name=file_name,
        source=source,
        kelas_id=kelas_id,
        sesi_number=sesi_number,
        source_kind=source_kind,
        title=title,
        offset_chars=offset_chars,
        max_chars=max_chars,
        index_for_rag=index_for_rag,
        ocr_mode=ocr_mode,
    )


@mcp.tool(annotations=_IDEMPOTENT_WRITE_TOOL)
async def lms_index_class_materials(
    kelas_id: Annotated[int, Field(gt=0, description="Course class ID (kelas_id) from lms_list_classes.")],
    sesi_number: Annotated[
        int | None,
        Field(ge=1, le=32, description="Optional meeting number to index only one session."),
    ] = None,
    include_inline_prompts: Annotated[
        bool,
        Field(description="Also index inline assignment instructions, material notes, and announcements."),
    ] = True,
    include_announcements: Annotated[
        bool,
        Field(description="Include class announcements and attached files."),
    ] = True,
    max_files: Annotated[
        int,
        Field(ge=0, le=100, description="Maximum downloadable attachments to process per call (default 25)."),
    ] = 25,
    force_reindex: Annotated[
        bool,
        Field(description="Re-extract and re-embed files even if their SHA-256 hash matches the existing index."),
    ] = False,
    ocr_mode: Annotated[
        OcrMode,
        Field(description="Vision OCR mode for scanned PDFs or images: 'auto', 'always', or 'never'."),
    ] = "auto",
) -> dict[str, Any]:
    """Fetch, extract, chunk, and index a class's lecturer materials, assignments, RPS, and announcements into your personal RAG store."""
    return await (await _resolve_toolkit()).index_class_materials(
        kelas_id=kelas_id,
        sesi_number=sesi_number,
        include_inline_prompts=include_inline_prompts,
        include_announcements=include_announcements,
        max_files=max_files,
        force_reindex=force_reindex,
        ocr_mode=ocr_mode,
    )


@mcp.tool(annotations=_READ_ONLY_TOOL)
async def lms_search_materials(
    query: Annotated[str, Field(min_length=1, description="Question or keywords to search across indexed lecturer materials and assignments.")],
    kelas_id: Annotated[
        int | None,
        Field(gt=0, description="Optional course class ID filter."),
    ] = None,
    source_kind: Annotated[
        RagSourceKind | None,
        Field(description="Optional category filter: 'materi', 'tugas', 'rps', 'kuis', 'ujian', 'pengumuman', or 'dokumen'."),
    ] = None,
    limit: Annotated[
        int,
        Field(ge=1, le=20, description="Maximum number of ranked chunks to return (default 8)."),
    ] = 8,
    search_mode: Annotated[
        SearchMode,
        Field(description="Retrieval strategy: 'hybrid' (vector + FTS RRF, auto-falls back to FTS), 'vector', or 'keyword'."),
    ] = "hybrid",
    include_neighbors: Annotated[
        bool,
        Field(description="Include immediate previous_chunk and next_chunk context around each hit."),
    ] = True,
) -> dict[str, Any]:
    """Search indexed lecturer PDFs, slides, assignments, RPS, and announcements via hybrid semantic + Indonesian full-text RAG."""
    return await (await _resolve_toolkit()).search_materials(
        query=query,
        kelas_id=kelas_id,
        source_kind=source_kind,
        limit=limit,
        search_mode=search_mode,
        include_neighbors=include_neighbors,
    )


@mcp.tool(annotations=_READ_ONLY_TOOL)
async def lms_list_indexed_materials(
    kelas_id: Annotated[
        int | None,
        Field(gt=0, description="Optional course class ID filter."),
    ] = None,
    source_kind: Annotated[
        RagSourceKind | None,
        Field(description="Optional source_kind filter."),
    ] = None,
    limit: Annotated[
        int,
        Field(ge=1, le=200, description="Maximum documents to list (default 50)."),
    ] = 50,
) -> dict[str, Any]:
    """List documents currently indexed in your isolated RAG store along with quota and embedding status."""
    return await (await _resolve_toolkit()).list_indexed_materials(
        kelas_id=kelas_id,
        source_kind=source_kind,
        limit=limit,
    )


@mcp.tool(annotations=_DESTRUCTIVE_WRITE_TOOL)
async def lms_delete_indexed_materials(
    document_id: Annotated[
        int | None,
        Field(gt=0, description="Single RAG document ID from lms_list_indexed_materials to remove."),
    ] = None,
    kelas_id: Annotated[
        int | None,
        Field(gt=0, description="Delete all indexed documents belonging to a class (requires confirm_delete=True)."),
    ] = None,
    clear_all: Annotated[
        bool,
        Field(description="Delete all indexed documents for your account (requires confirm_delete=True)."),
    ] = False,
    confirm_delete: Annotated[
        bool,
        Field(description="Required True when deleting by kelas_id or clear_all=True."),
    ] = False,
) -> dict[str, Any]:
    """MUTATION (DESTRUCTIVE): Remove documents from your RAG index by document_id, kelas_id, or clear_all=True."""
    return await (await _resolve_toolkit()).delete_indexed_materials(
        document_id=document_id,
        kelas_id=kelas_id,
        clear_all=clear_all,
        confirm_delete=confirm_delete,
    )


async def _read_class_resource_bytes(
    kelas_id: str,
    *,
    sesi_number: str | None = None,
    kind: Literal["materi", "rps", "tugas"],
) -> bytes:
    if not kelas_id.isdigit() or int(kelas_id) <= 0:
        raise ValueError("kelas_id must be a positive integer.")
    parsed_sesi: int | None = None
    if sesi_number is not None:
        if not sesi_number.isdigit() or not (1 <= int(sesi_number) <= 32):
            raise ValueError("sesi_number must be an integer between 1 and 32.")
        parsed_sesi = int(sesi_number)
    raw_bytes, _, _ = await (await _resolve_toolkit()).fetch_class_resource_bytes(
        kelas_id=int(kelas_id),
        sesi_number=parsed_sesi,
        kind=kind,
    )
    return raw_bytes


@mcp.resource("lms://kelas/{kelas_id}/rps", mime_type="application/pdf")
async def read_class_rps_resource(kelas_id: str) -> bytes:
    """Read a class's RPS document directly as an MCP binary resource."""
    return await _read_class_resource_bytes(kelas_id, kind="rps")


@mcp.resource("lms://kelas/{kelas_id}/sesi/{sesi_number}/materi", mime_type="application/octet-stream")
async def read_session_materi_resource(kelas_id: str, sesi_number: str) -> bytes:
    """Read a meeting session's lecture material directly as an MCP binary resource."""
    return await _read_class_resource_bytes(kelas_id, sesi_number=sesi_number, kind="materi")


@mcp.resource("lms://kelas/{kelas_id}/sesi/{sesi_number}/tugas", mime_type="application/octet-stream")
async def read_session_tugas_resource(kelas_id: str, sesi_number: str) -> bytes:
    """Read a meeting session's assignment attachment directly as an MCP binary resource."""
    return await _read_class_resource_bytes(kelas_id, sesi_number=sesi_number, kind="tugas")


@mcp.resource("lms://siakad/dhs", mime_type="application/pdf")
async def read_siakad_dhs_resource() -> bytes:
    """Read the authenticated student's SIAKAD DHS PDF directly as an MCP binary resource."""
    raw_bytes, _, _ = await (await _resolve_toolkit()).siakad.fetch_dhs_bytes()
    return raw_bytes


@mcp.resource("lms://downloads/{filename}", mime_type="application/octet-stream")
async def read_downloaded_file_resource(filename: str) -> bytes:
    """Read a previously downloaded file from the current user's isolated workspace."""
    raw_bytes, _ = (await _resolve_toolkit()).read_downloaded_file_bytes(unquote(filename))
    return raw_bytes


@mcp.custom_route("/", methods=["GET"])
@mcp.custom_route("/health", methods=["GET"])
async def health_check(_request: Request) -> JSONResponse:
    """Lightweight liveness probe for Docker, Render, Vercel, and reverse-proxy health checks."""
    return JSONResponse({"status": "ok", "service": "stmik-mi-lms-mcp"})


def _parse_cli_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="stmik-mi-lms-mcp",
        description="Run the STMIK-MI LMS & SIAKAD MCP server over stdio or HTTP.",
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


async def _run_db_cli(args: list[str]) -> int:
    settings = Settings()
    if not settings.database_url:
        print("DATABASE_URL is required for database admin commands.", file=sys.stderr)
        return 1
    db = PostgresDatabase(settings)
    try:
        await db.ensure_schema()
        cmd = args[0]
        if cmd == "db-sync-schema":
            print("Schema synchronized successfully (mcp_users, mcp_portal_sessions, mcp_oauth_jti_events, mcp_rag_*, mcp_app_settings).")
            return 0
        if cmd == "db-list-settings":
            values = await db.load_app_settings()
            masked = {
                k: ("<set>" if ("api_key" in k or "secret" in k) and v else v)
                for k, v in sorted(values.items())
            }
            print(json.dumps(masked, indent=2))
            return 0
        if cmd == "db-set-setting":
            sub_parser = argparse.ArgumentParser(prog="stmik-mi-lms-mcp db-set-setting")
            sub_parser.add_argument("key")
            sub_parser.add_argument("--value", default=None)
            sub_parser.add_argument("--secret", action="store_true")
            sub_parser.add_argument("--description", default=None)
            parsed = sub_parser.parse_args(args[1:])
            await db.set_app_setting(
                parsed.key,
                parsed.value,
                is_secret=parsed.secret,
                description=parsed.description,
            )
            print(f"Updated mcp_app_settings[{parsed.key!r}] (secret={parsed.secret}).")
            return 0
        print(f"Unknown db command: {cmd}", file=sys.stderr)
        return 1
    finally:
        await db.close()


def main(argv: Sequence[str] | None = None) -> None:
    """Run the STMIK-MI LMS & SIAKAD MCP server over stdio, streamable-http, or sse."""
    from .http_app import build_http_app

    arg_list = list(argv) if argv is not None else sys.argv[1:]
    if arg_list and arg_list[0] in {"db-sync-schema", "db-list-settings", "db-set-setting"}:
        raise SystemExit(asyncio.run(_run_db_cli(arg_list)))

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
        f"postgres_configured={bool(settings.database_url)}, "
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


__all__ = ["LmsToolkit", "ToolkitManager", "get_toolkit", "main", "mcp"]
