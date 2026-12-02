"""Contract tests for MCP tools and LmsToolkit orchestration."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
import respx

from stmik_mi_lms_mcp.config import Settings
from stmik_mi_lms_mcp import server as server_mod
from stmik_mi_lms_mcp.server import LmsToolkit, mcp
from stmik_mi_lms_mcp.session_store import SessionData


@pytest.fixture(autouse=True)
def _isolate_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for key in (
        "LMS_BASE_URL",
        "SIAKAD_BASE_URL",
        "LMS_ALLOWED_DOMAINS",
        "LMS_DOWNLOAD_DIR",
        "LMS_SESSION_PATH",
        "DATABASE_URL",
        "MCP_TRANSPORT",
        "MCP_AUTH_TOKEN",
        "MCP_ALLOW_UNAUTHENTICATED",
        "GEMINI_API_KEY",
        "OPENAI_API_KEY",
        "GoogleDrive__TokenJson",
        "GoogleDrive__FolderId",
        "GOOGLE_DRIVE_MAX_UPLOAD_BYTES",
    ):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setattr(server_mod, "_stdio_manager", None)
    monkeypatch.setattr(server_mod, "_stdio_db", None)


def _make_toolkit(tmp_path: Path) -> LmsToolkit:
    settings = Settings(
        base_url="https://lms.stmik-mi.ac.id",
        session_path=tmp_path / "session.json",
        download_dir=tmp_path / "downloads",
    )
    tk = LmsToolkit(settings)
    tk.store.save(SessionData(cookies={"XSRF-TOKEN": "tok", "lms_mi_session": "sess"}, inertia_version="v1"))
    tk.client.reload_session_from_store()
    return tk


async def test_expected_mcp_tools_registered() -> None:
    tools = await mcp.list_tools()
    names = {tool.name for tool in tools}
    expected = {
        "lms_auth_status",
        "lms_login_google",
        "lms_login_credentials",
        "lms_logout",
        "lms_get_dashboard",
        "lms_get_weekly_schedule",
        "lms_list_classes",
        "lms_get_class_detail",
        "lms_get_exam_detail",
        "lms_get_exam_submission",
        "lms_submit_exam_upload",
        "lms_enter_exam_room",
        "lms_save_exam_option",
        "lms_save_exam_options",
        "lms_submit_exam_room",
        "lms_get_krs_history",
        "lms_get_profile",
        "lms_download_file",
        "lms_submit_assignment",
        "lms_submit_quiz",
        "lms_post_forum",
        "lms_record_attendance",
    }
    assert expected.issubset(names)

    by_name = {tool.name: tool for tool in tools}
    assert by_name["lms_enter_exam_room"].annotations is not None
    assert by_name["lms_enter_exam_room"].annotations.read_only_hint is True
    assert by_name["lms_save_exam_option"].annotations is not None
    assert by_name["lms_save_exam_option"].annotations.destructive_hint is False
    assert by_name["lms_save_exam_option"].annotations.idempotent_hint is True
    assert by_name["lms_save_exam_options"].annotations is not None
    assert by_name["lms_save_exam_options"].annotations.destructive_hint is False
    assert by_name["lms_save_exam_options"].annotations.idempotent_hint is True
    assert by_name["lms_submit_exam_room"].annotations is not None
    assert by_name["lms_submit_exam_room"].annotations.destructive_hint is True


@respx.mock
async def test_toolkit_auth_status_and_class_detail_filtering(tmp_path: Path) -> None:
    tk = _make_toolkit(tmp_path)

    respx.get("https://lms.stmik-mi.ac.id/gate").mock(
        return_value=httpx.Response(
            200,
            json={
                "component": "HomeGate/Index",
                "props": {
                    "auth": {"user": {"id": 1, "name": "Siti", "email": "siti@stmik-mi.ac.id", "type_user_id": 2}},
                    "mahasiswa": {"nim": "2301001", "prodi": "Teknik Informatika", "semester": 5},
                },
                "url": "/gate",
                "version": "v1",
            },
        )
    )
    respx.get("https://lms.stmik-mi.ac.id/akademik/mahasiswa/informasi_kelas").mock(
        return_value=httpx.Response(
            200,
            json={"totalTugas": [{"tugas_id": 4}], "totalForum": [], "perwalian": {"status": "disetujui"}},
        )
    )
    respx.get("https://lms.stmik-mi.ac.id/kelas/42").mock(
        return_value=httpx.Response(
            200,
            json={
                "component": "ModulAkademik/Lms/KelasMahasiswa",
                "props": {
                    "kelas": {
                        "id": 42,
                        "matakuliah": "Pemrograman Web",
                        "sesi": [
                            {"sesi": 1, "sesi_id": 101, "rencana_materi": "HTML"},
                            {"sesi": 2, "sesi_id": 102, "rencana_materi": "Laravel"},
                        ],
                    },
                    "totalKehadiran": 12,
                    "submittedTugas": 3,
                    "countPresensi": {"H": 12, "A": 0, "i": 0, "S": 0},
                    "laporanPresensi": [],
                    "siakadApp": "https://siakadmi.stmik-mi.ac.id",
                },
                "url": "/kelas/42",
                "version": "v1",
            },
        )
    )
    respx.get("https://lms.stmik-mi.ac.id/pengumuman_kelas/get_pengumuman_kelas_by_id/42").mock(
        return_value=httpx.Response(200, json=[{"pengumuman_id": 8, "judul": "UAS"}])
    )

    status = await tk.auth_status()
    assert status["authenticated"] is True
    assert status["mahasiswa"]["nim"] == "2301001"
    assert status["perwalian"]["status"] == "disetujui"

    detail = await tk.get_class_detail(42, sesi_number=2)
    assert len(detail["kelas"]["sesi"]) == 1
    assert detail["kelas"]["sesi"][0]["rencana_materi"] == "Laravel"
    assert detail["announcements"][0]["judul"] == "UAS"

    await tk.aclose()


@respx.mock
async def test_toolkit_submit_quiz_and_exam_detail(tmp_path: Path) -> None:
    tk = _make_toolkit(tmp_path)

    quiz_route = respx.post("https://lms.stmik-mi.ac.id/assignment_kuis").mock(
        return_value=httpx.Response(
            200,
            json={
                "component": "ModulAkademik/Lms/KelasMahasiswa",
                "props": {"flash": {"success": "Kuis dikumpulkan"}, "errors": {}},
                "url": "/kelas/42",
                "version": "v1",
            },
        )
    )
    respx.get("https://lms.stmik-mi.ac.id/kelas/102/uts/soal_ujian").mock(
        return_value=httpx.Response(
            200,
            json={
                "is_share": 1,
                "media_ujian": "upload",
                "kode_soal": "KS-01",
                "nomor_ujian": "UTS-01",
            },
        )
    )

    q_res = await tk.submit_quiz(
        kuis_id=5, kelas_id=42, sesi_id=102, submitted_link="https://forms.gle/xyz"
    )
    assert q_res["flash"]["success"] == "Kuis dikumpulkan"
    sent_quiz = json.loads(quiz_route.calls[0].request.content.decode("utf-8"))
    assert sent_quiz["kuis_id"] == 5
    assert sent_quiz["submitted_link"] == "https://forms.gle/xyz"

    exam = await tk.get_exam_detail(102, "UTS")
    assert exam["jenis_pertemuan"] == "uts"
    assert exam["data"]["nomor_ujian"] == "UTS-01"

    await tk.aclose()


@respx.mock
async def test_toolkit_profile_and_krs_404_fallback(tmp_path: Path) -> None:
    tk = _make_toolkit(tmp_path)

    respx.get("https://lms.stmik-mi.ac.id/gate").mock(
        return_value=httpx.Response(
            200,
            json={
                "component": "ModulAkademik/Akademik/Dashboard",
                "props": {
                    "auth": {"user": {"id": 1, "name": "Siti", "type_user_id": 2}},
                    "mahasiswa": {"nim": "2301001", "ipk": "3.80"},
                },
                "url": "/gate",
                "version": "v1",
            },
        )
    )
    respx.get("https://lms.stmik-mi.ac.id/surat_izin_ujian").mock(
        return_value=httpx.Response(
            200,
            json={
                "component": "SuratIzinUjian/Index",
                "props": {"existingSurat": [{"id": 5, "matakuliah": "AI", "is_verified": 1}]},
                "url": "/surat_izin_ujian",
                "version": "v1",
            },
        )
    )
    respx.get("https://lms.stmik-mi.ac.id/akademik/mahasiswa/informasi_kelas").mock(
        return_value=httpx.Response(
            200,
            json={"perwalian": {"status": "disetujui", "total_sks": "20"}},
        )
    )
    respx.get("https://lms.stmik-mi.ac.id/akademik/kartu_rencana_studi/riwayat_krs").mock(
        return_value=httpx.Response(404, text="Not Found")
    )
    respx.get("https://lms.stmik-mi.ac.id/akademik/kelas_kuliah").mock(
        return_value=httpx.Response(
            200,
            json={
                "component": "ModulAkademik/Akademik/KelasKuliah",
                "props": {
                    "perwalian": {"status": "disetujui"},
                    "kelas": [{"kelas_id": 10, "matakuliah": "AI"}],
                },
                "url": "/akademik/kelas_kuliah",
                "version": "v1",
            },
        )
    )

    profile = await tk.get_profile()
    assert profile["mahasiswa"]["ipk"] == "3.80"
    assert profile["perwalian"]["total_sks"] == "20"
    assert profile["surat_izin_ujian"][0]["matakuliah"] == "AI"

    krs = await tk.get_krs_history()
    assert krs["source"] == "active_semester_fallback"
    assert krs["kelas"][0]["kelas_id"] == 10

    await tk.aclose()


@respx.mock
async def test_toolkit_exam_room_submit_confirmation_guard(tmp_path: Path) -> None:
    tk = _make_toolkit(tmp_path)

    respx.get("https://lms.stmik-mi.ac.id/room/UTS-02/42/room").mock(
        return_value=httpx.Response(
            200,
            json={
                "component": "Lms/RoomUjian",
                "props": {
                    "ujian": {"id": 9, "kode_soal": "KS-02"},
                    "soal": [
                        {"id_soal": 1, "saved_id": 10, "saved_id_option": 101},
                        {"id_soal": 2, "saved_id": None, "saved_id_option": None},
                    ],
                },
                "url": "/room/UTS-02/42/room",
                "version": "v1",
            },
        )
    )
    submit_route = respx.post("https://lms.stmik-mi.ac.id/room/submit").mock(
        return_value=httpx.Response(
            200,
            json={
                "component": "Lms/RoomUjian",
                "props": {"flash": {"success": "Ujian disubmit"}, "errors": {}},
                "url": "/kelas/42",
                "version": "v1",
            },
        )
    )

    dry_run = await tk.submit_exam_room(
        nomor_ujian="UTS-02", kelas_id=42, kode_soal="KS-02", confirm_permanent_submit=False
    )
    assert dry_run["submitted"] is False
    assert dry_run["confirmation_required"] is True
    assert dry_run["answered_count"] == 1
    assert dry_run["unanswered_count"] == 1
    assert submit_route.call_count == 0

    final = await tk.submit_exam_room(
        nomor_ujian="UTS-02", kelas_id=42, kode_soal="KS-02", confirm_permanent_submit=True
    )
    assert final["submitted"] is True
    assert final["flash"]["success"] == "Ujian disubmit"
    assert submit_route.call_count == 1

    await tk.aclose()


@respx.mock
async def test_mcp_tool_save_exam_options_batch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    tk = _make_toolkit(tmp_path)
    monkeypatch.setattr("stmik_mi_lms_mcp.server.get_toolkit", lambda: tk)

    save_route = respx.post("https://lms.stmik-mi.ac.id/room/save_option").mock(
        return_value=httpx.Response(
            200,
            json={
                "component": "Lms/RoomUjian",
                "props": {"flash": {"success": "Saved"}, "errors": {}},
                "url": "/room/UTS-02/42/room",
                "version": "v1",
            },
        )
    )

    result = await mcp.call_tool(
        "lms_save_exam_options",
        {
            "kelas_id": 42,
            "nomor_ujian": "UTS-02",
            "kode_soal": "KS-02",
            "answers": [
                {"id_soal": 1, "id_option": 101},
                {"id_soal": 2, "id_option": 202, "saved_id": 77},
            ],
        },
    )
    assert result.is_error is False
    structured = result.structured_content
    assert structured is not None
    assert structured["total"] == 2
    assert structured["saved_count"] == 2
    assert structured["failed_count"] == 0
    assert structured["all_saved"] is True
    assert save_route.call_count == 2
    assert json.loads(save_route.calls[1].request.content) == {
        "saved_id": 77,
        "kelas_id": 42,
        "nomor_ujian": "UTS-02",
        "id_soal": 2,
        "id_option": 202,
        "kode_soal": "KS-02",
    }

    await tk.aclose()
