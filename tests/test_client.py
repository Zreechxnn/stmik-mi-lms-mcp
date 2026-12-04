"""Unit tests for LmsClient HTTP, CSRF, Inertia, security, and session behaviors."""

from __future__ import annotations

import asyncio
import html
import json
from pathlib import Path

import httpx
import pytest
import respx

from stmik_mi_lms_mcp.client import (
    ExamOptionAnswer,
    LmsAuthError,
    LmsClient,
    LmsHttpError,
    LmsValidationError,
    SessionExpiredError,
)
from stmik_mi_lms_mcp.config import Settings
from stmik_mi_lms_mcp.session_store import InMemoryCredentialProvider, SessionData, SessionStore


def _make_html_page(component: str, props: dict, version: str = "v1") -> str:
    payload = html.escape(
        json.dumps({"component": component, "props": props, "url": "/gate", "version": version}),
        quote=True,
    )
    return f'<html><body><div id="app" data-page="{payload}"></div></body></html>'


def _make_client(
    tmp_path: Path,
    *,
    email: str | None = None,
    password: str | None = None,
    **settings_overrides: object,
) -> LmsClient:
    defaults: dict[str, object] = {
        "base_url": "https://lms.stmik-mi.ac.id",
        "session_path": tmp_path / "session.json",
        "download_dir": tmp_path / "downloads",
    }
    defaults.update(settings_overrides)
    settings = Settings(**defaults)
    store = SessionStore(settings.session_path)
    credentials = InMemoryCredentialProvider(email, password)
    return LmsClient(settings, store, credentials=credentials)


@respx.mock
async def test_login_with_credentials_decodes_xsrf_and_persists_session(tmp_path: Path) -> None:
    client = _make_client(tmp_path)

    respx.get("https://lms.stmik-mi.ac.id/sanctum/csrf-cookie").mock(
        return_value=httpx.Response(
            204,
            headers={
                "Set-Cookie": "XSRF-TOKEN=abc%3D123; Path=/, lms_mi_session=sess1; Path=/"
            },
        )
    )
    respx.get("https://lms.stmik-mi.ac.id/login").mock(
        return_value=httpx.Response(
            200,
            text=_make_html_page("Auth/Login", {"auth": {"user": ""}, "errors": {}}, version="v10"),
        )
    )
    login_route = respx.post("https://lms.stmik-mi.ac.id/login").mock(
        return_value=httpx.Response(
            302,
            headers={
                "Location": "https://lms.stmik-mi.ac.id/gate",
                "Set-Cookie": "lms_mi_session=sess2; Path=/",
            },
        )
    )
    respx.get("https://lms.stmik-mi.ac.id/gate").mock(
        return_value=httpx.Response(
            200,
            json={
                "component": "HomeGate/Index",
                "props": {"auth": {"user": {"id": 7, "name": "Budi", "type_user_id": 2}}},
                "url": "/gate",
                "version": "v10",
            },
        )
    )

    result = await client.login_with_credentials("budi@stmik-mi.ac.id", "secret")
    await client.aclose()

    assert result["authenticated"] is True
    assert result["user"]["name"] == "Budi"
    assert login_route.calls[0].request.headers["x-xsrf-token"] == "abc=123"
    saved = client.store.load()
    assert saved.cookies["lms_mi_session"] == "sess2"
    assert saved.inertia_version == "v10"


@respx.mock
async def test_login_with_invalid_credentials_raises_auth_error(tmp_path: Path) -> None:
    client = _make_client(tmp_path)

    respx.get("https://lms.stmik-mi.ac.id/sanctum/csrf-cookie").mock(
        return_value=httpx.Response(204, headers={"Set-Cookie": "XSRF-TOKEN=tok; Path=/"})
    )
    respx.get("https://lms.stmik-mi.ac.id/login").mock(
        return_value=httpx.Response(
            200,
            text=_make_html_page("Auth/Login", {"auth": {"user": ""}, "errors": {}}),
        )
    )
    respx.post("https://lms.stmik-mi.ac.id/login").mock(
        return_value=httpx.Response(
            200,
            json={
                "component": "Auth/Login",
                "props": {"errors": {"email": "These credentials do not match our records."}},
                "url": "/login",
                "version": "v1",
            },
        )
    )

    with pytest.raises(LmsAuthError, match="do not match"):
        await client.login_with_credentials("wrong@stmik-mi.ac.id", "bad")
    await client.aclose()


@respx.mock
async def test_get_inertia_refreshes_version_on_409_conflict(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    client.store.save(SessionData(cookies={"lms_mi_session": "s1"}, inertia_version="old"))
    client.reload_session_from_store()

    kelas_route = respx.get("https://lms.stmik-mi.ac.id/akademik/kelas_kuliah").mock(
        side_effect=[
            httpx.Response(409, headers={"X-Inertia-Location": "https://lms.stmik-mi.ac.id/akademik/kelas_kuliah"}),
            httpx.Response(
                200,
                json={
                    "component": "ModulAkademik/Akademik/KelasKuliah",
                    "props": {"kelas": [{"kelas_id": 12, "matakuliah": "Algoritma"}]},
                    "url": "/akademik/kelas_kuliah",
                    "version": "new-v2",
                },
            ),
        ]
    )
    respx.get("https://lms.stmik-mi.ac.id/gate").mock(
        return_value=httpx.Response(
            200,
            text=_make_html_page("HomeGate/Index", {"auth": {"user": {"id": 1}}}, version="new-v2"),
        )
    )

    page = await client.get_inertia("/akademik/kelas_kuliah")
    await client.aclose()

    assert kelas_route.call_count == 2
    assert page["props"]["kelas"][0]["kelas_id"] == 12
    assert client.store.load().inertia_version == "new-v2"


@respx.mock
async def test_session_expired_auto_reauth_when_credentials_configured(tmp_path: Path) -> None:
    client = _make_client(tmp_path, email="mhs@stmik-mi.ac.id", password="pw")

    schedule_route = respx.get("https://lms.stmik-mi.ac.id/akademik/mahasiswa/weekly_jadwal").mock(
        side_effect=[
            httpx.Response(302, headers={"Location": "https://lms.stmik-mi.ac.id/login"}),
            httpx.Response(200, json=[{"id": 99, "matakuliah": "Basis Data"}]),
        ]
    )
    respx.get("https://lms.stmik-mi.ac.id/sanctum/csrf-cookie").mock(
        return_value=httpx.Response(204, headers={"Set-Cookie": "XSRF-TOKEN=t1; Path=/"})
    )
    respx.get("https://lms.stmik-mi.ac.id/login").mock(
        return_value=httpx.Response(
            200,
            text=_make_html_page("Auth/Login", {"auth": {"user": ""}, "errors": {}}),
        )
    )
    respx.post("https://lms.stmik-mi.ac.id/login").mock(
        return_value=httpx.Response(
            200,
            json={
                "component": "HomeGate/Index",
                "props": {"auth": {"user": {"id": 5}}, "errors": {}},
                "url": "/gate",
                "version": "v1",
            },
        )
    )

    data = await client.get_json("/akademik/mahasiswa/weekly_jadwal")
    await client.aclose()

    assert schedule_route.call_count == 2
    assert data == [{"id": 99, "matakuliah": "Basis Data"}]


@respx.mock
async def test_session_expired_without_credentials_raises_actionable_error(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    respx.get("https://lms.stmik-mi.ac.id/gate").mock(
        return_value=httpx.Response(302, headers={"Location": "https://lms.stmik-mi.ac.id/login"})
    )

    with pytest.raises(SessionExpiredError, match="lms_login_google"):
        await client.get_inertia("/gate")
    await client.aclose()


@respx.mock
async def test_download_file_sanitizes_filename_and_blocks_untrusted_hosts(tmp_path: Path) -> None:
    client = _make_client(tmp_path)

    with pytest.raises(LmsValidationError, match="untrusted URL"):
        await client.download_file("https://evil.example.com/secret.pdf")

    with pytest.raises(LmsValidationError, match="untrusted URL"):
        await client.download_file("http://lms.stmik-mi.ac.id/insecure.pdf")

    respx.get("https://siakadmi.stmik-mi.ac.id/download_materi/10/1").mock(
        return_value=httpx.Response(
            200,
            headers={
                "Content-Type": "application/pdf",
                "Content-Disposition": 'attachment; filename="../../pertemuan_1.pdf"',
                "Set-Cookie": "XSRF-TOKEN=siakad_xsrf; Path=/",
            },
            content=b"%PDF-1.4 fake",
        )
    )

    client.store.save(SessionData(cookies={"XSRF-TOKEN": "lms_xsrf", "lms_mi_session": "s1"}))
    client.reload_session_from_store()

    saved = await client.download_file("https://siakadmi.stmik-mi.ac.id/download_materi/10/1")
    assert Path(saved["saved_path"]).parent == (tmp_path / "downloads").resolve()
    assert saved["filename"] == "pertemuan_1.pdf"
    assert Path(saved["saved_path"]).read_bytes() == b"%PDF-1.4 fake"
    assert client.store.load().cookies["XSRF-TOKEN"] == "lms_xsrf"
    assert client._xsrf_header(client._ensure_http()) == {"X-XSRF-TOKEN": "lms_xsrf"}

    respx.get("https://lms.stmik-mi.ac.id/akademik/download_lampiran_tugas/1").mock(
        return_value=httpx.Response(200, headers={"Content-Type": "text/html"}, text="<html>Login</html>")
    )
    with pytest.raises(LmsHttpError, match="HTML"):
        await client.download_file("/akademik/download_lampiran_tugas/1")

    await client.aclose()


@respx.mock
async def test_submit_assignment_validation_and_requests(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    client.store.save(SessionData(cookies={"XSRF-TOKEN": "x1", "lms_mi_session": "s1"}))
    client.reload_session_from_store()

    bad_ext = tmp_path / "script.exe"
    bad_ext.write_bytes(b"MZ")
    with pytest.raises(ValueError, match="Unsupported file extension"):
        await client.submit_assignment(
            tugas_id=1, kelas_id=2, sesi_id=3, jenis_tugas="upload", file_path=str(bad_ext)
        )

    oversized = tmp_path / "big.pdf"
    oversized.write_bytes(b"0" * (3 * 1024 * 1024 + 1))
    with pytest.raises(ValueError, match="exceeds"):
        await client.submit_assignment(
            tugas_id=1, kelas_id=2, sesi_id=3, jenis_tugas="upload", file_path=str(oversized)
        )

    valid_pdf = tmp_path / "tugas1.pdf"
    valid_pdf.write_bytes(b"%PDF-1.4 ok")

    upload_route = respx.post("https://lms.stmik-mi.ac.id/assignment_tugas").mock(
        return_value=httpx.Response(
            200,
            json={
                "component": "ModulAkademik/Lms/KelasMahasiswa",
                "props": {"flash": {"success": "Tugas berhasil dikumpulkan"}, "errors": {}},
                "url": "/kelas/2",
                "version": "v1",
            },
        )
    )

    res_upload = await client.submit_assignment(
        tugas_id=1, kelas_id=2, sesi_id=3, jenis_tugas="upload", file_path=str(valid_pdf)
    )
    assert res_upload["flash"]["success"] == "Tugas berhasil dikumpulkan"
    assert b"tugas1.pdf" in upload_route.calls[0].request.content
    assert b"application/pdf" in upload_route.calls[0].request.content

    res_inferred = await client.submit_assignment(
        tugas_id=1,
        kelas_id=2,
        sesi_id=3,
        file_bytes=b"%PDF-1.4 inferred",
        file_name="inferred.pdf",
    )
    assert res_inferred["flash"]["success"] == "Tugas berhasil dikumpulkan"
    assert b"inferred.pdf" in upload_route.calls[1].request.content

    res_link = await client.submit_assignment(
        tugas_id=1,
        kelas_id=2,
        sesi_id=3,
        jenis_tugas="link",
        link_tugas="https://drive.google.com/file/d/abc",
    )
    assert res_link["flash"]["success"] == "Tugas berhasil dikumpulkan"
    sent_json = json.loads(upload_route.calls[2].request.content.decode("utf-8"))
    assert sent_json["tugas_perkuliahan_id"] == 1
    assert sent_json["jenis_tugas"] == "link"
    assert sent_json["link_tugas"] == "https://drive.google.com/file/d/abc"

    await client.aclose()


@respx.mock
async def test_forum_and_attendance_endpoints(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    client.store.save(SessionData(cookies={"XSRF-TOKEN": "x1", "lms_mi_session": "s1"}))
    client.reload_session_from_store()

    forum_route = respx.post("https://lms.stmik-mi.ac.id/post_forum").mock(
        return_value=httpx.Response(
            200,
            json={
                "component": "ModulAkademik/Lms/KelasMahasiswa",
                "props": {"flash": {"success": "Tanggapan diposting"}, "errors": {}},
                "url": "/kelas/2",
                "version": "v1",
            },
        )
    )
    att_route = respx.post("https://lms.stmik-mi.ac.id/akademik/mahasiswa/print_presensi").mock(
        return_value=httpx.Response(
            200,
            json={
                "component": "ModulAkademik/Akademik/JadwalMingguan",
                "props": {"flash": {"success": "Presensi dicatat"}, "errors": {}},
                "url": "/akademik/jadwal_mingguan",
                "version": "v1",
            },
        )
    )
    qr_route = respx.get("https://lms.stmik-mi.ac.id/qrcode_presensi/2/9").mock(
        return_value=httpx.Response(
            200,
            json={
                "component": "ModulAkademik/Akademik/JadwalMingguan",
                "props": {"flash": {"success": "QR presensi valid"}, "errors": {}},
                "url": "/akademik/jadwal_mingguan",
                "version": "v1",
            },
        )
    )

    f_res = await client.post_forum(forum_id=10, kelas_id=2, sesi_id=9, comment="Siap hadir")
    a_res = await client.record_attendance(kelas_id=2, sesi_id=9)
    q_res = await client.record_attendance(kelas_id=2, sesi_id=9, qrcode="TOKEN123")

    assert f_res["flash"]["success"] == "Tanggapan diposting"
    assert json.loads(forum_route.calls[0].request.content) == {
        "forum_id": 10,
        "kelas_id": 2,
        "sesi_id": 9,
        "comment": "Siap hadir",
    }
    assert a_res["flash"]["success"] == "Presensi dicatat"
    assert json.loads(att_route.calls[0].request.content) == {"kelas_id": 2, "sesi_id": 9}
    assert q_res["flash"]["success"] == "QR presensi valid"
    assert qr_route.calls[0].request.url.params["qrcode"] == "TOKEN123"

    await client.aclose()


@respx.mock
async def test_exam_upload_and_room_endpoints(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    client.store.save(SessionData(cookies={"XSRF-TOKEN": "x1", "lms_mi_session": "s1"}))
    client.reload_session_from_store()

    respx.get("https://lms.stmik-mi.ac.id/kelas/102/uts/soal_ujian").mock(
        return_value=httpx.Response(
            200,
            json={
                "is_share": 1,
                "media_ujian": "upload",
                "kode_soal": "KS-01",
                "nomor_ujian": "UTS-01",
                "file_soal": "soal.pdf",
            },
        )
    )
    respx.get("https://lms.stmik-mi.ac.id/ujian/42/UTS-01/get_jawaban").mock(
        return_value=httpx.Response(200, json={"jawaban_link": "https://drive.google.com/a", "nilai": 90})
    )

    detail = await client.get_exam_detail(102, "UTS")
    assert detail["media_ujian"] == "upload"
    assert detail["nomor_ujian"] == "UTS-01"

    submission = await client.get_exam_submission(42, "UTS-01")
    assert submission["nilai"] == 90

    with pytest.raises(LmsValidationError, match="Provide at least one"):
        await client.submit_exam_upload(
            ujian="uts", sesi_id=102, kelas_id=42, kode_soal="KS-01", nomor_ujian="UTS-01"
        )

    bad_docx = tmp_path / "jawaban.docx"
    bad_docx.write_bytes(b"PK")
    with pytest.raises(ValueError, match="Unsupported file extension"):
        await client.submit_exam_upload(
            ujian="uts",
            sesi_id=102,
            kelas_id=42,
            kode_soal="KS-01",
            nomor_ujian="UTS-01",
            file_path=str(bad_docx),
        )

    big_pdf = tmp_path / "big_exam.pdf"
    big_pdf.write_bytes(b"0" * (5 * 1024 * 1024 + 1))
    with pytest.raises(ValueError, match="exceeds"):
        await client.submit_exam_upload(
            ujian="uts",
            sesi_id=102,
            kelas_id=42,
            kode_soal="KS-01",
            nomor_ujian="UTS-01",
            file_path=str(big_pdf),
        )

    valid_pdf = tmp_path / "uts.pdf"
    valid_pdf.write_bytes(b"%PDF-1.4 exam")
    upload_route = respx.post("https://lms.stmik-mi.ac.id/ujian/upload_jawaban_ujian").mock(
        return_value=httpx.Response(
            200,
            json={
                "component": "ModulAkademik/Lms/KelasMahasiswa",
                "props": {"flash": {"success": "Jawaban ujian disimpan"}, "errors": {}},
                "url": "/kelas/42",
                "version": "v1",
            },
        )
    )

    up_res = await client.submit_exam_upload(
        ujian="UTS",
        sesi_id=102,
        kelas_id=42,
        kode_soal="KS-01",
        nomor_ujian="UTS-01",
        file_path=str(valid_pdf),
    )
    assert up_res["flash"]["success"] == "Jawaban ujian disimpan"
    assert b"uts.pdf" in upload_route.calls[0].request.content

    link_res = await client.submit_exam_upload(
        ujian="uts",
        sesi_id=102,
        kelas_id=42,
        kode_soal="KS-01",
        nomor_ujian="UTS-01",
        jawaban_link="https://example.com/answer",
    )
    assert link_res["flash"]["success"] == "Jawaban ujian disimpan"
    link_body = json.loads(upload_route.calls[1].request.content.decode("utf-8"))
    assert link_body["jawaban_link"] == "https://example.com/answer"
    assert link_body["jawaban_file"] == ""

    respx.get("https://lms.stmik-mi.ac.id/room/UTS-02/42/room").mock(
        return_value=httpx.Response(
            200,
            json={
                "component": "Lms/RoomUjian",
                "props": {
                    "ujian": {"id": 9, "kode_soal": "KS-02"},
                    "server_time": "2026-11-30T19:00:00Z",
                    "start_at": "2026-11-30T18:00:00Z",
                    "end_at": "2026-11-30T20:00:00Z",
                    "soal": [
                        {"id_soal": 1, "kode_soal": "KS-02", "saved_id": 10, "saved_id_option": 101},
                        {"id_soal": 2, "kode_soal": "KS-02", "saved_id": None, "saved_id_option": None},
                    ],
                },
                "url": "/room/UTS-02/42/room",
                "version": "v1",
            },
        )
    )
    save_route = respx.post("https://lms.stmik-mi.ac.id/room/save_option").mock(
        return_value=httpx.Response(
            200,
            json={"component": "Lms/RoomUjian", "props": {"flash": {}, "errors": {}}, "url": "/room/UTS-02/42/room", "version": "v1"},
        )
    )
    submit_route = respx.post("https://lms.stmik-mi.ac.id/room/submit").mock(
        return_value=httpx.Response(
            200,
            json={"component": "Lms/RoomUjian", "props": {"flash": {"success": "Ujian selesai"}, "errors": {}}, "url": "/kelas/42", "version": "v1"},
        )
    )

    room = await client.enter_exam_room("UTS-02", 42)
    assert room["total_questions"] == 2
    assert room["answered_count"] == 1
    assert room["unanswered_count"] == 1

    await client.save_exam_option(
        kelas_id=42, nomor_ujian="UTS-02", id_soal=2, id_option=202, kode_soal="KS-02"
    )
    assert json.loads(save_route.calls[0].request.content) == {
        "saved_id": None,
        "kelas_id": 42,
        "nomor_ujian": "UTS-02",
        "id_soal": 2,
        "id_option": 202,
        "kode_soal": "KS-02",
    }

    sub_res = await client.submit_exam_room(nomor_ujian="UTS-02", kelas_id=42, kode_soal="KS-02")
    assert sub_res["flash"]["success"] == "Ujian selesai"
    assert json.loads(submit_route.calls[0].request.content) == {
        "nomor_ujian": "UTS-02",
        "kelas_id": 42,
        "kode_soal": "KS-02",
    }

    await client.aclose()


@respx.mock
async def test_save_exam_options_batch_and_error_modes(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    client.store.save(SessionData(cookies={"XSRF-TOKEN": "x1", "lms_mi_session": "s1"}))
    client.reload_session_from_store()

    with pytest.raises(LmsValidationError, match="At least one answer"):
        await client.save_exam_options(
            kelas_id=42, nomor_ujian="UTS-02", kode_soal="KS-02", answers=[]
        )

    with pytest.raises(LmsValidationError, match="nomor_ujian and kode_soal"):
        await client.save_exam_options(
            kelas_id=42,
            nomor_ujian=" ",
            kode_soal="KS-02",
            answers=[ExamOptionAnswer(id_soal=1, id_option=10)],
        )

    save_route = respx.post("https://lms.stmik-mi.ac.id/room/save_option").mock(
        side_effect=[
            httpx.Response(
                200,
                json={"component": "Lms/RoomUjian", "props": {"flash": {"success": "ok-1"}, "errors": {}}, "url": "/room/UTS-02/42/room", "version": "v1"},
            ),
            httpx.Response(
                422,
                json={"errors": {"id_option": ["Option tidak valid"]}},
            ),
            httpx.Response(
                200,
                json={"component": "Lms/RoomUjian", "props": {"flash": {}, "errors": {}}, "url": "/room/UTS-02/42/room", "version": "v1"},
            ),
        ]
    )

    batch_res = await client.save_exam_options(
        kelas_id=42,
        nomor_ujian="UTS-02",
        kode_soal="KS-02",
        answers=[
            ExamOptionAnswer(id_soal=1, id_option=101, saved_id=9),
            ExamOptionAnswer(id_soal=2, id_option=999),
            ExamOptionAnswer(id_soal=3, id_option=303),
        ],
        continue_on_error=True,
    )
    assert batch_res["total"] == 3
    assert batch_res["saved_count"] == 2
    assert batch_res["failed_count"] == 1
    assert batch_res["all_saved"] is False
    assert batch_res["results"][0] == {
        "id_soal": 1,
        "id_option": 101,
        "saved_id": 9,
        "ok": True,
        "flash": {"success": "ok-1"},
    }
    assert batch_res["results"][1]["ok"] is False
    assert "Option tidak valid" in batch_res["results"][1]["error"]
    assert batch_res["results"][2] == {"id_soal": 3, "id_option": 303, "ok": True}
    assert save_route.call_count == 3

    # continue_on_error=False aborts on first LmsError
    save_route.mock(
        return_value=httpx.Response(422, json={"errors": {"id_soal": ["Soal invalid"]}})
    )
    before_abort_calls = save_route.call_count
    with pytest.raises(LmsValidationError, match="Soal invalid"):
        await client.save_exam_options(
            kelas_id=42,
            nomor_ujian="UTS-02",
            kode_soal="KS-02",
            answers=[
                ExamOptionAnswer(id_soal=1, id_option=101),
                ExamOptionAnswer(id_soal=2, id_option=202),
            ],
            continue_on_error=False,
        )
    assert save_route.call_count - before_abort_calls == 1

    # SessionExpiredError fails fast even when continue_on_error=True
    save_route.mock(return_value=httpx.Response(401))
    before_auth_calls = save_route.call_count
    with pytest.raises(SessionExpiredError):
        await client.save_exam_options(
            kelas_id=42,
            nomor_ujian="UTS-02",
            kode_soal="KS-02",
            answers=[
                ExamOptionAnswer(id_soal=1, id_option=101),
                ExamOptionAnswer(id_soal=2, id_option=202),
            ],
            continue_on_error=True,
        )
    assert save_route.call_count - before_auth_calls == 1

    await client.aclose()


@respx.mock
async def test_concurrent_reauth_executes_single_login(tmp_path: Path) -> None:
    client = _make_client(tmp_path, email="mhs@stmik-mi.ac.id", password="pw")

    respx.get("https://lms.stmik-mi.ac.id/sanctum/csrf-cookie").mock(
        return_value=httpx.Response(
            204,
            headers={"Set-Cookie": "XSRF-TOKEN=fresh-xsrf; Path=/, lms_mi_session=fresh-sess; Path=/"},
        )
    )
    respx.get("https://lms.stmik-mi.ac.id/login").mock(
        return_value=httpx.Response(
            200,
            text=_make_html_page("Auth/Login", {"auth": {"user": ""}, "errors": {}}, version="v1"),
        )
    )
    login_post_route = respx.post("https://lms.stmik-mi.ac.id/login").mock(
        return_value=httpx.Response(
            200,
            json={
                "component": "HomeGate/Index",
                "props": {"auth": {"user": {"id": 5}}, "errors": {}},
                "url": "/gate",
                "version": "v1",
            },
        )
    )

    def _save_handler(request: httpx.Request) -> httpx.Response:
        if request.headers.get("x-xsrf-token") != "fresh-xsrf":
            return httpx.Response(419)
        return httpx.Response(
            200,
            json={
                "component": "Lms/RoomUjian",
                "props": {"flash": {"success": "saved"}, "errors": {}},
                "url": "/room/UTS-02/42/room",
                "version": "v1",
            },
        )

    respx.post("https://lms.stmik-mi.ac.id/room/save_option").mock(side_effect=_save_handler)

    results = await asyncio.gather(
        *(
            client.save_exam_option(
                kelas_id=42,
                nomor_ujian="UTS-02",
                id_soal=idx,
                id_option=100 + idx,
                kode_soal="KS-02",
            )
            for idx in range(1, 11)
        )
    )
    assert len(results) == 10
    assert all(r["flash"]["success"] == "saved" for r in results)
    assert login_post_route.call_count == 1

    await client.aclose()


@respx.mock
async def test_post_inertia_handles_409_429_204_and_unchanged_cookies(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = _make_client(tmp_path)
    client.store.save(
        SessionData(cookies={"XSRF-TOKEN": "x1", "lms_mi_session": "s1"}, inertia_version="old")
    )
    client.reload_session_from_store()

    save_calls = 0
    orig_save = client.store.save

    def _spy_save(data: SessionData) -> None:
        nonlocal save_calls
        save_calls += 1
        orig_save(data)

    monkeypatch.setattr(client.store, "save", _spy_save)

    # 1. 204 No Content without Set-Cookie skips disk write
    save_route = respx.post("https://lms.stmik-mi.ac.id/room/save_option").mock(
        return_value=httpx.Response(204)
    )
    res_204 = await client.save_exam_option(
        kelas_id=42, nomor_ujian="UTS-02", id_soal=1, id_option=10, kode_soal="KS-02"
    )
    assert res_204 == {"ok": True, "status_code": 204}
    assert save_calls == 0

    # 2. 429 rate-limit honors Retry-After and retries cleanly
    before_rl = save_route.call_count
    save_route.mock(
        side_effect=[
            httpx.Response(429, headers={"Retry-After": "0.1"}),
            httpx.Response(200, json={"saved_id": 55}),
        ]
    )
    res_429 = await client.save_exam_option(
        kelas_id=42, nomor_ujian="UTS-02", id_soal=2, id_option=20, kode_soal="KS-02"
    )
    assert res_429 == {"data": {"saved_id": 55}}
    assert save_route.call_count - before_rl == 2

    # 3. Post-redirect GET returning 409 refreshes version and fetches GET without re-posting
    respx.get("https://lms.stmik-mi.ac.id/gate").mock(
        return_value=httpx.Response(
            200,
            text=_make_html_page("HomeGate/Index", {"auth": {"user": {"id": 1}}}, version="new-v2"),
        )
    )
    before_redirect_post = save_route.call_count
    save_route.mock(
        return_value=httpx.Response(
            302,
            headers={"Location": "https://lms.stmik-mi.ac.id/room/UTS-02/42/room"},
        )
    )
    room_get_route = respx.get("https://lms.stmik-mi.ac.id/room/UTS-02/42/room").mock(
        side_effect=[
            httpx.Response(
                409,
                headers={"X-Inertia-Location": "https://lms.stmik-mi.ac.id/room/UTS-02/42/room"},
            ),
            httpx.Response(
                200,
                json={
                    "component": "Lms/RoomUjian",
                    "props": {"flash": {"success": "updated"}, "errors": {}},
                    "url": "/room/UTS-02/42/room",
                    "version": "new-v2",
                },
            ),
        ]
    )
    res_409_redirect = await client.save_exam_option(
        kelas_id=42, nomor_ujian="UTS-02", id_soal=3, id_option=30, kode_soal="KS-02"
    )
    assert res_409_redirect["flash"]["success"] == "updated"
    assert save_route.call_count - before_redirect_post == 1
    assert room_get_route.call_count == 2

    await client.aclose()


@respx.mock
async def test_save_exam_options_26_questions_chunked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("stmik_mi_lms_mcp.client._EXAM_CHUNK_PAUSE_SECONDS", 0.0)
    client = _make_client(tmp_path)
    client.store.save(SessionData(cookies={"XSRF-TOKEN": "x1", "lms_mi_session": "s1"}))
    client.reload_session_from_store()

    save_route = respx.post("https://lms.stmik-mi.ac.id/room/save_option").mock(
        return_value=httpx.Response(204)
    )
    answers = [ExamOptionAnswer(id_soal=i, id_option=1000 + i) for i in range(1, 27)]
    res = await client.save_exam_options(
        kelas_id=1815,
        nomor_ujian="UTS-UJ2612010934",
        kode_soal="KS-26",
        answers=answers,
    )
    assert res["total"] == 26
    assert res["saved_count"] == 26
    assert res["failed_count"] == 0
    assert res["all_saved"] is True
    assert save_route.call_count == 26

    await client.aclose()


@respx.mock
async def test_post_inertia_429_rewinds_multipart_upload_and_validates_exam_options(
    tmp_path: Path,
) -> None:
    client = _make_client(tmp_path)
    client.store.save(SessionData(cookies={"XSRF-TOKEN": "x1", "lms_mi_session": "s1"}))
    client.reload_session_from_store()

    with pytest.raises(LmsValidationError, match="id_soal and id_option are required"):
        await client.save_exam_option(
            kelas_id=42, nomor_ujian="UTS-02", id_soal="  ", id_option=10, kode_soal="KS-02"
        )

    with pytest.raises(LmsValidationError, match="id_soal and id_option are required"):
        await client.save_exam_option(
            kelas_id=42, nomor_ujian="UTS-02", id_soal=1, id_option=" ", kode_soal="KS-02"
        )

    pdf_file = tmp_path / "tugas_rewind.pdf"
    expected_bytes = b"%PDF-1.4\nmultipart-rewind-payload-check"
    pdf_file.write_bytes(expected_bytes)

    seen_bodies: list[bytes] = []

    def _upload_handler(request: httpx.Request) -> httpx.Response:
        seen_bodies.append(request.content)
        if len(seen_bodies) == 1:
            return httpx.Response(429, headers={"Retry-After": "0.1"})
        return httpx.Response(
            200,
            json={
                "component": "ModulAkademik/Lms/KelasMahasiswa",
                "props": {"flash": {"success": "Uploaded after retry"}, "errors": {}},
                "url": "/kelas/2",
                "version": "v1",
            },
        )

    respx.post("https://lms.stmik-mi.ac.id/assignment_tugas").mock(side_effect=_upload_handler)

    result = await client.submit_assignment(
        tugas_id=1, kelas_id=2, sesi_id=3, jenis_tugas="upload", file_path=str(pdf_file)
    )
    assert result["flash"]["success"] == "Uploaded after retry"
    assert len(seen_bodies) == 2
    assert expected_bytes in seen_bodies[0]
    assert expected_bytes in seen_bodies[1]

    await client.aclose()


@respx.mock
async def test_request_inertia_patch_put_delete_and_exam_permit(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    client.store.save(SessionData(cookies={"XSRF-TOKEN": "x1", "lms_mi_session": "s1"}, inertia_version="v1"))
    client.reload_session_from_store()

    patch_route = respx.patch("https://lms.stmik-mi.ac.id/test/patch").mock(
        return_value=httpx.Response(
            200,
            json={"component": "Test", "props": {"flash": {"success": "patched"}, "errors": {}}, "url": "/test", "version": "v1"},
        )
    )
    put_route = respx.put("https://lms.stmik-mi.ac.id/test/put").mock(
        return_value=httpx.Response(422, json={"errors": {"field": ["Invalid value"]}})
    )
    del_route = respx.delete("https://lms.stmik-mi.ac.id/test/del").mock(
        return_value=httpx.Response(204)
    )

    p_res = await client.patch_inertia("/test/patch", json_body={"a": 1})
    assert p_res["flash"]["success"] == "patched"
    assert patch_route.calls[0].request.headers["x-xsrf-token"] == "x1"

    with pytest.raises(LmsValidationError, match="Invalid value"):
        await client.put_inertia("/test/put", json_body={"a": 2})
    assert put_route.call_count == 1

    d_res = await client.delete_inertia("/test/del")
    assert d_res == {"ok": True, "status_code": 204}
    assert del_route.call_count == 1

    respx.get("https://lms.stmik-mi.ac.id/gate").mock(
        return_value=httpx.Response(
            200,
            json={
                "component": "HomeGate/Index",
                "props": {"auth": {"user": {"id": 1}}, "mahasiswa": {"nim": "23110533", "nama_mahasiswa": "RECHAN"}},
                "url": "/gate",
                "version": "v1",
            },
        )
    )
    permit_route = respx.post("https://lms.stmik-mi.ac.id/post/surat_izin_ujian").mock(
        return_value=httpx.Response(
            200,
            json={"component": "SuratIzinUjian/Index", "props": {"flash": {"success": "Diajukan"}, "errors": {}}, "url": "/surat_izin_ujian", "version": "v1"},
        )
    )

    permit_res = await client.submit_exam_permit(
        kelas_id=99,
        keterangan="Bentrok jadwal kerja",
        signature_png_base64="AAAA",
    )
    assert permit_res["flash"]["success"] == "Diajukan"
    sent_permit = json.loads(permit_route.calls[0].request.content.decode("utf-8"))
    assert sent_permit == {
        "nim": "23110533",
        "nama_mahasiswa": "RECHAN",
        "kelas_id": 99,
        "keterangan": "Bentrok jadwal kerja",
        "tanda_tangan": "data:image/png;base64,AAAA",
    }

    await client.aclose()
