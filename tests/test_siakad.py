"""Unit and contract tests for SIAKAD client and MCP tools."""

from __future__ import annotations

import html
import json
from pathlib import Path

import httpx
import pytest
import respx

from stmik_mi_lms_mcp.client import LmsClient, LmsValidationError, SiakadClient
from stmik_mi_lms_mcp.config import Settings
from stmik_mi_lms_mcp.server import LmsToolkit, mcp
from stmik_mi_lms_mcp.session_store import InMemoryCredentialProvider, OriginSession, SessionData, SessionStore


def _make_html_page(component: str, props: dict, version: str = "v-siakad-1") -> str:
    payload = html.escape(
        json.dumps({"component": component, "props": props, "url": "/gate", "version": version}),
        quote=True,
    )
    return f'<html><body><div id="app" data-page="{payload}"></div></body></html>'


def _make_toolkit(
    tmp_path: Path,
    *,
    email: str | None = None,
    password: str | None = None,
    **overrides: object,
) -> LmsToolkit:
    defaults: dict[str, object] = {
        "base_url": "https://lms.example.test",
        "siakad_base_url": "https://siakad.example.test",
        "session_path": tmp_path / "session.json",
        "download_dir": tmp_path / "downloads",
    }
    defaults.update(overrides)
    tk = LmsToolkit(Settings(**defaults), credentials=InMemoryCredentialProvider(email, password))
    tk.store.save(
        SessionData(
            cookies={"XSRF-TOKEN": "lms-tok", "lms_mi_session": "lms-sess"},
            inertia_version="lms-v1",
            origins={
                "siakad.example.test": OriginSession(
                    cookies={"XSRF-TOKEN": "siakad-tok", "siakad_session": "siakad-sess"},
                    inertia_version="siakad-v1",
                )
            },
        )
    )
    tk.client.reload_session_from_store()
    tk.siakad.reload_session_from_store()
    return tk


def test_session_store_origin_isolation_and_legacy_load(tmp_path: Path) -> None:
    session_path = tmp_path / "session.json"
    session_path.write_text(
        json.dumps({"cookies": {"lms_mi_session": "legacy"}, "inertia_version": "v0"}),
        encoding="utf-8",
    )
    store = SessionStore(session_path)
    loaded = store.load()
    assert loaded.get_origin(None) == ({"lms_mi_session": "legacy"}, "v0")
    assert loaded.get_origin("siakad.example.test") == ({}, None)

    store.update_origin(
        "siakad.example.test",
        cookies={"siakad_session": "s1", "XSRF-TOKEN": "xtok"},
        inertia_version="sv1",
    )
    after_siakad = store.load()
    assert after_siakad.get_origin(None) == ({"lms_mi_session": "legacy"}, "v0")
    assert after_siakad.get_origin("siakad.example.test") == (
        {"siakad_session": "s1", "XSRF-TOKEN": "xtok"},
        "sv1",
    )

    store.update_origin(
        None,
        cookies={"lms_mi_session": "new-lms"},
        inertia_version="v1",
    )
    after_lms = store.load()
    assert after_lms.get_origin(None) == ({"lms_mi_session": "new-lms"}, "v1")
    assert after_lms.get_origin("siakad.example.test") == (
        {"siakad_session": "s1", "XSRF-TOKEN": "xtok"},
        "sv1",
    )


@respx.mock
async def test_siakad_login_and_session_isolation_from_lms(tmp_path: Path) -> None:
    settings = Settings(
        base_url="https://lms.example.test",
        siakad_base_url="https://siakad.example.test",
        session_path=tmp_path / "session.json",
        download_dir=tmp_path / "downloads",
    )
    store = SessionStore(settings.session_path)
    store.save(
        SessionData(
            cookies={"XSRF-TOKEN": "lms-xsrf", "lms_mi_session": "lms-s1"},
            inertia_version="lms-v1",
        )
    )
    creds = InMemoryCredentialProvider("mhs@example.test", "secret")

    lms = LmsClient(settings, store, credentials=creds)
    siakad = SiakadClient(settings, store, credentials=creds)

    respx.get("https://siakad.example.test/sanctum/csrf-cookie").mock(
        return_value=httpx.Response(
            204,
            headers={"Set-Cookie": "XSRF-TOKEN=siakad%3Dxsrf; Path=/, siakad_session=ss1; Path=/"},
        )
    )
    respx.get("https://siakad.example.test/login").mock(
        return_value=httpx.Response(
            200,
            text=_make_html_page("Auth/Login", {"auth": {"user": ""}, "errors": {}}, version="sk-v1"),
        )
    )
    login_route = respx.post("https://siakad.example.test/login").mock(
        return_value=httpx.Response(
            302,
            headers={
                "Location": "https://siakad.example.test/gate",
                "Set-Cookie": "siakad_session=ss2; Path=/",
            },
        )
    )
    respx.get("https://siakad.example.test/gate").mock(
        return_value=httpx.Response(
            200,
            text=_make_html_page(
                "HomeGate/Index",
                {"auth": {"user": {"id": 2535, "name": "Rechan", "nim": "23110533"}}},
                version="sk-v2",
            ),
        )
    )

    res = await siakad.login_with_credentials("mhs@example.test", "secret")
    assert res["authenticated"] is True
    assert res["user"]["nim"] == "23110533"
    assert login_route.calls[0].request.headers["x-xsrf-token"] == "siakad=xsrf"

    saved = store.load()
    assert saved.cookies == {"XSRF-TOKEN": "lms-xsrf", "lms_mi_session": "lms-s1"}
    assert saved.inertia_version == "lms-v1"
    siakad_cookies, siakad_ver = saved.get_origin("siakad.example.test")
    assert siakad_cookies["siakad_session"] == "ss2"
    assert siakad_ver == "sk-v2"

    await lms.aclose()
    await siakad.aclose()


@respx.mock
async def test_siakad_auto_reauth_and_student_endpoints(tmp_path: Path) -> None:
    tk = _make_toolkit(tmp_path, email="mhs@example.test", password="secret")

    dash_route = respx.get("https://siakad.example.test/akademik/dashboard").mock(
        side_effect=[
            httpx.Response(419),
            httpx.Response(
                200,
                json={
                    "component": "ModulAkademik/Akademik/Dashboard",
                    "props": {
                        "mahasiswa": {"nim": "23110533", "ipk": "3.71", "ips": [{"semester": 1, "ips": 3.5}]},
                        "today": "Selasa, 01 Desember 2026",
                        "isBanned": 0,
                        "sisaTagihan": "4000000.00",
                        "totalTagihan": "28750000.00",
                        "totalKonfirmasi": 0,
                        "pengumuman": [{"judul": "UAS"}],
                    },
                    "url": "/akademik/dashboard",
                    "version": "siakad-v1",
                },
            ),
        ]
    )
    respx.get("https://siakad.example.test/sanctum/csrf-cookie").mock(
        return_value=httpx.Response(204, headers={"Set-Cookie": "XSRF-TOKEN=fresh; Path=/"})
    )
    respx.get("https://siakad.example.test/login").mock(
        return_value=httpx.Response(
            200,
            text=_make_html_page("Auth/Login", {"auth": {"user": ""}, "errors": {}}, version="siakad-v1"),
        )
    )
    respx.post("https://siakad.example.test/login").mock(
        return_value=httpx.Response(
            200,
            json={
                "component": "HomeGate/Index",
                "props": {"auth": {"user": {"id": 2535, "name": "Rechan"}}, "errors": {}},
                "url": "/gate",
                "version": "siakad-v1",
            },
        )
    )
    respx.get("https://siakad.example.test/akademik/nilai_kuliah").mock(
        return_value=httpx.Response(
            200,
            json={
                "component": "NilaiKuliah/Index",
                "props": {
                    "nim": "23110533",
                    "nilaiKuliah": [{"kode_mk": "IF3305", "matakuliah": "Algoritma", "grade": "A"}],
                    "khs": {"ipk": "3.71", "khs": [{"semester": 1, "ips": 3.5}]},
                    "tahunAkademik": {"0": "20231"},
                    "validation": True,
                    "edomChecker": True,
                    "canView": True,
                    "byPass": True,
                    "kontrakKuliah": [],
                },
                "url": "/akademik/nilai_kuliah",
                "version": "siakad-v1",
            },
        )
    )
    krs_redirect_route = respx.get(
        "https://siakad.example.test/akademik/kartu_rencana_studi/riwayat_krs"
    ).mock(
        side_effect=[
            httpx.Response(
                302,
                headers={"Location": "https://siakad.example.test/akademik/kartu_rencana_studi/riwayat_krs?periode=21"},
            ),
            httpx.Response(
                200,
                json={
                    "component": "PerwalianMahasiswa/RiwayatKRS",
                    "props": {
                        "dataMahasiswa": {"nim": "23110533"},
                        "periodeAkademik": [{"id": 21, "label": "2026 Ganjil"}, {"id": 20, "label": "2025 Genap"}],
                        "queryParams": {"periode": "21"},
                        "riwayatKRS": {"id": 8076, "matakuliah": [{"id": 1, "matakuliah": "AI", "sks": 3}]},
                        "history": [{"id": 1}],
                    },
                    "url": "/akademik/kartu_rencana_studi/riwayat_krs?periode=21",
                    "version": "siakad-v1",
                },
            ),
            httpx.Response(
                200,
                json={
                    "component": "PerwalianMahasiswa/RiwayatKRS",
                    "props": {
                        "dataMahasiswa": {"nim": "23110533"},
                        "periodeAkademik": [{"id": 21, "label": "2026 Ganjil"}, {"id": 20, "label": "2025 Genap"}],
                        "queryParams": {"periode": "20"},
                        "riwayatKRS": {"id": 7500, "matakuliah": [{"id": 2, "matakuliah": "Basis Data", "sks": 3}]},
                        "history": [{"id": 2}],
                    },
                    "url": "/akademik/kartu_rencana_studi/riwayat_krs?periode=20",
                    "version": "siakad-v1",
                },
            ),
        ]
    )
    respx.get("https://siakad.example.test/akademik/kartu_rencana_studi").mock(
        return_value=httpx.Response(
            200,
            json={
                "component": "PerwalianMahasiswa/Index",
                "props": {
                    "mahasiswa": {"nim": "23110533"},
                    "perwalian": {"id": 8076, "status": "disetujui"},
                    "dataPerwalian": "13",
                    "enrolled": {"ipk": "3.71"},
                    "maksimal_sks_perwalian": 24,
                    "valid": {"status": True, "message": "Dibuka"},
                    "mataKuliah": [],
                },
                "url": "/akademik/kartu_rencana_studi",
                "version": "siakad-v1",
            },
        )
    )
    respx.get("https://siakad.example.test/akademik/jadwal").mock(
        return_value=httpx.Response(
            200,
            json={
                "component": "Akademik/JadwalMahasiswa/Index",
                "props": {"kontrak": [{"matakuliah": "Statistika", "hari": "senin"}]},
                "url": "/akademik/jadwal",
                "version": "siakad-v1",
            },
        )
    )
    respx.get("https://siakad.example.test/akademik/tagihan").mock(
        return_value=httpx.Response(
            200,
            json={
                "component": "ModulAkademik/Tagihan/Index",
                "props": {
                    "queryParams": {"page": "1"},
                    "transaksiKeuangan": {
                        "data": [{"id": 121187, "kode_transaksi_keuangan": "INV/20261/0001078"}],
                        "meta": {"current_page": 1, "total": 1},
                        "links": [],
                    },
                },
                "url": "/akademik/tagihan",
                "version": "siakad-v1",
            },
        )
    )
    respx.get("https://siakad.example.test/akademik/tagihan/121187").mock(
        return_value=httpx.Response(
            200,
            json={
                "component": "ModulAkademik/Tagihan/Show",
                "props": {"transaksiKeuangan": {"id": 121187, "nominal": "0.00"}},
                "url": "/akademik/tagihan/121187",
                "version": "siakad-v1",
            },
        )
    )
    respx.get("https://siakad.example.test/sik/transaksi/pembayaran/121187/floating_data").mock(
        return_value=httpx.Response(200, json=[{"id": 121188, "nominal_bayar": "750000.00"}])
    )
    respx.get("https://siakad.example.test/akademik/riwayat_pembayaran").mock(
        return_value=httpx.Response(
            200,
            json={
                "component": "ModulAkademik/RiwayatPembayaran/Index",
                "props": {
                    "hariIni": "2026-12-01",
                    "queryParams": None,
                    "transaksiKeuangan": {
                        "data": [{"id": 121188, "kode_transaksi_keuangan": "PAY/20261/0000451"}],
                        "meta": {"current_page": 1, "total": 1},
                        "links": [],
                    },
                },
                "url": "/akademik/riwayat_pembayaran",
                "version": "siakad-v1",
            },
        )
    )
    respx.get("https://siakad.example.test/akademik/riwayat_pembayaran/121188").mock(
        return_value=httpx.Response(
            200,
            json={
                "component": "ModulAkademik/RiwayatPembayaran/Show",
                "props": {
                    "transaksiKeuangan": {"id": 121188},
                    "detail": [{"id": 1}],
                    "deposit": [],
                    "payDeposit": None,
                },
                "url": "/akademik/riwayat_pembayaran/121188",
                "version": "siakad-v1",
            },
        )
    )
    respx.get("https://siakad.example.test/akademik/kartu_ujian").mock(
        return_value=httpx.Response(
            200,
            json={
                "component": "Akademik/KartuUjian/Index",
                "props": {
                    "periodeAkademik": [{"id": 21, "nama_periode": "2026 Ganjil"}],
                    "isBanned": False,
                    "prodiId": 4,
                    "mahasiswaId": [2396],
                },
                "url": "/akademik/kartu_ujian",
                "version": "siakad-v1",
            },
        )
    )
    respx.get("https://siakad.example.test/profile/profile_mahasiswa").mock(
        return_value=httpx.Response(
            200,
            json={
                "component": "ModulAkademik/Akademik/Profile",
                "props": {"mahasiswa": {"nim": "23110533", "nama_mahasiswa": "RECHAN DINATA"}, "linkBack": "/akademik/dashboard"},
                "url": "/profile/profile_mahasiswa",
                "version": "siakad-v1",
            },
        )
    )
    respx.get("https://siakad.example.test/akademik/penelitian").mock(
        return_value=httpx.Response(
            200,
            json={
                "component": "Akademik/Penelitian/Index",
                "props": {"penelitian": [{"judul": "Skripsi AI"}]},
                "url": "/akademik/penelitian",
                "version": "siakad-v1",
            },
        )
    )

    dash = await tk.siakad_get_dashboard()
    assert dash_route.call_count == 2
    assert dash["sisa_tagihan"] == "4000000.00"
    assert dash["mahasiswa"]["ipk"] == "3.71"

    grades = await tk.siakad_get_grades()
    assert grades["nilai_kuliah"][0]["kode_mk"] == "IF3305"

    krs = await tk.get_krs_history()
    assert krs["source"] == "siakad"
    assert krs["riwayat_krs"]["matakuliah"][0]["matakuliah"] == "AI"
    assert krs_redirect_route.calls[1].request.url.params["periode"] == "21"

    krs_past = await tk.siakad_get_krs_history(periode_id=20)
    assert krs_past["riwayat_krs"]["matakuliah"][0]["matakuliah"] == "Basis Data"
    assert krs_redirect_route.calls[2].request.url.params["periode"] == "20"

    plan = await tk.siakad_get_krs_plan()
    assert plan["maksimal_sks_perwalian"] == 24

    sched = await tk.siakad_get_schedule()
    assert sched["kontrak"][0]["matakuliah"] == "Statistika"

    bills = await tk.siakad_get_bills(page=1, per_page=10, keyword="INV")
    assert bills["data"][0]["id"] == 121187

    bill_detail = await tk.siakad_get_bill_detail(121187)
    assert bill_detail["pembayaran"][0]["id"] == 121188

    payments = await tk.siakad_get_payment_history()
    assert payments["data"][0]["id"] == 121188

    pay_detail = await tk.siakad_get_payment_history(payment_id=121188)
    assert pay_detail["detail"] == [{"id": 1}]

    exam_card = await tk.siakad_get_exam_card_options()
    assert exam_card["is_banned"] is False

    profile = await tk.siakad_get_profile()
    assert profile["mahasiswa"]["nim"] == "23110533"

    research = await tk.siakad_get_research()
    assert research["penelitian"][0]["judul"] == "Skripsi AI"

    with pytest.raises(LmsValidationError, match="page must be >= 1"):
        await tk.siakad_get_bills(page=0)
    with pytest.raises(LmsValidationError, match="per_page"):
        await tk.siakad_get_bills(per_page=101)

    await tk.aclose()


@respx.mock
async def test_siakad_auth_status_dual_login_download_and_logout(tmp_path: Path) -> None:
    tk = _make_toolkit(tmp_path)

    respx.get("https://lms.example.test/gate").mock(
        return_value=httpx.Response(
            200,
            json={
                "component": "HomeGate/Index",
                "props": {"auth": {"user": {"id": 1, "name": "Siti"}}, "mahasiswa": {"nim": "23110533"}},
                "url": "/gate",
                "version": "lms-v1",
            },
        )
    )
    respx.get("https://lms.example.test/akademik/mahasiswa/informasi_kelas").mock(
        return_value=httpx.Response(200, json={"perwalian": {"status": "disetujui"}})
    )
    respx.get("https://siakad.example.test/gate").mock(
        return_value=httpx.Response(
            200,
            json={
                "component": "HomeGate/Index",
                "props": {"auth": {"user": {"id": 1, "name": "Siti", "nim": "23110533"}}},
                "url": "/gate",
                "version": "siakad-v1",
            },
        )
    )

    status = await tk.auth_status()
    assert status["authenticated"] is True
    assert status["siakad"]["authenticated"] is True
    assert status["siakad"]["user"]["nim"] == "23110533"

    respx.get("https://siakad.example.test/storage/bukti.jpg").mock(
        return_value=httpx.Response(
            200,
            headers={"Content-Type": "image/jpeg"},
            content=b"JPEGDATA",
        )
    )
    dl = await tk.download_file("https://siakad.example.test/storage/bukti.jpg")
    assert dl["filename"] == "bukti.jpg"
    assert Path(dl["saved_path"]).read_bytes() == b"JPEGDATA"

    respx.post("https://lms.example.test/logout").mock(return_value=httpx.Response(204))
    respx.post("https://siakad.example.test/logout").mock(return_value=httpx.Response(204))
    out = await tk.logout()
    assert out["logged_out"] is True
    assert not tk.store.path.exists()

    await tk.aclose()


async def test_siakad_mcp_tools_registered_with_read_only_annotations() -> None:
    tools = await mcp.list_tools()
    by_name = {tool.name: tool for tool in tools}
    expected_siakad = {
        "siakad_get_dashboard",
        "siakad_get_grades",
        "siakad_get_krs_history",
        "siakad_get_krs_plan",
        "siakad_get_schedule",
        "siakad_get_bills",
        "siakad_get_bill_detail",
        "siakad_get_payment_history",
        "siakad_get_exam_card_options",
        "siakad_get_profile",
        "siakad_get_research",
    }
    assert expected_siakad.issubset(by_name.keys())
    for name in expected_siakad:
        ann = by_name[name].annotations
        assert ann is not None
        assert ann.read_only_hint is True
        assert ann.destructive_hint is False
        assert ann.idempotent_hint is True


@respx.mock
async def test_lms_krs_history_falls_back_when_siakad_session_expired(tmp_path: Path) -> None:
    tk = _make_toolkit(tmp_path)

    respx.get("https://siakad.example.test/akademik/kartu_rencana_studi/riwayat_krs").mock(
        return_value=httpx.Response(302, headers={"Location": "https://siakad.example.test/login"})
    )
    respx.get("https://lms.example.test/akademik/kartu_rencana_studi/riwayat_krs").mock(
        return_value=httpx.Response(404, text="Not Found")
    )
    respx.get("https://lms.example.test/akademik/mahasiswa/informasi_kelas").mock(
        return_value=httpx.Response(200, json={"perwalian": {"status": "disetujui"}})
    )
    respx.get("https://lms.example.test/akademik/kelas_kuliah").mock(
        return_value=httpx.Response(
            200,
            json={
                "component": "ModulAkademik/Akademik/KelasKuliah",
                "props": {"kelas": [{"kelas_id": 11, "matakuliah": "Jaringan"}]},
                "url": "/akademik/kelas_kuliah",
                "version": "lms-v1",
            },
        )
    )

    krs = await tk.get_krs_history()
    assert krs["source"] == "active_semester_fallback"
    assert krs["kelas"][0]["kelas_id"] == 11
    await tk.aclose()


@respx.mock
async def test_login_credentials_both_and_bill_detail_403_graceful(tmp_path: Path) -> None:
    tk = LmsToolkit(
        Settings(
            base_url="https://lms.example.test",
            siakad_base_url="https://siakad.example.test",
            session_path=tmp_path / "session.json",
            download_dir=tmp_path / "downloads",
        ),
        credentials=InMemoryCredentialProvider("mhs@example.test", "secret"),
    )

    for base, sess_cookie, ver in (
        ("https://lms.example.test", "lms_mi_session=lms-a", "lv1"),
        ("https://siakad.example.test", "siakad_session=siakad-b", "sv1"),
    ):
        respx.get(f"{base}/sanctum/csrf-cookie").mock(
            return_value=httpx.Response(204, headers={"Set-Cookie": f"XSRF-TOKEN=x; Path=/, {sess_cookie}; Path=/"})
        )
        respx.get(f"{base}/login").mock(
            return_value=httpx.Response(
                200,
                text=_make_html_page("Auth/Login", {"auth": {"user": ""}, "errors": {}}, version=ver),
            )
        )
        respx.post(f"{base}/login").mock(
            return_value=httpx.Response(
                200,
                json={
                    "component": "HomeGate/Index",
                    "props": {"auth": {"user": {"id": 1, "name": "Mhs"}}, "errors": {}},
                    "url": "/gate",
                    "version": ver,
                },
            )
        )

    login_res = await tk.login_credentials(target="both")
    assert login_res["authenticated"] is True
    assert login_res["lms"]["authenticated"] is True
    assert login_res["siakad"]["authenticated"] is True

    respx.get("https://siakad.example.test/akademik/tagihan/55").mock(
        return_value=httpx.Response(
            200,
            json={
                "component": "ModulAkademik/Tagihan/Show",
                "props": {"transaksiKeuangan": {"id": 55, "nominal": "100000.00"}},
                "url": "/akademik/tagihan/55",
                "version": "sv1",
            },
        )
    )
    respx.get("https://siakad.example.test/sik/transaksi/pembayaran/55/floating_data").mock(
        return_value=httpx.Response(403, json={"message": "User does not have the right roles."})
    )
    bill = await tk.siakad_get_bill_detail(55)
    assert bill["transaksi_keuangan"]["id"] == 55
    assert bill["pembayaran"] == []

    await tk.aclose()


@respx.mock
async def test_siakad_update_profile_partial_merge_and_photo_upload(tmp_path: Path) -> None:
    tk = _make_toolkit(tmp_path)

    respx.get("https://siakad.example.test/profile/profile_mahasiswa").mock(
        return_value=httpx.Response(
            200,
            json={
                "component": "ModulAkademik/Akademik/Profile",
                "props": {
                    "mahasiswa": {
                        "id": 2396,
                        "informasi_umum": {
                            "id": 2396,
                            "gender": "laki-laki",
                            "tempat_lahir": "Banyumas",
                            "tanggal_lahir": "2004-05-10",
                            "agama_id": 1,
                            "agama": "Islam",
                            "suku": None,
                            "berat_badan": None,
                            "tinggi_badan": None,
                            "golongan_darah": None,
                        },
                        "kontak": {"id": 2396, "phone1": "0811", "phone2": None, "whatsapp": "0811"},
                        "domisili": {
                            "id": 2396,
                            "provinsi": "Jawa Barat",
                            "kota": "Bandung",
                            "kecamatan": "Katapang",
                            "kelurahan": "Sangkanhurip",
                            "alamat": "Jl. Babakan",
                            "rt": "003",
                            "rw": "030",
                            "kode_pos": "40971",
                        },
                    },
                    "agamas": [{"id": 1, "agama": "Islam"}, {"id": 2, "agama": "Kristen"}],
                },
                "url": "/profile/profile_mahasiswa",
                "version": "siakad-v1",
            },
        )
    )
    info_route = respx.post("https://siakad.example.test/profile/informasi_umum_mahasiswa").mock(
        return_value=httpx.Response(
            200,
            json={"component": "ModulAkademik/Akademik/Profile", "props": {"flash": {"success": "Updated"}, "errors": {}}, "url": "/profile/profile_mahasiswa", "version": "siakad-v1"},
        )
    )
    kontak_route = respx.patch("https://siakad.example.test/profile/kontak_mahasiswa").mock(
        return_value=httpx.Response(
            200,
            json={"component": "ModulAkademik/Akademik/Profile", "props": {"flash": {"success": "Kontak OK"}, "errors": {}}, "url": "/profile/profile_mahasiswa", "version": "siakad-v1"},
        )
    )
    dom_route = respx.patch("https://siakad.example.test/profile/domisili_ktp_mahasiswa").mock(
        return_value=httpx.Response(
            200,
            json={"component": "ModulAkademik/Akademik/Profile", "props": {"flash": {"success": "Domisili OK"}, "errors": {}}, "url": "/profile/profile_mahasiswa", "version": "siakad-v1"},
        )
    )
    photo_route = respx.post("https://siakad.example.test/profile/upload_foto").mock(
        return_value=httpx.Response(
            200,
            json={"component": "ModulAkademik/Akademik/Profile", "props": {"flash": {"success": "Foto OK"}, "errors": {}}, "url": "/profile/profile_mahasiswa", "version": "siakad-v1"},
        )
    )

    res_info = await tk.siakad_update_profile(
        section="informasi_umum",
        updates={"tempat_lahir": "Bandung", "agama_id": 2},
    )
    assert res_info["method"] == "POST"
    sent_info = json.loads(info_route.calls[0].request.content.decode("utf-8"))
    assert sent_info == {
        "id": 2396,
        "gender": "laki-laki",
        "tempat_lahir": "Bandung",
        "tanggal_lahir": "2004-05-10",
        "agama_id": 2,
        "agama": "Kristen",
        "suku": "",
        "berat_badan": "",
        "tinggi_badan": "",
        "golongan_darah": "",
    }

    await tk.siakad_update_profile(section="kontak", updates={"phone1": "0899"})
    sent_kontak = json.loads(kontak_route.calls[0].request.content.decode("utf-8"))
    assert sent_kontak == {"id": 2396, "phone_1": "0899", "phone_2": "", "whatsapp": "0811"}

    await tk.siakad_update_profile(section="domisili", updates={"rt": "004"})
    sent_dom = json.loads(dom_route.calls[0].request.content.decode("utf-8"))
    assert sent_dom["is_domisili"] is True
    assert sent_dom["rt"] == "004"
    assert sent_dom["kota"] == "Bandung"

    with pytest.raises(LmsValidationError, match="Unsupported field"):
        await tk.siakad_update_profile(section="kontak", updates={"hacker": "1"})

    photo = tmp_path / "avatar.jpg"
    photo.write_bytes(b"\xff\xd8\xff\xe0fakejpeg")
    photo_res = await tk.siakad_upload_profile_photo(str(photo))
    assert photo_res["flash"]["success"] == "Foto OK"
    assert b"avatar.jpg" in photo_route.calls[0].request.content

    await tk.aclose()


@respx.mock
async def test_siakad_edom_krs_research_exam_card_dhs_and_payments(tmp_path: Path) -> None:
    tk = _make_toolkit(tmp_path)

    respx.get("https://siakad.example.test/akademik/edom/101").mock(
        return_value=httpx.Response(
            200,
            json={
                "component": "Akademik/Edom/EdomPage",
                "props": {
                    "kelas": {"kelas_id": 101, "matakuliah": "AI", "dosen": "Dosen A"},
                    "edom": [{"pertanyaan": "Kehadiran dosen?", "indikator": "Disiplin"}],
                    "skala": [{"id": 5, "keterangan": "Sangat Baik", "nilai": 5}],
                    "pertanyaanKhusus": [{"pertanyaan": "Rekomendasi?", "jawaban": ["Ya", "Tidak"]}],
                },
                "url": "/akademik/edom/101",
                "version": "siakad-v1",
            },
        )
    )
    edom_post = respx.post("https://siakad.example.test/akademik/edom").mock(
        return_value=httpx.Response(
            200,
            json={"component": "NilaiKuliah/Index", "props": {"flash": {"success": "EDOM tersimpan"}, "errors": {}}, "url": "/akademik/nilai_kuliah", "version": "siakad-v1"},
        )
    )

    edom_detail = await tk.siakad_get_edom(101)
    assert edom_detail["edom"][0]["pertanyaan"] == "Kehadiran dosen?"
    edom_res = await tk.siakad_submit_edom(
        kelas_id=101,
        answers=[{"question_index": 0, "skala_id": 5}],
        saran="Sudah bagus.",
        special_answers=[{"pertanyaan": "Rekomendasi?", "jawaban": "Ya"}],
    )
    assert edom_res["flash"]["success"] == "EDOM tersimpan"
    sent_edom = json.loads(edom_post.calls[0].request.content.decode("utf-8"))
    assert sent_edom["tanggapan"]["0"]["skalaNilai"] == 5

    respx.get("https://siakad.example.test/akademik/kartu_rencana_studi").mock(
        return_value=httpx.Response(
            200,
            json={
                "component": "PerwalianMahasiswa/Index",
                "props": {
                    "mahasiswa": {"id": 2396},
                    "perwalian": None,
                    "maksimal_sks_perwalian": 6,
                    "valid": {"status": True, "message": "Dibuka"},
                    "mataKuliah": [
                        {
                            "semester": 7,
                            "mata_kuliah": [
                                {"mata_kuliah_id": 10, "nama_mata_kuliah": "Skripsi", "sks": 4},
                                {"mata_kuliah_id": 11, "nama_mata_kuliah": "Etika", "sks": 3},
                            ],
                        }
                    ],
                },
                "url": "/akademik/kartu_rencana_studi",
                "version": "siakad-v1",
            },
        )
    )
    krs_post = respx.post("https://siakad.example.test/akademik/kartu_rencana_studi").mock(
        return_value=httpx.Response(
            200,
            json={"component": "PerwalianMahasiswa/Index", "props": {"flash": {"success": "KRS diajukan"}, "errors": {}}, "url": "/akademik/kartu_rencana_studi", "version": "siakad-v1"},
        )
    )
    with pytest.raises(LmsValidationError, match="exceeds maksimal_sks_perwalian"):
        await tk.siakad_submit_krs(
            mata_kuliah=[{"mata_kuliah_id": 10, "semester": 7}, {"mata_kuliah_id": 11, "semester": 7}]
        )
    krs_preview = await tk.siakad_submit_krs(
        mata_kuliah=[{"mata_kuliah_id": 10, "semester": 7}],
        confirm_submit=False,
    )
    assert krs_preview["submitted"] is False
    assert krs_preview["confirmation_required"] is True
    assert krs_preview["total_sks"] == 4
    assert krs_post.call_count == 0

    krs_ok = await tk.siakad_submit_krs(
        mata_kuliah=[{"mata_kuliah_id": 10, "semester": 7}],
        keterangan="Sesuai paket",
        confirm_submit=True,
    )
    assert krs_ok["submitted"] is True
    assert krs_post.call_count == 1

    respx.get("https://siakad.example.test/akademik/penelitian/pengajuan").mock(
        return_value=httpx.Response(
            200,
            json={"component": "HomeGate/Index", "props": {}, "url": "/gate", "version": "siakad-v1"},
        )
    )
    res_form = await tk.siakad_get_research_form()
    assert res_form["open"] is False

    proposal_pdf = tmp_path / "proposal.pdf"
    proposal_pdf.write_bytes(b"%PDF-1.4 proposal")
    respx.post("https://siakad.example.test/akademik/penelitian/pengajuan").mock(
        return_value=httpx.Response(
            200,
            json={"component": "Akademik/Penelitian/Index", "props": {"flash": {"success": "Diajukan"}, "errors": {}}, "url": "/akademik/penelitian", "version": "siakad-v1"},
        )
    )
    res_sub = await tk.siakad_submit_research(
        judul_penelitian="SISTEM CERDAS",
        kategori="Skripsi",
        file_path=str(proposal_pdf),
    )
    assert res_sub["flash"]["success"] == "Diajukan"

    respx.get("https://siakad.example.test/akademik/kartu_ujian").mock(
        return_value=httpx.Response(
            200,
            json={"component": "Akademik/KartuUjian/Index", "props": {"periodeAkademik": [{"id": 21}], "isBanned": False, "prodiId": 4, "mahasiswaId": [2396]}, "url": "/akademik/kartu_ujian", "version": "siakad-v1"},
        )
    )
    respx.post("https://siakad.example.test/akademik/kartu_ujian/cetak_kartu_ujian").mock(
        return_value=httpx.Response(
            200,
            json={"component": "Laporan/Ujian/PrintPreviewKartuUjian", "props": {"data": [{"matakuliah": "AI"}], "pengaturan": {}, "flash": {}, "errors": {}}, "url": "/akademik/kartu_ujian/cetak_kartu_ujian", "version": "siakad-v1"},
        )
    )
    card = await tk.siakad_get_exam_card(periode_akademik_id=21, jenis_kartu="uts")
    assert card["jenis_kartu"] == "UTS"
    assert card["data"][0]["matakuliah"] == "AI"

    respx.get("https://siakad.example.test/akademik/nilai_kuliah").mock(
        return_value=httpx.Response(
            200,
            json={"component": "NilaiKuliah/Index", "props": {"nim": "23110533", "khs": {"nim": "23110533", "khs": [{"semester": 1, "tahun_akademik": "20231"}]}}, "url": "/akademik/nilai_kuliah", "version": "siakad-v1"},
        )
    )
    respx.post("https://siakad.example.test/admin/laporan/khs/download_dhs").mock(
        return_value=httpx.Response(200, headers={"Content-Type": "text/html; charset=utf-8"}, content=b"<html>DHS</html>")
    )
    dhs = await tk.siakad_download_dhs()
    assert dhs["filename"] == "download_dhs.html"
    assert Path(dhs["saved_path"]).read_bytes() == b"<html>DHS</html>"

    respx.get("https://siakad.example.test/akademik/tagihan/bayar/791").mock(
        return_value=httpx.Response(
            200,
            json={
                "component": "ModulAkademik/RiwayatPembayaran/Create",
                "props": {
                    "bank": [{"id": 1, "nama_bank": "Bank Mandiri"}],
                    "metodePembayaran": [{"id": 1, "nama_metode_pembayaran": "Bank BRI"}],
                    "mahasiswa": {"id": 2396},
                    "transaksiKeuangan": [{"id": 791, "periode_akademik_id": 5, "nominal": "4000000.00"}],
                    "deposit": None,
                },
                "url": "/akademik/tagihan/bayar/791",
                "version": "siakad-v1",
            },
        )
    )
    pay_post = respx.post("https://siakad.example.test/akademik/tagihan/bayar").mock(
        return_value=httpx.Response(
            200,
            json={"component": "ModulAkademik/RiwayatPembayaran/Index", "props": {"flash": {"success": "Pembayaran dikirim"}, "errors": {}}, "url": "/akademik/riwayat_pembayaran", "version": "siakad-v1"},
        )
    )
    proof = tmp_path / "bukti.jpg"
    proof.write_bytes(b"\xff\xd8\xff\xe0proof")

    pay_preview = await tk.siakad_submit_payment(
        tagihan_payments=[{"tagihan_id": 791, "nominal": 1000000}],
        metode_pembayaran_id=1,
        tanggal_bayar="2026-12-01",
        file_path=str(proof),
        confirm_submit=False,
    )
    assert pay_preview["submitted"] is False
    assert pay_preview["confirmation_required"] is True
    assert pay_preview["total_bayar"] == 1000000
    assert pay_post.call_count == 0

    pay_ok = await tk.siakad_submit_payment(
        tagihan_payments=[{"tagihan_id": 791, "nominal": 1000000}],
        metode_pembayaran_id=1,
        tanggal_bayar="2026-12-01",
        file_path=str(proof),
        confirm_submit=True,
    )
    assert pay_ok["submitted"] is True
    assert pay_post.call_count == 1
    assert b"id_tagihan[]" in pay_post.calls[0].request.content

    respx.get("https://siakad.example.test/akademik/riwayat_pembayaran/999").mock(
        return_value=httpx.Response(
            200,
            json={"component": "ModulAkademik/RiwayatPembayaran/Show", "props": {"transaksiKeuangan": {"id": 999, "is_confirm": 0}, "detail": [], "deposit": [], "payDeposit": None}, "url": "/akademik/riwayat_pembayaran/999", "version": "siakad-v1"},
        )
    )
    del_pay = respx.delete("https://siakad.example.test/akademik/riwayat_pembayaran/999").mock(
        return_value=httpx.Response(204)
    )
    cancel_dry = await tk.siakad_cancel_payment(payment_id=999, confirm_cancel=False)
    assert cancel_dry["cancelled"] is False
    assert del_pay.call_count == 0

    cancel_ok = await tk.siakad_cancel_payment(payment_id=999, confirm_cancel=True)
    assert cancel_ok["cancelled"] is True
    assert del_pay.call_count == 1

    await tk.aclose()


async def test_new_write_and_report_mcp_tools_registered_with_annotations() -> None:
    tools = await mcp.list_tools()
    by_name = {tool.name: tool for tool in tools}
    expected_read = {
        "siakad_get_edom",
        "siakad_get_research_form",
        "siakad_get_exam_card",
        "siakad_get_payment_form",
        "lms_list_class_files",
        "lms_read_document",
        "lms_search_materials",
        "lms_list_indexed_materials",
    }
    expected_idempotent_write = {
        "siakad_update_profile",
        "siakad_upload_profile_photo",
        "siakad_submit_edom",
        "lms_index_class_materials",
    }
    expected_non_idempotent_write = {"lms_submit_exam_permit", "siakad_submit_krs", "siakad_submit_research", "siakad_download_dhs", "siakad_submit_payment"}
    expected_destructive = {"siakad_cancel_payment", "lms_delete_indexed_materials"}

    all_new = expected_read | expected_idempotent_write | expected_non_idempotent_write | expected_destructive
    assert all_new.issubset(by_name.keys())
    assert len(by_name) == 52

    for name in expected_read:
        ann = by_name[name].annotations
        assert ann is not None and ann.read_only_hint is True and ann.destructive_hint is False and ann.idempotent_hint is True
    for name in expected_idempotent_write:
        ann = by_name[name].annotations
        assert ann is not None and ann.read_only_hint is False and ann.destructive_hint is False and ann.idempotent_hint is True
    for name in expected_non_idempotent_write:
        ann = by_name[name].annotations
        assert ann is not None and ann.read_only_hint is False and ann.destructive_hint is False and ann.idempotent_hint is False
    for name in expected_destructive:
        ann = by_name[name].annotations
        assert ann is not None and ann.read_only_hint is False and ann.destructive_hint is True and ann.idempotent_hint is False
