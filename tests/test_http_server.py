"""Tests for HTTP transport, Bearer auth middleware, health probes, and serverless config."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx
from starlette.testclient import TestClient

from stmik_mi_lms_mcp.auth_firefox import login_via_firefox
from stmik_mi_lms_mcp.config import Settings
from stmik_mi_lms_mcp.http_app import build_http_app, build_transport_security
from stmik_mi_lms_mcp.server import _parse_cli_args, mcp
from stmik_mi_lms_mcp.session_store import SessionStore

_MCP_HEADERS = {
    "Accept": "application/json, text/event-stream",
    "Content-Type": "application/json",
}


@pytest.fixture(autouse=True)
def _isolate_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for key in (
        "MCP_TRANSPORT",
        "MCP_HOST",
        "MCP_PORT",
        "PORT",
        "MCP_PATH",
        "MCP_AUTH_TOKEN",
        "MCP_ALLOW_UNAUTHENTICATED",
        "MCP_STATELESS_HTTP",
        "MCP_ALLOWED_HOSTS",
        "MCP_ALLOWED_ORIGINS",
        "MCP_PUBLIC_URL",
        "GOOGLE_CLIENT_ID",
        "GOOGLE_CLIENT_SECRET",
        "MCP_OAUTH_ALLOWED_EMAILS",
        "MCP_OAUTH_SIGNING_SECRET",
        "MCP_OAUTH_CLIENT_ID",
        "MCP_OAUTH_CLIENT_SECRET",
        "MCP_OAUTH_CLIENT_REDIRECT_URIS",
        "MCP_OAUTH_DCR_ENABLED",
        "MCP_OAUTH_PUBLIC_ACCESS",
        "DATABASE_URL",
        "DATABASE_SSL_MODE",
        "DATABASE_POOL_MIN_SIZE",
        "DATABASE_POOL_MAX_SIZE",
        "CREDENTIAL_ENCRYPTION_KEY",
        "LMS_EMAIL",
        "LMS_PASSWORD",
        "LMS_DOWNLOAD_DIR",
        "GoogleDrive__TokenJson",
        "GoogleDrive__FolderId",
        "GOOGLE_DRIVE_MAX_UPLOAD_BYTES",
        "SIAKAD_BASE_URL",
        "LMS_ALLOWED_DOMAINS",
        "VERCEL",
        "VERCEL_ENV",
        "VERCEL_PROJECT_PRODUCTION_URL",
    ):
        monkeypatch.delenv(key, raising=False)


def _extract_jsonrpc_payload(response_text: str, content_type: str) -> dict:
    if "text/event-stream" in content_type:
        for line in response_text.splitlines():
            if line.startswith("data: "):
                return json.loads(line[6:])
        raise AssertionError(f"No SSE data payload found in response: {response_text!r}")
    return json.loads(response_text)


def test_settings_env_parsing_and_port_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("MCP_PORT", raising=False)
    monkeypatch.setenv("PORT", "9090")
    monkeypatch.setenv("MCP_TRANSPORT", "streamable-http")
    monkeypatch.setenv("MCP_HOST", "0.0.0.0")
    monkeypatch.setenv("MCP_PATH", "custom-mcp/")
    monkeypatch.setenv("MCP_AUTH_TOKEN", "  super-secret-token  ")
    monkeypatch.setenv("MCP_STATELESS_HTTP", "true")
    monkeypatch.setenv("MCP_ALLOWED_HOSTS", "lms.example.com, localhost:9090")
    monkeypatch.setenv("MCP_ALLOWED_ORIGINS", "https://lms.example.com")

    settings = Settings()
    assert settings.mcp_transport == "streamable-http"
    assert settings.mcp_host == "0.0.0.0"
    assert settings.mcp_port == 9090
    assert settings.mcp_path == "/custom-mcp"
    assert settings.mcp_auth_token == "super-secret-token"
    assert settings.mcp_stateless_http is True
    assert settings.mcp_allowed_hosts == ["lms.example.com", "localhost:9090"]
    assert settings.mcp_allowed_origins == ["https://lms.example.com"]


def test_settings_rejects_reserved_mcp_paths(monkeypatch: pytest.MonkeyPatch) -> None:
    for path in ("/health", "/", "/authorize", "/token", "/register", "/revoke", "/.well-known/oauth-authorization-server"):
        with pytest.raises(ValueError, match="reserved"):
            Settings(mcp_path=path)
    monkeypatch.setenv("MCP_PATH", "/health")
    with pytest.raises(ValueError, match="reserved"):
        Settings()


def test_settings_http_security_fail_closed() -> None:
    stdio_settings = Settings(mcp_transport="stdio", mcp_auth_token=None)
    stdio_settings.validate_http_security()

    http_no_auth = Settings(mcp_transport="streamable-http", mcp_auth_token=None)
    with pytest.raises(ValueError, match="MCP_AUTH_TOKEN is required"):
        http_no_auth.validate_http_security()

    sse_no_auth = Settings(mcp_transport="sse", mcp_auth_token="   ")
    with pytest.raises(ValueError, match="MCP_AUTH_TOKEN is required"):
        sse_no_auth.validate_http_security()

    http_explicit_opt_out = Settings(
        mcp_transport="streamable-http",
        mcp_auth_token=None,
        mcp_allow_unauthenticated=True,
    )
    http_explicit_opt_out.validate_http_security()

    http_with_token = Settings(
        mcp_transport="streamable-http",
        mcp_auth_token="valid-token",
    )
    http_with_token.validate_http_security()


def test_cli_arg_parser_overrides() -> None:
    args = _parse_cli_args(
        ["--transport", "streamable-http", "--host", "0.0.0.0", "--port", "8123", "--path", "/api/mcp"]
    )
    assert args.transport == "streamable-http"
    assert args.host == "0.0.0.0"
    assert args.port == 8123
    assert args.path == "/api/mcp"


def test_http_app_health_bearer_auth_and_streamable_mcp_tools() -> None:
    settings = Settings(
        mcp_transport="streamable-http",
        mcp_host="0.0.0.0",
        mcp_port=8000,
        mcp_path="/mcp",
        mcp_auth_token="test-secret-123",
    )
    app = build_http_app(mcp, settings)

    with TestClient(app) as client:
        # / and /health must succeed without authentication for container/PaaS probes
        for probe_path in ("/", "/health"):
            health = client.get(probe_path)
            assert health.status_code == 200
            assert health.json() == {"status": "ok", "service": "stmik-mi-lms-mcp"}
            head_resp = client.head(probe_path)
            assert head_resp.status_code == 200

        # Non-GET/HEAD requests on / still require Bearer token
        post_root = client.post("/", json={})
        assert post_root.status_code == 401

        # Missing or wrong Bearer token must return 401
        init_payload = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "pytest-client", "version": "1.0.0"},
            },
        }
        no_auth = client.post("/mcp", headers=_MCP_HEADERS, json=init_payload)
        assert no_auth.status_code == 401
        assert no_auth.headers["www-authenticate"] == "Bearer"

        wrong_auth = client.post(
            "/mcp",
            headers={**_MCP_HEADERS, "Authorization": "Bearer wrong-token"},
            json=init_payload,
        )
        assert wrong_auth.status_code == 401

        malformed_auth = client.post(
            "/mcp",
            headers={**_MCP_HEADERS, "Authorization": "Basic dXNlcjpwYXNz"},
            json=init_payload,
        )
        assert malformed_auth.status_code == 401

        # Valid Bearer token completes Streamable HTTP initialize + tools/list
        auth_headers = {**_MCP_HEADERS, "Authorization": "Bearer test-secret-123"}
        init_resp = client.post("/mcp", headers=auth_headers, json=init_payload)
        assert init_resp.status_code == 200
        init_data = _extract_jsonrpc_payload(init_resp.text, init_resp.headers.get("content-type", ""))
        assert "result" in init_data
        session_id = init_resp.headers.get("mcp-session-id")
        assert session_id

        session_headers = {**auth_headers, "mcp-session-id": session_id}
        notif_resp = client.post(
            "/mcp",
            headers=session_headers,
            json={"jsonrpc": "2.0", "method": "notifications/initialized"},
        )
        assert notif_resp.status_code in {200, 202}

        list_resp = client.post(
            "/mcp",
            headers=session_headers,
            json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        )
        assert list_resp.status_code == 200
        list_data = _extract_jsonrpc_payload(list_resp.text, list_resp.headers.get("content-type", ""))
        tool_names = {tool["name"] for tool in list_data["result"]["tools"]}
        assert {
            "lms_auth_status",
            "lms_get_dashboard",
            "lms_submit_assignment",
            "lms_enter_exam_room",
            "lms_submit_exam_permit",
            "lms_read_document",
            "lms_search_materials",
            "siakad_get_dashboard",
            "siakad_submit_krs",
            "siakad_cancel_payment",
        }.issubset(tool_names)
        assert len(tool_names) == 52


def test_http_app_dns_rebinding_protection_when_allowed_hosts_set() -> None:
    settings = Settings(
        mcp_transport="streamable-http",
        mcp_host="0.0.0.0",
        mcp_auth_token="tok",
        mcp_allowed_hosts=["trusted.example.com"],
    )
    security = build_transport_security(settings)
    assert security is not None
    assert security.enable_dns_rebinding_protection is True

    app = build_http_app(mcp, settings)
    with TestClient(app) as client:
        rejected = client.post(
            "/mcp",
            headers={
                **_MCP_HEADERS,
                "Authorization": "Bearer tok",
                "Host": "evil.example.com",
            },
            json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        )
        assert rejected.status_code == 421

        # Docker HEALTHCHECK hits 127.0.0.1/localhost even when MCP_ALLOWED_HOSTS is restricted
        health_local = client.get("/health", headers={"Host": "127.0.0.1:8000"})
        assert health_local.status_code == 200
        assert health_local.json()["status"] == "ok"


async def test_firefox_sso_fails_gracefully_in_headless_linux(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.delenv("DISPLAY", raising=False)
    monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)

    settings = Settings(session_path=tmp_path / "session.json")
    store = SessionStore(settings.session_path)

    with pytest.raises(RuntimeError, match="requires a desktop display"):
        await login_via_firefox(settings, store)


def test_http_bearer_google_drive_downloads_and_overwrite(tmp_path: Path) -> None:
    dl_dir = tmp_path / "downloads"
    drive_token_json = json.dumps(
        {
            "token": "stale-token",
            "refresh_token": "1//refresh-http-test",
            "token_uri": "https://oauth2.googleapis.com/token",
            "client_id": "drive-client-id",
            "client_secret": "drive-client-secret",
            "expiry": "2020-01-01T00:00:00Z",
        }
    )
    root_folder_id = "1HttpTestRootFolder"
    settings = Settings(
        mcp_transport="streamable-http",
        mcp_host="0.0.0.0",
        mcp_auth_token="bearer-secret-token-001",
        mcp_stateless_http=True,
        download_dir=dl_dir,
        session_path=tmp_path / "session.json",
        google_drive_token_json=drive_token_json,
        google_drive_folder_id=root_folder_id,
    )
    app = build_http_app(mcp, settings)

    drive_state: dict[str, Any] = {
        "folders": {},
        "files": {},
        "pending": {},
        "seq": 0,
        "permissions": [],
        "refreshed": 0,
    }

    with respx.mock(assert_all_called=False) as mock:
        mock.route(host="testserver").pass_through()
        mock.route(host="localhost").pass_through()
        mock.get("https://lms.stmik-mi.ac.id/sanctum/csrf-cookie").mock(
            return_value=httpx.Response(200, headers={"Set-Cookie": "XSRF-TOKEN=xsrf; Path=/"})
        )
        mock.get("https://lms.stmik-mi.ac.id/login").mock(
            return_value=httpx.Response(200, json={"component": "Auth/Login", "props": {}, "url": "/login", "version": "v1"})
        )
        mock.post("https://lms.stmik-mi.ac.id/login").mock(
            return_value=httpx.Response(
                200,
                headers={"Set-Cookie": "lms_mi_session=lms-sess; Path=/"},
                json={"component": "ModulAkademik/Akademik/Dashboard", "props": {"auth": {"user": {"id": 1}}}, "url": "/gate", "version": "v1"},
            )
        )
        mock.get("https://siakadmi.stmik-mi.ac.id/sanctum/csrf-cookie").mock(
            return_value=httpx.Response(200, headers={"Set-Cookie": "XSRF-TOKEN=skxsrf; Path=/"})
        )
        mock.get("https://siakadmi.stmik-mi.ac.id/login").mock(
            return_value=httpx.Response(200, json={"component": "Auth/Login", "props": {}, "url": "/login", "version": "v1"})
        )
        mock.post("https://siakadmi.stmik-mi.ac.id/login").mock(
            return_value=httpx.Response(
                200,
                headers={"Set-Cookie": "siakad_session=sk-sess; Path=/"},
                json={"component": "HomeGate/Index", "props": {"auth": {"user": {"id": 1}}}, "url": "/gate", "version": "v1"},
            )
        )
        mock.get("https://lms.stmik-mi.ac.id/kelas/1808").mock(
            return_value=httpx.Response(
                200,
                json={
                    "component": "ModulAkademik/Lms/KelasMahasiswa",
                    "props": {
                        "siakadApp": "https://siakadmi.stmik-mi.ac.id",
                        "kelas": {
                            "id": 1808,
                            "matakuliah": "RASM",
                            "matakuliah_id": 105,
                            "rps": "RPS-RASM (20261).pdf",
                            "sesi": [
                                {
                                    "sesi_id": 42449,
                                    "sesi": 7,
                                    "matakuliah_id": 105,
                                    "rencana_materi": "Evaluasi Risiko",
                                    "materi": "Materi Pertemuan - 7 RASM.pptx",
                                }
                            ],
                        },
                    },
                    "url": "/kelas/1808",
                    "version": "v1",
                },
            )
        )
        mock.get("https://lms.stmik-mi.ac.id/pengumuman_kelas/get_pengumuman_kelas_by_id/1808").mock(
            return_value=httpx.Response(200, json=[])
        )
        pptx_bytes = b"PK\x03\x04rasm-pertemuan-7"
        mock.get("https://siakadmi.stmik-mi.ac.id/download_materi/105/7").mock(
            return_value=httpx.Response(
                200,
                headers={"content-type": "application/octet-stream"},
                content=pptx_bytes,
            )
        )
        mock.get("https://siakadmi.stmik-mi.ac.id/akademik/nilai_kuliah").mock(
            return_value=httpx.Response(
                200,
                json={
                    "component": "Akademik/NilaiKuliah",
                    "props": {
                        "nim": "23110533",
                        "khs": {"nim": "23110533", "khs": [{"semester": 1, "tahun_akademik": "20231"}]},
                    },
                    "url": "/akademik/nilai_kuliah",
                    "version": "v1",
                },
            )
        )
        mock.post("https://siakadmi.stmik-mi.ac.id/admin/laporan/khs/download_dhs").mock(
            return_value=httpx.Response(
                200,
                headers={"content-type": "application/pdf"},
                content=b"%PDF-1.4\ndhs-pdf",
            )
        )

        def _drive_token(_req: httpx.Request) -> httpx.Response:
            drive_state["refreshed"] += 1
            return httpx.Response(200, json={"access_token": "fresh-drive-tok", "expires_in": 3600})

        def _drive_list(request: httpx.Request) -> httpx.Response:
            q = request.url.params.get("q", "")
            if "mimeType = 'application/vnd.google-apps.folder'" in q:
                for fname, fid in drive_state["folders"].items():
                    if f"name = '{fname}'" in q:
                        return httpx.Response(200, json={"files": [{"id": fid, "name": fname}]})
                return httpx.Response(200, json={"files": []})

            matches = [
                f
                for f in drive_state["files"].values()
                if f"'{f['parent']}' in parents" in q and f"name = '{f['name']}'" in q
            ]
            return httpx.Response(200, json={"files": matches[:1]})

        def _drive_create_folder(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content.decode("utf-8"))
            fid = f"drv-folder-{len(drive_state['folders']) + 1}"
            drive_state["folders"][body["name"]] = fid
            return httpx.Response(200, json={"id": fid, "name": body["name"]})

        def _drive_upload_init(request: httpx.Request) -> httpx.Response:
            drive_state["seq"] += 1
            sid = f"up-{drive_state['seq']}"
            meta = json.loads(request.content.decode("utf-8"))
            file_id = request.url.path.rsplit("/", 1)[-1] if request.method == "PATCH" else f"drv-file-{drive_state['seq']}"
            drive_state["pending"][sid] = {
                "id": file_id,
                "name": meta["name"],
                "mimeType": meta["mimeType"],
                "parent": (meta.get("parents") or [drive_state["files"][file_id]["parent"]])[0],
            }
            return httpx.Response(
                200,
                headers={"Location": f"https://www.googleapis.com/upload/drive/v3/files?uploadType=resumable&upload_id={sid}"},
            )

        def _drive_upload_put(request: httpx.Request) -> httpx.Response:
            sid = request.url.params["upload_id"]
            p = drive_state["pending"].pop(sid)
            fid = p["id"]
            perms = drive_state["files"].get(fid, {}).get("permissions", [])
            rec = {
                "id": fid,
                "name": p["name"],
                "mimeType": p["mimeType"],
                "size": str(len(request.content)),
                "parent": p["parent"],
                "webViewLink": f"https://drive.google.com/file/d/{fid}/view?usp=drivesdk",
                "webContentLink": f"https://drive.google.com/uc?id={fid}&export=download",
                "permissions": perms,
            }
            drive_state["files"][fid] = rec
            drive_state.setdefault("contents", {})[fid] = request.content
            return httpx.Response(200, json=rec)

        def _drive_perm(request: httpx.Request) -> httpx.Response:
            fid = request.url.path.split("/")[-2]
            body = json.loads(request.content.decode("utf-8"))
            drive_state["permissions"].append({"file_id": fid, **body})
            perm = {"id": "anyoneWithLink", "type": body["type"], "role": body["role"]}
            drive_state["files"][fid]["permissions"] = [perm]
            return httpx.Response(200, json=perm)

        mock.post("https://oauth2.googleapis.com/token").mock(side_effect=_drive_token)
        mock.get("https://www.googleapis.com/drive/v3/files").mock(side_effect=_drive_list)
        mock.post("https://www.googleapis.com/drive/v3/files").mock(side_effect=_drive_create_folder)
        mock.post("https://www.googleapis.com/upload/drive/v3/files").mock(side_effect=_drive_upload_init)
        mock.patch(path__regex=r"^/upload/drive/v3/files/drv-file-\d+$").mock(
            side_effect=_drive_upload_init
        )
        mock.put("https://www.googleapis.com/upload/drive/v3/files").mock(side_effect=_drive_upload_put)
        mock.post(path__regex=r"^/drive/v3/files/drv-file-\d+/permissions$").mock(
            side_effect=_drive_perm
        )

        with TestClient(app, base_url="http://localhost:8000") as client:
            auth_headers = {**_MCP_HEADERS, "Authorization": "Bearer bearer-secret-token-001"}

            login_resp = client.post(
                "/mcp",
                headers=auth_headers,
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {
                        "name": "lms_login_credentials",
                        "arguments": {"email": "mhs@stmik-mi.ac.id", "password": "rahasia-123"},
                    },
                },
            )
            assert login_resp.status_code == 200
            assert _extract_jsonrpc_payload(login_resp.text, login_resp.headers.get("content-type", ""))["result"]["isError"] is False

            # 1. First LMS download saves direct file_url to database (zero disk write, no Google Drive upload)
            dl1 = client.post(
                "/mcp",
                headers=auth_headers,
                json={
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {
                        "name": "lms_download_file",
                        "arguments": {"kelas_id": 1808, "sesi_number": 7, "kind": "materi"},
                    },
                },
            )
            dl1_res = _extract_jsonrpc_payload(dl1.text, dl1.headers.get("content-type", ""))["result"]
            assert dl1_res["isError"] is False
            sc1 = dl1_res["structuredContent"]
            assert sc1["storage"] == "lms_url"
            assert sc1["filename"] == "Materi Pertemuan - 7 RASM.pptx"
            assert sc1["file_url"] == "https://siakadmi.stmik-mi.ac.id/download_materi/105/7"
            assert sc1["saved_to_db"] is True
            assert sc1["kelas_id"] == 1808
            assert sc1["sesi_number"] == 7
            assert sc1["source_kind"] == "materi"
            assert "saved_path" not in sc1
            assert "download_url" not in sc1
            assert "download_path" not in sc1
            assert "file_base64" not in sc1
            assert len(dl1_res["content"]) == 1
            assert not dl_dir.exists()
            assert drive_state["refreshed"] == 0

            # 2. Second download with same URL updates existing DB record idempotently
            dl2 = client.post(
                "/mcp",
                headers=auth_headers,
                json={
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "lms_download_file",
                        "arguments": {"kelas_id": 1808, "sesi_number": 7, "kind": "materi"},
                    },
                },
            )
            sc2 = _extract_jsonrpc_payload(dl2.text, dl2.headers.get("content-type", ""))["result"]["structuredContent"]
            assert sc2["record_id"] == sc1["record_id"]
            assert sc2["file_url"] == sc1["file_url"]

            # 3. SIAKAD DHS still uploads to Google Drive
            dhs_resp = client.post(
                "/mcp",
                headers=auth_headers,
                json={
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {"name": "siakad_download_dhs", "arguments": {}},
                },
            )
            dhs_sc = _extract_jsonrpc_payload(dhs_resp.text, dhs_resp.headers.get("content-type", ""))["result"]["structuredContent"]
            assert dhs_sc["storage"] == "google_drive"
            assert dhs_sc["filename"] == "DHS.pdf"
            assert dhs_sc["drive_url"].startswith("https://drive.google.com/file/d/")
            assert not dl_dir.exists()
            assert "u0_owner" in drive_state["folders"]
            assert drive_state["refreshed"] == 1
            assert len(drive_state["permissions"]) == 1
            assert all(p["type"] == "anyone" and p["role"] == "reader" for p in drive_state["permissions"])

            # 4. Old /downloads/{token} proxy endpoint is no longer exposed
            assert client.get("/downloads/some-token").status_code == 401
            assert client.get("/downloads/some-token", headers=auth_headers).status_code == 404


def test_http_bearer_remote_download_fails_clearly_when_drive_not_configured(tmp_path: Path) -> None:
    partial = Settings(
        mcp_transport="streamable-http",
        mcp_host="0.0.0.0",
        mcp_auth_token="tok",
        google_drive_folder_id="1OnlyFolderId1234",
    )
    with pytest.raises(ValueError, match="must both be set together"):
        build_http_app(mcp, partial)

    settings = Settings(
        mcp_transport="streamable-http",
        mcp_host="0.0.0.0",
        mcp_auth_token="tok",
        mcp_stateless_http=True,
        download_dir=tmp_path / "downloads",
        session_path=tmp_path / "session.json",
    )
    app = build_http_app(mcp, settings)

    with respx.mock(assert_all_called=False) as mock:
        mock.route(host="testserver").pass_through()
        mock.route(host="localhost").pass_through()
        mock.get("https://lms.stmik-mi.ac.id/sanctum/csrf-cookie").mock(
            return_value=httpx.Response(200, headers={"Set-Cookie": "XSRF-TOKEN=x; Path=/"})
        )
        mock.get("https://lms.stmik-mi.ac.id/login").mock(
            return_value=httpx.Response(200, json={"component": "Auth/Login", "props": {}, "url": "/login", "version": "v1"})
        )
        mock.post("https://lms.stmik-mi.ac.id/login").mock(
            return_value=httpx.Response(
                200,
                headers={"Set-Cookie": "lms_mi_session=l1; Path=/"},
                json={"component": "HomeGate/Index", "props": {"auth": {"user": {"id": 1}}}, "url": "/gate", "version": "v1"},
            )
        )
        mock.get("https://siakadmi.stmik-mi.ac.id/sanctum/csrf-cookie").mock(
            return_value=httpx.Response(200, headers={"Set-Cookie": "XSRF-TOKEN=x2; Path=/"})
        )
        mock.get("https://siakadmi.stmik-mi.ac.id/login").mock(
            return_value=httpx.Response(200, json={"component": "Auth/Login", "props": {}, "url": "/login", "version": "v1"})
        )
        mock.post("https://siakadmi.stmik-mi.ac.id/login").mock(
            return_value=httpx.Response(
                200,
                headers={"Set-Cookie": "siakad_session=s1; Path=/"},
                json={"component": "HomeGate/Index", "props": {"auth": {"user": {"id": 1}}}, "url": "/gate", "version": "v1"},
            )
        )

        with TestClient(app, base_url="http://localhost:8000") as client:
            auth_headers = {**_MCP_HEADERS, "Authorization": "Bearer tok"}
            client.post(
                "/mcp",
                headers=auth_headers,
                json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "lms_login_credentials", "arguments": {"email": "a@stmik-mi.ac.id", "password": "pw"}}},
            )
            dl_ok = client.post(
                "/mcp",
                headers=auth_headers,
                json={"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "lms_download_file", "arguments": {"url_or_path": "/storage/a.pdf"}}},
            )
            dl_ok_res = _extract_jsonrpc_payload(dl_ok.text, dl_ok.headers.get("content-type", ""))["result"]
            assert dl_ok_res["isError"] is False
            assert dl_ok_res["structuredContent"]["storage"] == "lms_url"
            assert dl_ok_res["structuredContent"]["file_url"] == "https://lms.stmik-mi.ac.id/storage/a.pdf"

            dhs_err = client.post(
                "/mcp",
                headers=auth_headers,
                json={"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "siakad_download_dhs", "arguments": {}}},
            )
            dhs_res = _extract_jsonrpc_payload(dhs_err.text, dhs_err.headers.get("content-type", ""))["result"]
            assert dhs_res["isError"] is True
            assert "GoogleDrive__TokenJson" in dhs_res["content"][0]["text"]
