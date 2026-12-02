"""Tests for HTTP transport, Bearer auth middleware, health probes, and serverless config."""

from __future__ import annotations

import base64
import json
import sys
from pathlib import Path
from urllib.parse import quote, urlparse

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
        "MCP_MAX_INLINE_DOWNLOAD_BYTES",
        "MCP_REMOTE_CACHE_MAX_FILES",
        "MCP_REMOTE_CACHE_MAX_BYTES",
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


def test_http_bearer_signed_downloads_inline_delivery_and_resources(
    tmp_path: Path,
) -> None:
    settings = Settings(
        mcp_transport="streamable-http",
        mcp_host="0.0.0.0",
        mcp_auth_token="bearer-secret-token-001",
        mcp_stateless_http=True,
        download_dir=tmp_path / "downloads",
        session_path=tmp_path / "session.json",
        mcp_max_inline_download_bytes=65_536,
    )
    app = build_http_app(mcp, settings)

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
                headers={"content-type": "application/vnd.openxmlformats-officedocument.presentationml.presentation"},
                content=pptx_bytes,
            )
        )
        mock.get("https://lms.stmik-mi.ac.id/large.pdf").mock(
            return_value=httpx.Response(
                200,
                headers={"content-type": "application/pdf"},
                content=b"%PDF-1.4\n" + b"X" * 70_000,
            )
        )

        with TestClient(app, base_url="http://localhost:8000") as client:
            auth_headers = {**_MCP_HEADERS, "Authorization": "Bearer bearer-secret-token-001"}

            # Authenticate owner sessions once via Bearer MCP call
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
            login_result = _extract_jsonrpc_payload(login_resp.text, login_resp.headers.get("content-type", ""))["result"]
            assert login_result["isError"] is False

            # 1. Default remote HTTP delivery returns signed download_url & download_path for loopback host
            url_resp = client.post(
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
            url_data = _extract_jsonrpc_payload(url_resp.text, url_resp.headers.get("content-type", ""))["result"]
            assert url_data["isError"] is False
            sc = url_data["structuredContent"]
            assert sc["filename"] == "Materi Pertemuan - 7 RASM.pptx"
            assert sc["download_url"].startswith("http://localhost:8000/downloads/")
            assert sc["download_path"] == urlparse(sc["download_url"]).path
            assert "saved_path" not in sc

            # Untrusted Host must NOT be reflected into download_url
            evil_resp = client.post(
                "/mcp",
                headers={**auth_headers, "Host": "evil.attacker.example"},
                json={
                    "jsonrpc": "2.0",
                    "id": 21,
                    "method": "tools/call",
                    "params": {
                        "name": "lms_download_file",
                        "arguments": {"kelas_id": 1808, "sesi_number": 7, "kind": "materi"},
                    },
                },
            )
            evil_sc = _extract_jsonrpc_payload(evil_resp.text, evil_resp.headers.get("content-type", ""))["result"]["structuredContent"]
            assert "download_url" not in evil_sc
            assert evil_sc["download_path"].startswith("/downloads/")

            # Signed /downloads/{token} must serve HEAD and GET without Bearer header
            head_dl = client.head(sc["download_path"])
            assert head_dl.status_code == 200
            assert head_dl.headers["content-length"] == str(len(pptx_bytes))
            get_dl = client.get(sc["download_path"])
            assert get_dl.status_code == 200
            assert get_dl.content == pptx_bytes
            assert "Materi Pertemuan - 7 RASM.pptx" in get_dl.headers["content-disposition"]

            # 2. delivery="base64" returns inline base64 payload
            b64_resp = client.post(
                "/mcp",
                headers=auth_headers,
                json={
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "lms_download_file",
                        "arguments": {"kelas_id": 1808, "sesi_number": 7, "kind": "materi", "delivery": "base64"},
                    },
                },
            )
            b64_sc = _extract_jsonrpc_payload(b64_resp.text, b64_resp.headers.get("content-type", ""))["result"]["structuredContent"]
            assert base64.b64decode(b64_sc["file_base64"]) == pptx_bytes

            # 3. delivery="resource" attaches EmbeddedResource without duplicating base64 in TextContent
            res_resp = client.post(
                "/mcp",
                headers=auth_headers,
                json={
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {
                        "name": "lms_download_file",
                        "arguments": {"kelas_id": 1808, "sesi_number": 7, "kind": "materi", "delivery": "resource"},
                    },
                },
            )
            res_result = _extract_jsonrpc_payload(res_resp.text, res_resp.headers.get("content-type", ""))["result"]
            assert "file_base64" not in json.loads(res_result["content"][0]["text"])
            embedded = res_result["content"][1]
            assert embedded["type"] == "resource"
            assert base64.b64decode(embedded["resource"]["blob"]) == pptx_bytes

            # 4. delivery="both" returns download_url, file_base64, and EmbeddedResource
            both_resp = client.post(
                "/mcp",
                headers=auth_headers,
                json={
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": {
                        "name": "lms_download_file",
                        "arguments": {"kelas_id": 1808, "sesi_number": 7, "kind": "materi", "delivery": "both"},
                    },
                },
            )
            both_result = _extract_jsonrpc_payload(both_resp.text, both_resp.headers.get("content-type", ""))["result"]
            assert both_result["structuredContent"]["download_url"].startswith("http://localhost:8000/downloads/")
            assert base64.b64decode(both_result["structuredContent"]["file_base64"]) == pptx_bytes
            assert both_result["content"][1]["type"] == "resource"

            # 5. Inline size limit guard blocks oversized base64
            big_resp = client.post(
                "/mcp",
                headers=auth_headers,
                json={
                    "jsonrpc": "2.0",
                    "id": 6,
                    "method": "tools/call",
                    "params": {
                        "name": "lms_download_file",
                        "arguments": {"url_or_path": "/large.pdf", "delivery": "base64"},
                    },
                },
            )
            big_result = _extract_jsonrpc_payload(big_resp.text, big_resp.headers.get("content-type", ""))["result"]
            assert big_result["isError"] is True

            # 6. Native MCP resources/read works for class material and downloaded workspace file
            read_materi = client.post(
                "/mcp",
                headers=auth_headers,
                json={"jsonrpc": "2.0", "id": 7, "method": "resources/read", "params": {"uri": "lms://kelas/1808/sesi/7/materi"}},
            )
            materi_contents = _extract_jsonrpc_payload(read_materi.text, read_materi.headers.get("content-type", ""))["result"]["contents"]
            assert base64.b64decode(materi_contents[0]["blob"]) == pptx_bytes

            read_dl = client.post(
                "/mcp",
                headers=auth_headers,
                json={
                    "jsonrpc": "2.0",
                    "id": 8,
                    "method": "resources/read",
                    "params": {"uri": f"lms://downloads/{quote(sc['filename'])}"},
                },
            )
            dl_contents = _extract_jsonrpc_payload(read_dl.text, read_dl.headers.get("content-type", ""))["result"]["contents"]
            assert base64.b64decode(dl_contents[0]["blob"]) == pptx_bytes

            # 7. ResourceLink is attached for delivery="auto"
            assert url_data["content"][1]["type"] == "resource_link"
            assert url_data["content"][1]["uri"] == "lms://kelas/1808/sesi/7/materi"


def test_remote_zero_disk_inline_cache_pruning_cors_rfc5987_and_cross_worker_secret(
    tmp_path: Path,
) -> None:
    dl_dir = tmp_path / "downloads"
    sess_file = tmp_path / "session.json"
    # Short token (<16 chars) still yields deterministic SecretBox across instances
    settings_w1 = Settings(
        mcp_transport="streamable-http",
        mcp_host="0.0.0.0",
        mcp_auth_token="tok",
        mcp_stateless_http=True,
        download_dir=dl_dir,
        session_path=sess_file,
        mcp_remote_cache_max_files=2,
    )
    settings_w2 = Settings(
        mcp_transport="streamable-http",
        mcp_host="0.0.0.0",
        mcp_auth_token="tok",
        mcp_stateless_http=True,
        download_dir=dl_dir,
        session_path=sess_file,
        mcp_remote_cache_max_files=2,
    )
    app_w1 = build_http_app(mcp, settings_w1)
    app_w2 = build_http_app(mcp, settings_w2)

    with respx.mock(assert_all_called=False) as mock:
        mock.route(host="testserver").pass_through()
        mock.route(host="localhost").pass_through()
        mock.get("https://lms.stmik-mi.ac.id/sanctum/csrf-cookie").mock(
            return_value=httpx.Response(200, headers={"Set-Cookie": "XSRF-TOKEN=x1; Path=/"})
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
                            "sesi": [
                                {
                                    "sesi_id": 42449,
                                    "sesi": 7,
                                    "tugas": {
                                        "tugas_id": 777,
                                        "nama_tugas": "Tugas 7",
                                        "lampiran_tugas": "Tugas – 7.pdf",
                                    },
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
        mock.get("https://lms.stmik-mi.ac.id/akademik/download_lampiran_tugas/777").mock(
            return_value=httpx.Response(
                200,
                headers={"content-type": "application/pdf"},
                content=b"%PDF-1.4\ntugas-7",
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
        mock.get("https://lms.stmik-mi.ac.id/storage/mem.pdf").mock(
            return_value=httpx.Response(200, headers={"content-type": "application/pdf"}, content=b"%PDF-1.4\nmem-only")
        )
        for name in ("a.pdf", "b.pdf", "c.pdf"):
            mock.get(f"https://lms.stmik-mi.ac.id/storage/{name}").mock(
                return_value=httpx.Response(200, headers={"content-type": "application/pdf"}, content=f"%PDF-1.4\n{name}".encode("ascii"))
            )

        auth_headers = {**_MCP_HEADERS, "Authorization": "Bearer tok"}
        with TestClient(app_w1, base_url="http://localhost:8000") as c1:
            c1.post(
                "/mcp",
                headers=auth_headers,
                json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "lms_login_credentials", "arguments": {"email": "a@stmik-mi.ac.id", "password": "pw"}}},
            )

            # 1. Zero-disk write when delivery is base64 or resource in remote mode
            mem_res = c1.post(
                "/mcp",
                headers=auth_headers,
                json={"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "lms_download_file", "arguments": {"url_or_path": "/storage/mem.pdf", "delivery": "resource"}}},
            )
            mem_data = _extract_jsonrpc_payload(mem_res.text, mem_res.headers.get("content-type", ""))["result"]
            assert mem_data["isError"] is False
            assert base64.b64decode(mem_data["content"][1]["resource"]["blob"]) == b"%PDF-1.4\nmem-only"
            assert not (dl_dir / "mem.pdf").exists()

            # 2. Remote cache overwrites duplicates & prunes oldest beyond mcp_remote_cache_max_files=2
            for idx, name in enumerate(("a.pdf", "a.pdf", "b.pdf", "c.pdf"), start=10):
                r = c1.post(
                    "/mcp",
                    headers=auth_headers,
                    json={"jsonrpc": "2.0", "id": idx, "method": "tools/call", "params": {"name": "lms_download_file", "arguments": {"url_or_path": f"/storage/{name}"}}},
                )
                assert _extract_jsonrpc_payload(r.text, r.headers.get("content-type", ""))["result"]["isError"] is False
            cached_files = sorted(p.name for p in dl_dir.iterdir() if p.is_file())
            assert len(cached_files) == 2
            assert "a_1.pdf" not in cached_files

            # 3. Non-ASCII filename emits RFC 5987 Content-Disposition without UnicodeEncodeError
            tugas_res = c1.post(
                "/mcp",
                headers=auth_headers,
                json={"jsonrpc": "2.0", "id": 20, "method": "tools/call", "params": {"name": "lms_download_file", "arguments": {"kelas_id": 1808, "sesi_number": 7, "kind": "tugas"}}},
            )
            tugas_sc = _extract_jsonrpc_payload(tugas_res.text, tugas_res.headers.get("content-type", ""))["result"]["structuredContent"]
            assert tugas_sc["filename"] == "Tugas – 7.pdf"
            dl_path = tugas_sc["download_path"]

            # 4. Expanded resources: tugas & siakad/dhs
            res_tugas = c1.post(
                "/mcp",
                headers=auth_headers,
                json={"jsonrpc": "2.0", "id": 21, "method": "resources/read", "params": {"uri": "lms://kelas/1808/sesi/7/tugas"}},
            )
            assert base64.b64decode(_extract_jsonrpc_payload(res_tugas.text, res_tugas.headers.get("content-type", ""))["result"]["contents"][0]["blob"]) == b"%PDF-1.4\ntugas-7"

            res_dhs = c1.post(
                "/mcp",
                headers=auth_headers,
                json={"jsonrpc": "2.0", "id": 22, "method": "resources/read", "params": {"uri": "lms://siakad/dhs"}},
            )
            assert base64.b64decode(_extract_jsonrpc_payload(res_dhs.text, res_dhs.headers.get("content-type", ""))["result"]["contents"][0]["blob"]) == b"%PDF-1.4\ndhs-pdf"

        # 5. Separate worker app_w2 verifies token signed by app_w1, serves CORS OPTIONS, and handles UTF-8 Content-Disposition
        with TestClient(app_w2, base_url="http://localhost:8000") as c2:
            opt_resp = c2.options(dl_path)
            assert opt_resp.status_code == 204
            assert opt_resp.headers["access-control-allow-origin"] == "*"
            assert "Content-Disposition" in opt_resp.headers["access-control-expose-headers"]

            dl_resp = c2.get(dl_path)
            assert dl_resp.status_code == 200
            assert dl_resp.content == b"%PDF-1.4\ntugas-7"
            assert "filename*=UTF-8''Tugas%20%E2%80%93%207.pdf" in dl_resp.headers["content-disposition"]
