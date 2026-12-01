"""Tests for HTTP transport, Bearer auth middleware, health probes, and serverless config."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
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
