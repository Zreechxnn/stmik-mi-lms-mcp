"""Tests for public OAuth 2.1 + Google Sign-In Proxy, PostgreSQL JTI store, and Vercel ASGI entrypoint."""

from __future__ import annotations

import base64
import hashlib
import json
import re
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock
from urllib.parse import parse_qs, urlparse

import httpx
import pytest
import respx
from starlette.applications import Starlette
from starlette.testclient import TestClient

from stmik_mi_lms_mcp.config import Settings
from stmik_mi_lms_mcp.db import InMemoryDatabase
from stmik_mi_lms_mcp.http_app import build_http_app
from stmik_mi_lms_mcp.oauth_provider import GOOGLE_TOKEN_URL, GOOGLE_USERINFO_URL
from stmik_mi_lms_mcp.server import mcp

_SIGNING_SECRET = "0123456789abcdef0123456789abcdef_secret"
_GOOGLE_CLIENT_ID = "980294223670-momnoomet1td36fm7s1s00ahjntg16n4.apps.googleusercontent.com"
_MCP_HEADERS = {
    "Accept": "application/json, text/event-stream",
    "Content-Type": "application/json",
}
_LINK_TOKEN_RE = re.compile(r'name="link_token" value="([^"]+)"')
_CSRF_TOKEN_RE = re.compile(r'name="csrf_token" value="([^"]+)"')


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
        "RENDER_EXTERNAL_URL",
        "GOOGLE_CLIENT_ID",
        "GOOGLE_CLIENT_SECRET",
        "MCP_OAUTH_PUBLIC_ACCESS",
        "MCP_OAUTH_SIGNING_SECRET",
        "MCP_OAUTH_CLIENT_ID",
        "MCP_OAUTH_CLIENT_SECRET",
        "MCP_OAUTH_CLIENT_REDIRECT_URIS",
        "MCP_OAUTH_DCR_ENABLED",
        "DATABASE_URL",
        "DATABASE_SSL_MODE",
        "DATABASE_POOL_MIN_SIZE",
        "DATABASE_POOL_MAX_SIZE",
        "CREDENTIAL_ENCRYPTION_KEY",
        "LMS_BASE_URL",
        "LMS_EMAIL",
        "LMS_PASSWORD",
        "LMS_DOWNLOAD_DIR",
        "LMS_SESSION_PATH",
        "SIAKAD_BASE_URL",
        "LMS_ALLOWED_DOMAINS",
        "GoogleDrive__TokenJson",
        "GoogleDrive__FolderId",
        "GOOGLE_DRIVE_MAX_UPLOAD_BYTES",
        "VERCEL",
        "VERCEL_ENV",
        "VERCEL_PROJECT_PRODUCTION_URL",
    ):
        monkeypatch.delenv(key, raising=False)


def _pkce_pair() -> tuple[str, str]:
    verifier = "test-pkce-code-verifier-with-sufficient-entropy-1234567890"
    challenge = base64.urlsafe_b64encode(
        hashlib.sha256(verifier.encode("ascii")).digest()
    ).decode("ascii").rstrip("=")
    return verifier, challenge


def _extract_jsonrpc_payload(response_text: str, content_type: str) -> dict:
    if "text/event-stream" in content_type:
        for line in response_text.splitlines():
            if line.startswith("data: "):
                return json.loads(line[6:])
        raise AssertionError(f"No SSE data payload found in response: {response_text!r}")
    return json.loads(response_text)


def _oauth_settings(**overrides: object) -> Settings:
    base: dict[str, object] = {
        "mcp_transport": "streamable-http",
        "mcp_host": "0.0.0.0",
        "mcp_stateless_http": True,
        "mcp_path": "/mcp",
        "mcp_public_url": "https://lms-mcp.vercel.app",
        "google_client_id": _GOOGLE_CLIENT_ID,
        "google_client_secret": "google-secret-value",
        "mcp_oauth_public_access": True,
        "mcp_oauth_signing_secret": _SIGNING_SECRET,
        "database_url": "postgresql://postgres:secret@localhost:5432/postgres",
    }
    base.update(overrides)
    return Settings(**base)


def _extract_link_form_fields(html_body: str) -> tuple[str, str]:
    lt_match = _LINK_TOKEN_RE.search(html_body)
    csrf_match = _CSRF_TOKEN_RE.search(html_body)
    assert lt_match is not None and csrf_match is not None
    return lt_match.group(1), csrf_match.group(1)


def test_oauth_settings_fail_closed_and_vercel_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    # Partial OAuth config must fail closed (requires DATABASE_URL too)
    partial = Settings(
        mcp_transport="streamable-http",
        google_client_id=_GOOGLE_CLIENT_ID,
    )
    with pytest.raises(ValueError, match="Google OAuth 2.1 requires"):
        partial.validate_http_security()

    # Missing DATABASE_URL fails closed in production HTTP OAuth mode
    no_db = _oauth_settings(database_url=None)
    with pytest.raises(ValueError, match="DATABASE_URL"):
        no_db.validate_http_security()

    # Short signing secret must fail closed
    short_secret = _oauth_settings(mcp_oauth_signing_secret="too-short")
    with pytest.raises(ValueError, match="at least 32 characters"):
        short_secret.validate_http_security()

    # Short encryption key must fail closed
    short_enc = _oauth_settings(credential_encryption_key="short-enc")
    with pytest.raises(ValueError, match="CREDENTIAL_ENCRYPTION_KEY"):
        short_enc.validate_http_security()

    # Static client ID without secret must fail closed
    unpaired_client = _oauth_settings(mcp_oauth_client_id="only-id", mcp_oauth_client_secret=None)
    with pytest.raises(ValueError, match="must both be set together"):
        unpaired_client.validate_http_security()

    # Non-loopback HTTP public URL rejected
    with pytest.raises(ValueError, match="HTTPS"):
        _oauth_settings(mcp_public_url="http://lms-mcp.vercel.app")

    # Disabling DCR without static client fails closed
    no_clients = _oauth_settings(mcp_oauth_dcr_enabled=False)
    with pytest.raises(ValueError, match="MCP_OAUTH_DCR_ENABLED"):
        no_clients.validate_http_security()

    # Vercel environment auto-configures stateless HTTP, /tmp paths, 0.0.0.0, pool=2, and production URL
    monkeypatch.setenv("VERCEL", "1")
    monkeypatch.setenv("VERCEL_ENV", "production")
    monkeypatch.setenv("VERCEL_PROJECT_PRODUCTION_URL", "my-stmik-lms.vercel.app")

    vercel_settings = Settings()
    assert vercel_settings.mcp_transport == "streamable-http"
    assert vercel_settings.mcp_host == "0.0.0.0"
    assert vercel_settings.mcp_stateless_http is True
    assert vercel_settings.mcp_public_url == "https://my-stmik-lms.vercel.app"
    assert vercel_settings.download_dir == Path("/tmp/stmik-mi-lms/downloads")
    assert vercel_settings.session_path == Path("/tmp/stmik-mi-lms/session.json")
    assert vercel_settings.database_pool_max_size == 2


def test_oauth_discovery_and_401_challenge() -> None:
    settings = _oauth_settings()
    db = InMemoryDatabase(_SIGNING_SECRET)
    app = build_http_app(mcp, settings, db=db)

    with TestClient(app) as client:
        for probe in ("/", "/health"):
            resp = client.get(probe)
            assert resp.status_code == 200
            assert resp.json() == {"status": "ok", "service": "stmik-mi-lms-mcp"}

        unauth = client.post(
            "/mcp",
            headers=_MCP_HEADERS,
            json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        )
        assert unauth.status_code == 401
        assert "resource_metadata=" in unauth.headers["www-authenticate"]
        assert (
            "https://lms-mcp.vercel.app/.well-known/oauth-protected-resource/mcp"
            in unauth.headers["www-authenticate"]
        )

        for meta_path in (
            "/.well-known/oauth-protected-resource/mcp",
            "/.well-known/oauth-protected-resource",
        ):
            meta = client.get(meta_path)
            assert meta.status_code == 200
            body = meta.json()
            assert body["resource"] == "https://lms-mcp.vercel.app/mcp"
            assert body["authorization_servers"] == ["https://lms-mcp.vercel.app"]

        as_meta = client.get("/.well-known/oauth-authorization-server")
        assert as_meta.status_code == 200
        as_body = as_meta.json()
        assert as_body["issuer"] == "https://lms-mcp.vercel.app"
        assert as_body["authorization_endpoint"] == "https://lms-mcp.vercel.app/authorize"
        assert as_body["token_endpoint"] == "https://lms-mcp.vercel.app/token"
        assert as_body["registration_endpoint"] == "https://lms-mcp.vercel.app/register"
        assert as_body["code_challenge_methods_supported"] == ["S256"]
        assert "none" in as_body["token_endpoint_auth_methods_supported"]
        assert as_body["scopes_supported"] == ["mcp:tools"]

        for alias_path in (
            "/.well-known/openid-configuration",
            "/.well-known/oauth-authorization-server/mcp",
            "/.well-known/openid-configuration/mcp",
        ):
            alias_resp = client.get(alias_path)
            assert alias_resp.status_code == 200
            assert alias_resp.json()["issuer"] == "https://lms-mcp.vercel.app"

        preflight = client.options(
            "/mcp",
            headers={
                "Origin": "https://gemini.google.com",
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "Authorization, Content-Type, Mcp-Session-Id",
            },
        )
        assert preflight.status_code == 200
        assert preflight.headers.get("access-control-allow-origin") == "*"

        cors_401 = client.post(
            "/mcp",
            headers={**_MCP_HEADERS, "Origin": "https://gemini.google.com"},
            json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        )
        assert cors_401.status_code == 401
        exposed = (cors_401.headers.get("access-control-expose-headers") or "").lower()
        assert "www-authenticate" in exposed


async def test_stateless_dcr_cross_instance_public_google_oauth_and_mcp_tools() -> None:
    settings = _oauth_settings()
    shared_db = InMemoryDatabase(_SIGNING_SECRET)
    # Separate ASGI app instances sharing PostgreSQL (simulating Vercel lambdas)
    app_register = build_http_app(mcp, settings, db=shared_db)
    app_authorize = build_http_app(mcp, settings, db=shared_db)
    app_callback = build_http_app(mcp, settings, db=shared_db)
    app_token_mcp = build_http_app(mcp, settings, db=shared_db)

    # 1. Dynamic Client Registration on Lambda A
    with TestClient(app_register) as client_a:
        reg_resp = client_a.post(
            "/register",
            json={
                "client_name": "Gemini Web",
                "redirect_uris": ["https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-test"],
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
                "token_endpoint_auth_method": "client_secret_post",
                "application_type": None,
                "scope": "openid email",
            },
        )
        assert reg_resp.status_code == 201
        client_creds = reg_resp.json()
        assert client_creds["client_id"].startswith("dcr.")
        assert client_creds["client_secret"]

    # 2. /authorize on Lambda B redirects to Google Sign-In
    verifier, challenge = _pkce_pair()
    with TestClient(app_authorize) as client_b:
        auth_resp = client_b.get(
            "/authorize",
            params={
                "client_id": client_creds["client_id"],
                "redirect_uri": "https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-test",
                "response_type": "code",
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "state": "client-state-xyz",
                "resource": "https://lms-mcp.vercel.app/mcp",
            },
            follow_redirects=False,
        )
        assert auth_resp.status_code == 302
        google_url = urlparse(auth_resp.headers["location"])
        assert google_url.hostname == "accounts.google.com"
        google_qs = parse_qs(google_url.query)
        assert google_qs["client_id"] == [_GOOGLE_CLIENT_ID]
        assert google_qs["redirect_uri"] == ["https://lms-mcp.vercel.app/oauth/google/callback"]
        assert google_qs["code_challenge_method"] == ["S256"]
        upstream_state = google_qs["state"][0]
        assert verifier not in upstream_state

    # 3. /oauth/google/callback on Lambda C accepts ANY verified public Google email
    # and routes first-time user to /oauth/lms-link (where they can skip or connect)
    with respx.mock(assert_all_called=True) as mock:
        token_route = mock.post(GOOGLE_TOKEN_URL).mock(
            return_value=httpx.Response(200, json={"access_token": "google-access-tok"})
        )
        userinfo_route = mock.get(GOOGLE_USERINFO_URL).mock(
            return_value=httpx.Response(
                200,
                json={"sub": "g-pub-1", "email": "PublicStudent@gmail.com", "email_verified": True, "name": "Public Student"},
            )
        )
        with TestClient(app_callback) as client_c:
            cb_resp = client_c.get(
                "/oauth/google/callback",
                params={"code": "google-auth-code-123", "state": upstream_state},
                follow_redirects=False,
            )
            assert cb_resp.status_code == 303
            assert token_route.called
            assert userinfo_route.called
            link_url = cb_resp.headers["location"]
            assert link_url.startswith("/oauth/lms-link?lt=")

            link_get = client_c.get(link_url)
            assert link_get.status_code == 200
            assert "publicstudent@gmail.com" in link_get.text
            lt, csrf = _extract_link_form_fields(link_get.text)

            skip_resp = client_c.post(
                "/oauth/lms-link",
                data={"link_token": lt, "csrf_token": csrf, "action": "skip"},
                follow_redirects=False,
            )
            assert skip_resp.status_code == 302
            redir = urlparse(skip_resp.headers["location"])
            assert f"{redir.scheme}://{redir.netloc}{redir.path}" == (
                "https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-test"
            )
            redir_qs = parse_qs(redir.query)
            assert redir_qs["state"] == ["client-state-xyz"]
            mcp_code = redir_qs["code"][0]

    # 4. /token + stateless /mcp tool calls on Lambda D
    with TestClient(app_token_mcp) as client_d:
        tok_resp = client_d.post(
            "/token",
            data={
                "grant_type": "authorization_code",
                "code": mcp_code,
                "redirect_uri": "https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-test",
                "client_id": client_creds["client_id"],
                "client_secret": client_creds["client_secret"],
                "code_verifier": verifier,
            },
        )
        assert tok_resp.status_code == 200
        tok_json = tok_resp.json()
        assert tok_json["token_type"] == "Bearer"
        access_token = tok_json["access_token"]
        assert tok_json["refresh_token"]

        auth_headers = {**_MCP_HEADERS, "Authorization": f"Bearer {access_token}"}
        init_resp = client_d.post(
            "/mcp",
            headers=auth_headers,
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {"name": "gemini-web", "version": "1.0.0"},
                },
            },
        )
        assert init_resp.status_code == 200
        list_resp = client_d.post(
            "/mcp",
            headers=auth_headers,
            json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        )
        assert list_resp.status_code == 200
        list_data = _extract_jsonrpc_payload(list_resp.text, list_resp.headers.get("content-type", ""))
        tool_names = {t["name"] for t in list_data["result"]["tools"]}
        assert "lms_auth_status" in tool_names
        assert "siakad_get_dashboard" in tool_names
        assert "lms_read_document" in tool_names
        assert "lms_search_materials" in tool_names
        assert len(tool_names) == 52


async def test_static_oauth_client_basic_auth_and_redirect_guard() -> None:
    settings = _oauth_settings(
        mcp_oauth_client_id="chatgpt-static-client",
        mcp_oauth_client_secret="chatgpt-static-secret",
        mcp_oauth_dcr_enabled=False,
    )
    db = InMemoryDatabase(_SIGNING_SECRET)
    # Pre-seed returning user with saved LMS credentials -> skips /oauth/lms-link directly
    u = await db.upsert_oauth_user("student@stmik-mi.ac.id", google_sub="sub-ret")
    await db.set_user_lms_credentials(u.id, "student@stmik-mi.ac.id", "saved-pw")

    app = build_http_app(mcp, settings, db=db)
    verifier, challenge = _pkce_pair()

    with respx.mock(assert_all_called=False) as mock:
        mock.route(host="testserver").pass_through()
        mock.post(GOOGLE_TOKEN_URL).mock(
            return_value=httpx.Response(200, json={"access_token": "g-tok"})
        )
        mock.get(GOOGLE_USERINFO_URL).mock(
            return_value=httpx.Response(
                200, json={"sub": "sub-ret", "email": "student@stmik-mi.ac.id", "email_verified": True}
            )
        )

        with TestClient(app) as client:
            bad_redir = client.get(
                "/authorize",
                params={
                    "client_id": "chatgpt-static-client",
                    "redirect_uri": "https://evil.example.com/steal",
                    "response_type": "code",
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                },
                follow_redirects=False,
            )
            assert bad_redir.status_code == 400
            assert bad_redir.json()["error"] == "invalid_request"

            gemini_auth_resp = client.get(
                "/authorize",
                params={
                    "client_id": "chatgpt-static-client",
                    "redirect_uri": "https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-13cdcfc38d586c0df76ddfc2",
                    "response_type": "code",
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                    "state": "g1",
                },
                follow_redirects=False,
            )
            assert gemini_auth_resp.status_code == 302

            auth_resp = client.get(
                "/authorize",
                params={
                    "client_id": "chatgpt-static-client",
                    "redirect_uri": "https://chatgpt.com/connector/oauth/abc123",
                    "response_type": "code",
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                    "state": "s1",
                },
                follow_redirects=False,
            )
            assert auth_resp.status_code == 302
            upstream_state = parse_qs(urlparse(auth_resp.headers["location"]).query)["state"][0]

            cb_resp = client.get(
                "/oauth/google/callback",
                params={"code": "g-code", "state": upstream_state},
                follow_redirects=False,
            )
            assert cb_resp.status_code == 302
            mcp_code = parse_qs(urlparse(cb_resp.headers["location"]).query)["code"][0]

            basic_b64 = base64.b64encode(b"chatgpt-static-client:chatgpt-static-secret").decode("ascii")
            tok_resp = client.post(
                "/token",
                headers={"Authorization": f"Basic {basic_b64}"},
                data={
                    "grant_type": "authorization_code",
                    "code": mcp_code,
                    "redirect_uri": "https://chatgpt.com/connector/oauth/abc123",
                    "code_verifier": verifier,
                },
            )
            assert tok_resp.status_code == 200
            access_token = tok_resp.json()["access_token"]

            bad_tok = client.post(
                "/token",
                headers={"Authorization": f"Basic {basic_b64}"},
                data={
                    "grant_type": "authorization_code",
                    "code": mcp_code,
                    "redirect_uri": "https://chatgpt.com/connector/oauth/abc123",
                    "client_secret": "different-wrong-secret",
                    "code_verifier": verifier,
                },
            )
            assert bad_tok.status_code == 401

            list_resp = client.post(
                "/mcp",
                headers={**_MCP_HEADERS, "Authorization": f"Bearer {access_token}"},
                json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            )
            assert list_resp.status_code == 200


async def test_oauth_security_rejections() -> None:
    settings = _oauth_settings(
        mcp_oauth_client_id="static-client",
        mcp_oauth_client_secret="static-secret",
    )
    db = InMemoryDatabase(_SIGNING_SECRET)
    u = await db.upsert_oauth_user("student@stmik-mi.ac.id", google_sub="sub-sec")
    await db.set_user_lms_credentials(u.id, "student@stmik-mi.ac.id", "pw")

    app = build_http_app(mcp, settings, db=db)
    verifier, challenge = _pkce_pair()

    with respx.mock(assert_all_called=False) as mock:
        mock.route(host="testserver").pass_through()
        mock.post(GOOGLE_TOKEN_URL).mock(
            return_value=httpx.Response(200, json={"access_token": "g-tok"})
        )

        with TestClient(app) as client:
            # 1. Invalid state at callback
            bad_state = client.get("/oauth/google/callback", params={"code": "x", "state": "tampered"})
            assert bad_state.status_code == 400

            # 2. Wrong resource target at /authorize redirects with invalid_target
            bad_res = client.get(
                "/authorize",
                params={
                    "client_id": "static-client",
                    "redirect_uri": "https://chatgpt.com/connector/oauth/r1",
                    "response_type": "code",
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                    "state": "st",
                    "resource": "https://other.example.com/mcp",
                },
                follow_redirects=False,
            )
            assert bad_res.status_code == 302
            assert parse_qs(urlparse(bad_res.headers["location"]).query)["error"] == ["invalid_target"]

            # 3. Unverified email rejected with access_denied
            mock.get(GOOGLE_USERINFO_URL).mock(
                return_value=httpx.Response(
                    200, json={"email": "student@stmik-mi.ac.id", "email_verified": False}
                )
            )
            auth2 = client.get(
                "/authorize",
                params={
                    "client_id": "static-client",
                    "redirect_uri": "https://chatgpt.com/connector/oauth/r1",
                    "response_type": "code",
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                    "state": "st-unverified",
                },
                follow_redirects=False,
            )
            st2 = parse_qs(urlparse(auth2.headers["location"]).query)["state"][0]
            cb2 = client.get("/oauth/google/callback", params={"code": "c2", "state": st2}, follow_redirects=False)
            assert cb2.status_code == 302
            assert parse_qs(urlparse(cb2.headers["location"]).query)["error"] == ["access_denied"]

            # Replaying consumed upstream state fails 400
            replay_state = client.get("/oauth/google/callback", params={"code": "c2", "state": st2})
            assert replay_state.status_code == 400

            # 4. Reusing authorization code fails invalid_grant
            mock.get(GOOGLE_USERINFO_URL).mock(
                return_value=httpx.Response(
                    200, json={"sub": "sub-sec", "email": "student@stmik-mi.ac.id", "email_verified": True}
                )
            )
            auth3 = client.get(
                "/authorize",
                params={
                    "client_id": "static-client",
                    "redirect_uri": "https://chatgpt.com/connector/oauth/r1",
                    "response_type": "code",
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                },
                follow_redirects=False,
            )
            st3 = parse_qs(urlparse(auth3.headers["location"]).query)["state"][0]
            cb3 = client.get("/oauth/google/callback", params={"code": "c3", "state": st3}, follow_redirects=False)
            code3 = parse_qs(urlparse(cb3.headers["location"]).query)["code"][0]

            ok_tok = client.post(
                "/token",
                data={
                    "grant_type": "authorization_code",
                    "code": code3,
                    "redirect_uri": "https://chatgpt.com/connector/oauth/r1",
                    "client_id": "static-client",
                    "client_secret": "static-secret",
                    "code_verifier": verifier,
                },
            )
            assert ok_tok.status_code == 200
            reuse_tok = client.post(
                "/token",
                data={
                    "grant_type": "authorization_code",
                    "code": code3,
                    "redirect_uri": "https://chatgpt.com/connector/oauth/r1",
                    "client_id": "static-client",
                    "client_secret": "static-secret",
                    "code_verifier": verifier,
                },
            )
            assert reuse_tok.status_code == 400
            assert reuse_tok.json()["error"] == "invalid_grant"


async def test_refresh_rotation_revocation_and_dual_static_bearer() -> None:
    settings = _oauth_settings(
        mcp_auth_token="antigravity-static-token",
        mcp_oauth_client_id="static-client",
        mcp_oauth_client_secret="static-secret",
    )
    db = InMemoryDatabase(_SIGNING_SECRET)
    u = await db.upsert_oauth_user("student@stmik-mi.ac.id", google_sub="sub-rot")
    await db.set_user_lms_credentials(u.id, "student@stmik-mi.ac.id", "pw")

    app = build_http_app(mcp, settings, db=db)
    verifier, challenge = _pkce_pair()

    with respx.mock(assert_all_called=False) as mock:
        mock.route(host="testserver").pass_through()
        mock.post(GOOGLE_TOKEN_URL).mock(
            return_value=httpx.Response(200, json={"access_token": "g-tok"})
        )
        mock.get(GOOGLE_USERINFO_URL).mock(
            return_value=httpx.Response(
                200, json={"sub": "sub-rot", "email": "student@stmik-mi.ac.id", "email_verified": True}
            )
        )

        with TestClient(app) as client:
            auth = client.get(
                "/authorize",
                params={
                    "client_id": "static-client",
                    "redirect_uri": "https://chatgpt.com/connector/oauth/r1",
                    "response_type": "code",
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                },
                follow_redirects=False,
            )
            st = parse_qs(urlparse(auth.headers["location"]).query)["state"][0]
            cb = client.get("/oauth/google/callback", params={"code": "c", "state": st}, follow_redirects=False)
            code = parse_qs(urlparse(cb.headers["location"]).query)["code"][0]

            tok = client.post(
                "/token",
                data={
                    "grant_type": "authorization_code",
                    "code": code,
                    "redirect_uri": "https://chatgpt.com/connector/oauth/r1",
                    "client_id": "static-client",
                    "client_secret": "static-secret",
                    "code_verifier": verifier,
                },
            ).json()

            refreshed = client.post(
                "/token",
                data={
                    "grant_type": "refresh_token",
                    "refresh_token": tok["refresh_token"],
                    "client_id": "static-client",
                    "client_secret": "static-secret",
                },
            )
            assert refreshed.status_code == 200
            new_tokens = refreshed.json()
            assert new_tokens["access_token"] != tok["access_token"]
            assert new_tokens["refresh_token"] != tok["refresh_token"]

            old_refresh_retry = client.post(
                "/token",
                data={
                    "grant_type": "refresh_token",
                    "refresh_token": tok["refresh_token"],
                    "client_id": "static-client",
                    "client_secret": "static-secret",
                },
            )
            assert old_refresh_retry.status_code == 400

            rev_resp = client.post(
                "/revoke",
                data={
                    "token": new_tokens["access_token"],
                    "token_type_hint": "access_token",
                    "client_id": "static-client",
                    "client_secret": "static-secret",
                },
            )
            assert rev_resp.status_code == 200
            revoked_call = client.post(
                "/mcp",
                headers={**_MCP_HEADERS, "Authorization": f"Bearer {new_tokens['access_token']}"},
                json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            )
            assert revoked_call.status_code == 401

            static_call = client.post(
                "/mcp",
                headers={**_MCP_HEADERS, "Authorization": "Bearer antigravity-static-token"},
                json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            )
            assert static_call.status_code == 200

            tampered_call = client.post(
                "/mcp",
                headers={**_MCP_HEADERS, "Authorization": "Bearer at.invalid.sig"},
                json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            )
            assert tampered_call.status_code == 401


def test_vercel_app_entrypoint_health_and_stateless_mcp(monkeypatch: pytest.MonkeyPatch) -> None:
    class _FakeTx:
        async def __aenter__(self) -> None:
            return None

        async def __aexit__(self, *args: object) -> None:
            return None

    class _FakeConn:
        def transaction(self) -> _FakeTx:
            return _FakeTx()

        async def execute(self, sql: str, *args: object) -> str:
            return "OK"

        async def fetchval(self, sql: str, *args: object) -> object:
            return None

        async def fetch(self, sql: str, *args: object) -> list[dict[str, object]]:
            return []

    class _AcquireCtx:
        async def __aenter__(self) -> _FakeConn:
            return _FakeConn()

        async def __aexit__(self, *args: object) -> None:
            return None

    fake_pool = SimpleNamespace(acquire=lambda: _AcquireCtx(), close=AsyncMock())

    async def _fake_create_pool(**kwargs: object) -> object:
        return fake_pool

    monkeypatch.setattr("asyncpg.create_pool", _fake_create_pool)
    monkeypatch.setenv("VERCEL", "1")
    monkeypatch.setenv("VERCEL_ENV", "production")
    monkeypatch.setenv("VERCEL_PROJECT_PRODUCTION_URL", "stmik-lms.vercel.app")
    monkeypatch.setenv("GOOGLE_CLIENT_ID", _GOOGLE_CLIENT_ID)
    monkeypatch.setenv("GOOGLE_CLIENT_SECRET", "g-secret")
    monkeypatch.setenv("MCP_OAUTH_SIGNING_SECRET", _SIGNING_SECRET)
    monkeypatch.setenv("MCP_AUTH_TOKEN", "vercel-static-token")
    monkeypatch.setenv("DATABASE_URL", "postgresql://postgres:pw@localhost:5432/postgres")

    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1]))
    import importlib
    import app as vercel_entry

    importlib.reload(vercel_entry)
    assert isinstance(vercel_entry.app.app, Starlette)  # wrapped by ToolkitManagerMiddleware

    with TestClient(vercel_entry.app) as client:
        assert client.get("/health").status_code == 200
        mcp_resp = client.post(
            "/mcp",
            headers={**_MCP_HEADERS, "Authorization": "Bearer vercel-static-token"},
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        )
        assert mcp_resp.status_code == 200


async def test_render_env_and_public_pkce_none_dcr_flow(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("RENDER_EXTERNAL_URL", "https://stmik-mi-lms-mcp.onrender.com/")
    render_settings = Settings()
    assert render_settings.mcp_public_url == "https://stmik-mi-lms-mcp.onrender.com"

    settings = _oauth_settings(mcp_public_url="https://stmik-mi-lms-mcp.onrender.com")
    db = InMemoryDatabase(_SIGNING_SECRET)
    u = await db.upsert_oauth_user("gemini@gmail.com", google_sub="g-none-1")
    await db.set_user_lms_credentials(u.id, "gemini@gmail.com", "pw")

    app = build_http_app(mcp, settings, db=db)
    verifier, challenge = _pkce_pair()

    with respx.mock(assert_all_called=False) as mock:
        mock.route(host="testserver").pass_through()
        mock.post(GOOGLE_TOKEN_URL).mock(
            return_value=httpx.Response(200, json={"access_token": "g-tok"})
        )
        mock.get(GOOGLE_USERINFO_URL).mock(
            return_value=httpx.Response(
                200, json={"sub": "g-none-1", "email": "gemini@gmail.com", "email_verified": True}
            )
        )

        with TestClient(app) as client:
            reg_resp = client.post(
                "/register",
                json={
                    "client_name": "Gemini Public PKCE",
                    "redirect_uris": ["https://gemini.google.com/oauth/callback"],
                    "token_endpoint_auth_method": "none",
                    "grant_types": ["authorization_code"],
                    "response_types": ["code"],
                },
            )
            assert reg_resp.status_code == 201
            reg_data = reg_resp.json()
            assert reg_data["token_endpoint_auth_method"] == "none"
            assert reg_data.get("client_secret") is None

            auth_resp = client.get(
                "/authorize",
                params={
                    "client_id": reg_data["client_id"],
                    "redirect_uri": "https://gemini.google.com/oauth/callback",
                    "response_type": "code",
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                    "resource": "https://stmik-mi-lms-mcp.onrender.com",
                    "state": "gem-st",
                },
                follow_redirects=False,
            )
            assert auth_resp.status_code == 302
            upstream_state = parse_qs(urlparse(auth_resp.headers["location"]).query)["state"][0]

            cb_resp = client.get(
                "/oauth/google/callback",
                params={"code": "g-code", "state": upstream_state},
                follow_redirects=False,
            )
            assert cb_resp.status_code == 302
            mcp_code = parse_qs(urlparse(cb_resp.headers["location"]).query)["code"][0]

            tok_resp = client.post(
                "/token",
                data={
                    "grant_type": "authorization_code",
                    "code": mcp_code,
                    "redirect_uri": "https://gemini.google.com/oauth/callback",
                    "client_id": reg_data["client_id"],
                    "code_verifier": verifier,
                },
            )
            assert tok_resp.status_code == 200
            access_token = tok_resp.json()["access_token"]

            mcp_resp = client.post(
                "/mcp",
                headers={**_MCP_HEADERS, "Authorization": f"Bearer {access_token}"},
                json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            )
            assert mcp_resp.status_code == 200
