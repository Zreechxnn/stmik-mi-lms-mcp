"""End-to-end tests for multi-tenant isolation, /oauth/lms-link form, and remote file security."""

from __future__ import annotations

import base64
import hashlib
import html
import json
import re
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import httpx
import pytest
import respx
from starlette.testclient import TestClient

from stmik_mi_lms_mcp.config import Settings
from stmik_mi_lms_mcp.db import InMemoryDatabase
from stmik_mi_lms_mcp.http_app import build_http_app
from stmik_mi_lms_mcp.oauth_provider import GOOGLE_TOKEN_URL, GOOGLE_USERINFO_URL
from stmik_mi_lms_mcp.server import mcp

_SIGNING_SECRET = "multi-tenant-signing-secret-at-least-32-chars"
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
        "MCP_PUBLIC_URL",
        "GOOGLE_CLIENT_ID",
        "GOOGLE_CLIENT_SECRET",
        "MCP_OAUTH_PUBLIC_ACCESS",
        "MCP_OAUTH_SIGNING_SECRET",
        "MCP_OAUTH_CLIENT_ID",
        "MCP_OAUTH_CLIENT_SECRET",
        "DATABASE_URL",
        "CREDENTIAL_ENCRYPTION_KEY",
        "LMS_EMAIL",
        "LMS_PASSWORD",
        "SIAKAD_BASE_URL",
        "GoogleDrive__TokenJson",
        "GoogleDrive__FolderId",
        "GOOGLE_DRIVE_MAX_UPLOAD_BYTES",
    ):
        monkeypatch.delenv(key, raising=False)


def _make_html_page(component: str, props: dict, version: str = "v1") -> str:
    payload = html.escape(
        json.dumps({"component": component, "props": props, "url": "/gate", "version": version}),
        quote=True,
    )
    return f'<html><body><div id="app" data-page="{payload}"></div></body></html>'


def _pkce_pair() -> tuple[str, str]:
    verifier = "pkce-verifier-multi-tenant-test-sufficient-entropy-0001"
    challenge = base64.urlsafe_b64encode(
        hashlib.sha256(verifier.encode("ascii")).digest()
    ).decode("ascii").rstrip("=")
    return verifier, challenge


def _extract_jsonrpc_payload(response_text: str, content_type: str) -> dict:
    if "text/event-stream" in content_type:
        for line in response_text.splitlines():
            if line.startswith("data: "):
                return json.loads(line[6:])
        raise AssertionError(f"No SSE payload found: {response_text!r}")
    return json.loads(response_text)


def _extract_link_fields(html_text: str) -> tuple[str, str]:
    lt = _LINK_TOKEN_RE.search(html_text)
    csrf = _CSRF_TOKEN_RE.search(html_text)
    assert lt is not None and csrf is not None
    return lt.group(1), csrf.group(1)


def _call_mcp_tool(
    client: TestClient, access_token: str, tool_name: str, arguments: dict | None = None
) -> dict:
    resp = client.post(
        "/mcp",
        headers={**_MCP_HEADERS, "Authorization": f"Bearer {access_token}"},
        json={
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {"name": tool_name, "arguments": arguments or {}},
        },
    )
    assert resp.status_code == 200
    payload = _extract_jsonrpc_payload(resp.text, resp.headers.get("content-type", ""))
    return payload["result"]


async def test_lms_link_form_verification_retry_and_multi_user_isolation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Ensure global .env LMS_EMAIL/LMS_PASSWORD are never leaked to OAuth users
    monkeypatch.setenv("LMS_EMAIL", "owner-should-not-leak@stmik-mi.ac.id")
    monkeypatch.setenv("LMS_PASSWORD", "owner-secret-never-used")

    with respx.mock(assert_all_called=False) as mock:
        mock.route(host="testserver").pass_through()
        settings = Settings(
            base_url="https://lms.stmik-mi.ac.id",
            siakad_base_url="https://siakadmi.stmik-mi.ac.id",
            mcp_transport="streamable-http",
            mcp_host="0.0.0.0",
            mcp_stateless_http=True,
            mcp_path="/mcp",
            mcp_public_url="https://lms-mcp.example.com",
            google_client_id=_GOOGLE_CLIENT_ID,
            google_client_secret="google-secret",
            mcp_oauth_signing_secret=_SIGNING_SECRET,
            mcp_oauth_client_id="static-client",
            mcp_oauth_client_secret="static-secret",
            download_dir=tmp_path / "downloads",
            database_url="postgresql://postgres:pw@localhost:5432/postgres",
            google_drive_token_json=json.dumps(
                {
                    "token": "expired-drive-tok",
                    "refresh_token": "1//mt-drive-refresh",
                    "token_uri": GOOGLE_TOKEN_URL,
                    "client_id": "drive-client-id",
                    "client_secret": "drive-client-secret",
                    "expiry": "2020-01-01T00:00:00Z",
                }
            ),
            google_drive_folder_id="1MultiTenantRootFolder",
        )
        db = InMemoryDatabase(_SIGNING_SECRET)
        app = build_http_app(mcp, settings, db=db)
        verifier, challenge = _pkce_pair()

        # Mock LMS & SIAKAD logins per email
        for base, cookie_name in (
            ("https://lms.stmik-mi.ac.id", "lms_mi_session"),
            ("https://siakadmi.stmik-mi.ac.id", "siakad_session"),
        ):
            mock.get(f"{base}/sanctum/csrf-cookie").mock(
                return_value=httpx.Response(204, headers={"Set-Cookie": f"XSRF-TOKEN=x; Path=/, {cookie_name}=init; Path=/"})
            )
            mock.get(f"{base}/login").mock(
                return_value=httpx.Response(
                    200,
                    text=_make_html_page("Auth/Login", {"auth": {"user": ""}, "errors": {}}, version="v1"),
                )
            )

        def _lms_login_handler(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content.decode("utf-8"))
            email = body["email"]
            pw = body["password"]
            if email == "alice@stmik-mi.ac.id" and pw == "alice-pass":
                return httpx.Response(
                    200,
                    headers={"Set-Cookie": "lms_mi_session=alice-lms-cookie; Path=/"},
                    json={"component": "HomeGate/Index", "props": {"auth": {"user": {"id": 101, "name": "Alice", "email": email}}}, "url": "/gate", "version": "v1"},
                )
            if email == "bob@stmik-mi.ac.id" and pw == "bob-pass":
                return httpx.Response(
                    200,
                    headers={"Set-Cookie": "lms_mi_session=bob-lms-cookie; Path=/"},
                    json={"component": "HomeGate/Index", "props": {"auth": {"user": {"id": 202, "name": "Bob", "email": email}}}, "url": "/gate", "version": "v1"},
                )
            return httpx.Response(
                200,
                json={"component": "Auth/Login", "props": {"errors": {"email": ["Invalid credentials"]}}, "url": "/login", "version": "v1"},
            )

        def _siakad_login_handler(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content.decode("utf-8"))
            email = body["email"]
            pw = body["password"]
            if email == "alice@stmik-mi.ac.id" and pw == "alice-pass":
                return httpx.Response(
                    200,
                    headers={"Set-Cookie": "siakad_session=alice-sk-cookie; Path=/"},
                    json={"component": "HomeGate/Index", "props": {"auth": {"user": {"id": 101, "name": "Alice", "nim": "23110001"}}}, "url": "/gate", "version": "v1"},
                )
            if email == "bob@stmik-mi.ac.id" and pw == "bob-pass":
                return httpx.Response(
                    200,
                    headers={"Set-Cookie": "siakad_session=bob-sk-cookie; Path=/"},
                    json={"component": "HomeGate/Index", "props": {"auth": {"user": {"id": 202, "name": "Bob", "nim": "23110002"}}}, "url": "/gate", "version": "v1"},
                )
            return httpx.Response(
                200,
                json={"component": "Auth/Login", "props": {"errors": {"email": ["Invalid"]}}, "url": "/login", "version": "v1"},
            )

        mock.post("https://lms.stmik-mi.ac.id/login").mock(side_effect=_lms_login_handler)
        mock.post("https://siakadmi.stmik-mi.ac.id/login").mock(side_effect=_siakad_login_handler)

        def _gate_handler(request: httpx.Request) -> httpx.Response:
            cookies = request.headers.get("cookie", "")
            if "alice-lms-cookie" in cookies or "alice-sk-cookie" in cookies:
                return httpx.Response(
                    200,
                    json={"component": "HomeGate/Index", "props": {"auth": {"user": {"id": 101, "name": "Alice", "email": "alice@stmik-mi.ac.id"}}, "mahasiswa": {"nim": "23110001"}}, "url": "/gate", "version": "v1"},
                )
            if "bob-lms-cookie" in cookies or "bob-sk-cookie" in cookies:
                return httpx.Response(
                    200,
                    json={"component": "HomeGate/Index", "props": {"auth": {"user": {"id": 202, "name": "Bob", "email": "bob@stmik-mi.ac.id"}}, "mahasiswa": {"nim": "23110002"}}, "url": "/gate", "version": "v1"},
                )
            return httpx.Response(302, headers={"Location": "https://lms.stmik-mi.ac.id/login"})

        mock.get("https://lms.stmik-mi.ac.id/gate").mock(side_effect=_gate_handler)
        mock.get("https://siakadmi.stmik-mi.ac.id/gate").mock(side_effect=_gate_handler)
        mock.get("https://lms.stmik-mi.ac.id/akademik/mahasiswa/informasi_kelas").mock(
            return_value=httpx.Response(200, json={"perwalian": {"status": "disetujui"}})
        )

        def _oauth_or_drive_token(request: httpx.Request) -> httpx.Response:
            body = request.content.decode("utf-8")
            if "grant_type=refresh_token" in body:
                return httpx.Response(200, json={"access_token": "drive-access-tok", "expires_in": 3600})
            return httpx.Response(200, json={"access_token": "g-tok"})

        mock.post(GOOGLE_TOKEN_URL).mock(side_effect=_oauth_or_drive_token)

        with TestClient(app) as client:
            # --- ALICE: Google OAuth (@gmail.com) -> /oauth/lms-link (edit lms_email to @stmik-mi.ac.id) ---
            mock.get(GOOGLE_USERINFO_URL).mock(
                return_value=httpx.Response(
                    200, json={"sub": "sub-alice", "email": "alice@gmail.com", "email_verified": True, "name": "Alice"}
                )
            )
            auth_a = client.get(
                "/authorize",
                params={
                    "client_id": "static-client",
                    "redirect_uri": "https://chatgpt.com/connector/oauth/alice",
                    "response_type": "code",
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                    "state": "st-a",
                },
                follow_redirects=False,
            )
            st_a = parse_qs(urlparse(auth_a.headers["location"]).query)["state"][0]
            cb_a = client.get("/oauth/google/callback", params={"code": "g-a", "state": st_a}, follow_redirects=False)
            assert cb_a.status_code == 303
            link_get = client.get(cb_a.headers["location"])
            assert link_get.status_code == 200
            assert "alice@gmail.com" in link_get.text
            lt_a, csrf_a = _extract_link_fields(link_get.text)

            # Bad CSRF rejected 403
            bad_csrf = client.post(
                "/oauth/lms-link",
                data={"link_token": lt_a, "csrf_token": "wrong-csrf", "lms_email": "alice@stmik-mi.ac.id", "lms_password": "x"},
                follow_redirects=False,
            )
            assert bad_csrf.status_code == 403

            # Wrong LMS password shows error alert with remaining attempts and allows retry
            wrong_pw = client.post(
                "/oauth/lms-link",
                data={"link_token": lt_a, "csrf_token": csrf_a, "lms_email": "alice@stmik-mi.ac.id", "lms_password": "wrong"},
                follow_redirects=False,
            )
            assert wrong_pw.status_code == 400
            assert "Sisa percobaan: 4" in wrong_pw.text
            lt_a2, csrf_a2 = _extract_link_fields(wrong_pw.text)

            # Valid LMS password succeeds -> issues MCP code redirect
            ok_link = client.post(
                "/oauth/lms-link",
                data={"link_token": lt_a2, "csrf_token": csrf_a2, "lms_email": "alice@stmik-mi.ac.id", "lms_password": "alice-pass"},
                follow_redirects=False,
            )
            assert ok_link.status_code == 302
            code_a = parse_qs(urlparse(ok_link.headers["location"]).query)["code"][0]

            tok_a = client.post(
                "/token",
                data={
                    "grant_type": "authorization_code",
                    "code": code_a,
                    "redirect_uri": "https://chatgpt.com/connector/oauth/alice",
                    "client_id": "static-client",
                    "client_secret": "static-secret",
                    "code_verifier": verifier,
                },
            ).json()["access_token"]

            # Returning Alice OAuth skips /oauth/lms-link automatically!
            auth_a_ret = client.get(
                "/authorize",
                params={
                    "client_id": "static-client",
                    "redirect_uri": "https://chatgpt.com/connector/oauth/alice",
                    "response_type": "code",
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                    "state": "st-a2",
                },
                follow_redirects=False,
            )
            st_a2 = parse_qs(urlparse(auth_a_ret.headers["location"]).query)["state"][0]
            cb_a2 = client.get("/oauth/google/callback", params={"code": "g-a2", "state": st_a2}, follow_redirects=False)
            assert cb_a2.status_code == 302
            assert "code=" in cb_a2.headers["location"]

            # --- BOB: Google OAuth (@stmik-mi.ac.id), skips web form and logs in via lms_login_credentials (defaulting email to OAuth email!) ---
            mock.get(GOOGLE_USERINFO_URL).mock(
                return_value=httpx.Response(
                    200, json={"sub": "sub-bob", "email": "bob@stmik-mi.ac.id", "email_verified": True, "name": "Bob"}
                )
            )
            auth_b = client.get(
                "/authorize",
                params={
                    "client_id": "static-client",
                    "redirect_uri": "https://chatgpt.com/connector/oauth/bob",
                    "response_type": "code",
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                    "state": "st-b",
                },
                follow_redirects=False,
            )
            st_b = parse_qs(urlparse(auth_b.headers["location"]).query)["state"][0]
            cb_b = client.get("/oauth/google/callback", params={"code": "g-b", "state": st_b}, follow_redirects=False)
            assert cb_b.status_code == 303
            link_b = client.get(cb_b.headers["location"])
            lt_b, csrf_b = _extract_link_fields(link_b.text)
            skip_b = client.post(
                "/oauth/lms-link",
                data={"link_token": lt_b, "csrf_token": csrf_b, "action": "skip"},
                follow_redirects=False,
            )
            code_b = parse_qs(urlparse(skip_b.headers["location"]).query)["code"][0]
            tok_b = client.post(
                "/token",
                data={
                    "grant_type": "authorization_code",
                    "code": code_b,
                    "redirect_uri": "https://chatgpt.com/connector/oauth/bob",
                    "client_id": "static-client",
                    "client_secret": "static-secret",
                    "code_verifier": verifier,
                },
            ).json()["access_token"]

            # Bob is unauthenticated before logging in; .env LMS_EMAIL/LMS_PASSWORD are NEVER used!
            bob_pre = _call_mcp_tool(client, tok_b, "lms_auth_status")
            assert bob_pre["structuredContent"]["authenticated"] is False
            assert bob_pre["structuredContent"]["has_saved_credentials"] is False
            assert bob_pre["structuredContent"]["oauth_user"]["oauth_email"] == "bob@stmik-mi.ac.id"

            # Bob logs in using only password -> email defaults to his OAuth email (bob@stmik-mi.ac.id)
            bob_login = _call_mcp_tool(client, tok_b, "lms_login_credentials", {"password": "bob-pass"})
            assert bob_login["isError"] is False
            assert bob_login["structuredContent"]["authenticated"] is True
            assert bob_login["structuredContent"]["user"]["email"] == "bob@stmik-mi.ac.id"

            # Alice & Bob see strictly their OWN student identities and NIMs
            alice_status = _call_mcp_tool(client, tok_a, "lms_auth_status")
            bob_status = _call_mcp_tool(client, tok_b, "lms_auth_status")
            assert alice_status["structuredContent"]["mahasiswa"]["nim"] == "23110001"
            assert alice_status["structuredContent"]["oauth_user"]["lms_email"] == "alice@stmik-mi.ac.id"
            assert bob_status["structuredContent"]["mahasiswa"]["nim"] == "23110002"
            assert bob_status["structuredContent"]["oauth_user"]["lms_email"] == "bob@stmik-mi.ac.id"

            # Remote HTTP file security: block arbitrary server file_path, accept file_base64
            blocked_upload = _call_mcp_tool(
                client,
                tok_a,
                "lms_submit_assignment",
                {
                    "tugas_id": 1,
                    "kelas_id": 2,
                    "sesi_id": 3,
                    "jenis_tugas": "upload",
                    "file_path": "/etc/passwd",
                },
            )
            assert blocked_upload["isError"] is True

            assign_route = mock.post("https://lms.stmik-mi.ac.id/assignment_tugas").mock(
                return_value=httpx.Response(
                    200,
                    json={"component": "ModulAkademik/Lms/KelasMahasiswa", "props": {"flash": {"success": "Uploaded B64"}, "errors": {}}, "url": "/kelas/2", "version": "v1"},
                )
            )
            ok_b64 = _call_mcp_tool(
                client,
                tok_a,
                "lms_submit_assignment",
                {
                    "tugas_id": 1,
                    "kelas_id": 2,
                    "sesi_id": 3,
                    "jenis_tugas": "upload",
                    "file_base64": base64.b64encode(b"%PDF-1.4\nhello-alice").decode("ascii"),
                    "file_name": "tugas_alice.pdf",
                },
            )
            assert ok_b64["isError"] is False
            assert ok_b64["structuredContent"]["flash"]["success"] == "Uploaded B64"
            assert b"tugas_alice.pdf" in assign_route.calls[0].request.content

            # Remote HTTP file_url upload + SSRF guard
            ssrf_blocked = _call_mcp_tool(
                client,
                tok_a,
                "lms_submit_assignment",
                {
                    "tugas_id": 1,
                    "kelas_id": 2,
                    "sesi_id": 3,
                    "file_url": "https://127.0.0.1/secret.pdf",
                },
            )
            assert ssrf_blocked["isError"] is True

            mock.get("https://files.example.org/tugas_url.pdf").mock(
                return_value=httpx.Response(
                    200,
                    content=b"%PDF-1.4\nfrom-url",
                    headers={"Content-Type": "application/pdf"},
                )
            )
            ok_url = _call_mcp_tool(
                client,
                tok_a,
                "lms_submit_assignment",
                {
                    "tugas_id": 1,
                    "kelas_id": 2,
                    "sesi_id": 3,
                    "file_url": "https://files.example.org/tugas_url.pdf",
                },
            )
            assert ok_url["isError"] is False
            assert b"tugas_url.pdf" in assign_route.calls[1].request.content

            # Calling without file bytes in remote HTTP mode returns signed upload_url + api_upload_endpoint
            awaiting = _call_mcp_tool(
                client,
                tok_a,
                "lms_submit_assignment",
                {
                    "tugas_id": 1,
                    "kelas_id": 2,
                    "sesi_id": 3,
                },
            )
            assert awaiting["isError"] is False
            awaiting_data = awaiting["structuredContent"]
            assert awaiting_data["status"] == "awaiting_file"
            upload_path = awaiting_data["upload_url"].replace("https://lms-mcp.example.com", "")

            # Portal GET + POST with CSRF cookie
            portal_get = client.get(upload_path)
            assert portal_get.status_code == 200
            csrf_match = re.search(r'name="csrf"\s+value="([^"]+)"', portal_get.text)
            assert csrf_match is not None
            token_match = re.search(r'name="t"\s+value="([^"]+)"', portal_get.text)
            assert token_match is not None

            portal_post = client.post(
                "/assignment-upload",
                data={"t": token_match.group(1), "csrf": csrf_match.group(1)},
                files={"file_tugas": ("portal_tugas.pdf", b"%PDF-1.4\nportal", "application/pdf")},
            )
            assert portal_post.status_code == 200
            assert b"portal_tugas.pdf" in assign_route.calls[2].request.content

            # Direct authenticated multipart API upload (/api/assignments/upload)
            api_unauth = client.post(
                "/api/assignments/upload",
                data={"tugas_id": "1", "kelas_id": "2", "sesi_id": "3"},
                files={"file_tugas": ("api_tugas.pdf", b"%PDF-1.4\napi", "application/pdf")},
            )
            assert api_unauth.status_code == 401

            api_ok = client.post(
                "/api/assignments/upload",
                headers={"Authorization": f"Bearer {tok_a}"},
                data={"tugas_id": "1", "kelas_id": "2", "sesi_id": "3"},
                files={"file_tugas": ("api_tugas.pdf", b"%PDF-1.4\napi", "application/pdf")},
            )
            assert api_ok.status_code == 200
            assert api_ok.json()["ok"] is True
            assert b"api_tugas.pdf" in assign_route.calls[3].request.content

            # Per-user isolated Google Drive subfolder downloads (zero local disk write, no /downloads route)
            drive_folders: dict[str, str] = {}
            drive_files: dict[str, dict] = {}
            drive_pending: dict[str, dict] = {}
            drive_seq = 0

            def _mt_drive_list(request: httpx.Request) -> httpx.Response:
                q = request.url.params.get("q", "")
                if "mimeType = 'application/vnd.google-apps.folder'" in q:
                    for fname, fid in drive_folders.items():
                        if f"name = '{fname}'" in q:
                            return httpx.Response(200, json={"files": [{"id": fid, "name": fname}]})
                    return httpx.Response(200, json={"files": []})
                matches = [
                    f
                    for f in drive_files.values()
                    if f"'{f['parent']}' in parents" in q and f"name = '{f['name']}'" in q
                ]
                return httpx.Response(200, json={"files": matches[:1]})

            def _mt_drive_create_folder(request: httpx.Request) -> httpx.Response:
                body = json.loads(request.content.decode("utf-8"))
                fid = f"mt-folder-{len(drive_folders) + 1}"
                drive_folders[body["name"]] = fid
                return httpx.Response(200, json={"id": fid, "name": body["name"]})

            def _mt_drive_upload_init(request: httpx.Request) -> httpx.Response:
                nonlocal drive_seq
                drive_seq += 1
                sid = f"mt-up-{drive_seq}"
                meta = json.loads(request.content.decode("utf-8"))
                file_id = f"mt-file-{drive_seq}"
                drive_pending[sid] = {
                    "id": file_id,
                    "name": meta["name"],
                    "mimeType": meta["mimeType"],
                    "parent": meta["parents"][0],
                }
                return httpx.Response(
                    200,
                    headers={"Location": f"https://www.googleapis.com/upload/drive/v3/files?uploadType=resumable&upload_id={sid}"},
                )

            def _mt_drive_upload_put(request: httpx.Request) -> httpx.Response:
                sid = request.url.params["upload_id"]
                p = drive_pending.pop(sid)
                fid = p["id"]
                rec = {
                    "id": fid,
                    "name": p["name"],
                    "mimeType": p["mimeType"],
                    "parent": p["parent"],
                    "webViewLink": f"https://drive.google.com/file/d/{fid}/view",
                    "webContentLink": f"https://drive.google.com/uc?id={fid}&export=download",
                }
                drive_files[fid] = rec
                return httpx.Response(200, json=rec)

            def _mt_drive_perm(request: httpx.Request) -> httpx.Response:
                return httpx.Response(200, json={"id": "anyoneWithLink", "type": "anyone", "role": "reader"})

            mock.get("https://www.googleapis.com/drive/v3/files").mock(side_effect=_mt_drive_list)
            mock.post("https://www.googleapis.com/drive/v3/files").mock(side_effect=_mt_drive_create_folder)
            mock.post("https://www.googleapis.com/upload/drive/v3/files").mock(side_effect=_mt_drive_upload_init)
            mock.put("https://www.googleapis.com/upload/drive/v3/files").mock(side_effect=_mt_drive_upload_put)
            mock.post(path__regex=r"^/drive/v3/files/mt-file-\d+/permissions$").mock(
                side_effect=_mt_drive_perm
            )

            mock.get("https://lms.stmik-mi.ac.id/materi/10").mock(
                return_value=httpx.Response(
                    200,
                    headers={"Content-Type": "application/pdf"},
                    content=b"%PDF-1.4\nmateri-doc",
                )
            )
            dl_alice = _call_mcp_tool(client, tok_a, "lms_download_file", {"url_or_path": "/materi/10"})
            dl_alice_data = dl_alice["structuredContent"]
            assert dl_alice_data["storage"] == "google_drive"
            assert "saved_path" not in dl_alice_data
            assert "download_url" not in dl_alice_data
            assert dl_alice_data["drive_url"].startswith("https://drive.google.com/file/d/")

            dl_bob = _call_mcp_tool(client, tok_b, "lms_download_file", {"url_or_path": "/materi/10"})
            dl_bob_data = dl_bob["structuredContent"]
            assert dl_bob_data["storage"] == "google_drive"
            assert dl_alice_data["drive_folder_id"] != dl_bob_data["drive_folder_id"]
            assert dl_alice_data["drive_file_id"] != dl_bob_data["drive_file_id"]
            assert any(name.endswith("_alice@gmail.com") for name in drive_folders)
            assert any(name.endswith("_bob@stmik-mi.ac.id") for name in drive_folders)
            assert not (tmp_path / "downloads").exists()

            # Bob logging out with forget_credentials=True clears only Bob, leaving Alice untouched
            mock.post("https://lms.stmik-mi.ac.id/logout").mock(return_value=httpx.Response(204))
            mock.post("https://siakadmi.stmik-mi.ac.id/logout").mock(return_value=httpx.Response(204))
            bob_out = _call_mcp_tool(client, tok_b, "lms_logout", {"forget_credentials": True})
            assert bob_out["structuredContent"]["credentials_cleared"] is True

            bob_after = _call_mcp_tool(client, tok_b, "lms_auth_status")
            assert bob_after["structuredContent"]["authenticated"] is False
            assert bob_after["structuredContent"]["has_saved_credentials"] is False

            alice_still_ok = _call_mcp_tool(client, tok_a, "lms_auth_status")
            assert alice_still_ok["structuredContent"]["authenticated"] is True
            assert alice_still_ok["structuredContent"]["has_saved_credentials"] is True
