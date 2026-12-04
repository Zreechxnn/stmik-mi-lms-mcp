"""HTTP transport builders, Bearer middleware, and OAuth 2.1 wiring."""

from __future__ import annotations

import base64
import binascii
import hmac
import html
import secrets
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any
from urllib.parse import parse_qsl, unquote, urlencode

from mcp.server.auth.handlers.metadata import MetadataHandler, ProtectedResourceMetadataHandler
from mcp.server.auth.middleware.auth_context import AuthContextMiddleware, auth_context_var
from mcp.server.auth.middleware.bearer_auth import (
    AuthenticatedUser,
    BearerAuthBackend,
    RequireAuthMiddleware,
)
from mcp.server.auth.provider import AccessToken
from mcp.server.auth.routes import (
    REGISTRATION_PATH,
    build_metadata,
    build_resource_metadata_url,
    cors_middleware,
    create_auth_routes,
    create_protected_resource_routes,
)
from mcp.server.auth.settings import AuthSettings, ClientRegistrationOptions, RevocationOptions
from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import (
    DEFAULT_MAX_REQUEST_BODY_SIZE,
    RequestBodyLimitMiddleware,
    TransportSecuritySettings,
)
from mcp.shared.auth import ProtectedResourceMetadata
from mcp.shared.inbound import MCP_PROTOCOL_VERSION_HEADER
from pydantic import AnyHttpUrl
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.middleware.authentication import AuthenticationMiddleware
from starlette.middleware.cors import CORSMiddleware
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, Response
from starlette.routing import BaseRoute, Mount, Route, request_response
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from .client import LmsError
from .config import ALLOWED_ASSIGNMENT_EXTENSIONS, DEFAULT_MAX_ASSIGNMENT_BYTES, Settings
from .crypto import SecretBox
from .db import AppDatabase, PostgresDatabase
from .oauth_provider import (
    DEFAULT_OAUTH_SCOPES,
    GOOGLE_CALLBACK_PATH,
    LMS_LINK_PATH,
    DualTokenVerifier,
    GoogleProxyOAuthProvider,
    StatelessRegistrationHandler,
)
from .toolkit import (
    ToolkitManager,
    reset_active_toolkit_manager,
    set_active_toolkit_manager,
)


class ToolkitManagerMiddleware:
    """Pure ASGI middleware binding a ToolkitManager instance to each HTTP request."""

    def __init__(self, app: ASGIApp, manager: ToolkitManager) -> None:
        self.app = app
        self.manager = manager

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") not in {"http", "websocket"}:
            await self.app(scope, receive, send)
            return
        token = set_active_toolkit_manager(self.manager)
        try:
            await self.app(scope, receive, send)
        finally:
            reset_active_toolkit_manager(token)


class BearerTokenAuthMiddleware:
    """Pure ASGI middleware enforcing static Bearer-token auth on HTTP MCP endpoints."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        expected_token: str,
        public_paths: tuple[str, ...] = ("/", "/health", "/assignment-upload"),
    ) -> None:
        if not expected_token:
            raise ValueError("expected_token must be a non-empty string.")
        self.app = app
        self._expected_bytes = expected_token.encode("utf-8")
        self._public_paths = frozenset(public_paths)

    def _is_authorized(self, scope: Scope) -> bool:
        auth_value: str | None = None
        for raw_name, raw_value in scope.get("headers") or ():
            if raw_name.lower() == b"authorization":
                auth_value = raw_value.decode("latin-1")
                break

        if not auth_value:
            return False

        scheme, sep, token = auth_value.partition(" ")
        if not sep or scheme.lower() != "bearer":
            return False

        candidate = token.strip()
        if not candidate:
            return False

        return hmac.compare_digest(candidate.encode("utf-8"), self._expected_bytes)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path") or ""
        method = (scope.get("method") or "").upper()
        if path in self._public_paths and method in {"GET", "HEAD"}:
            await self.app(scope, receive, send)
            return

        if not self._is_authorized(scope):
            response = JSONResponse(
                {
                    "error": "unauthorized",
                    "error_description": "Valid Bearer token required.",
                },
                status_code=401,
                headers={
                    "WWW-Authenticate": "Bearer",
                    "Cache-Control": "no-store",
                },
            )
            await response(scope, receive, send)
            return

        auth_user = AuthenticatedUser(
            AccessToken(
                token="static-bearer",
                client_id="static-bearer",
                scopes=list(DEFAULT_OAUTH_SCOPES),
                subject="static-bearer",
            )
        )
        auth_token = auth_context_var.set(auth_user)
        try:
            await self.app(scope, receive, send)
        finally:
            auth_context_var.reset(auth_token)


class TokenEndpointBasicCompatMiddleware:
    """Ensure RFC 6749 Authorization: Basic credentials interoperate with mcp's /token & /revoke."""

    def __init__(self, app: ASGIApp, *, static_client_id: str | None = None) -> None:
        self.app = app
        self.static_client_id = static_client_id

    @staticmethod
    def _decode_basic_header(headers: list[tuple[bytes, bytes]]) -> tuple[str, str] | None:
        auth_value: str | None = None
        for name, value in headers:
            if name.lower() == b"authorization":
                auth_value = value.decode("latin-1")
                break
        if not auth_value or not auth_value.startswith("Basic "):
            return None
        try:
            raw = base64.b64decode(auth_value[6:]).decode("utf-8")
        except (ValueError, UnicodeDecodeError, binascii.Error):
            return None
        if ":" not in raw:
            return None
        client_id, client_secret = raw.split(":", 1)
        return unquote(client_id), unquote(client_secret)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path") or ""
        method = (scope.get("method") or "").upper()
        if method != "POST" or path not in {"/token", "/revoke"}:
            await self.app(scope, receive, send)
            return

        headers = list(scope.get("headers") or ())
        basic_creds = self._decode_basic_header(headers)
        if basic_creds is None:
            await self.app(scope, receive, send)
            return

        content_type = ""
        for name, value in headers:
            if name.lower() == b"content-type":
                content_type = value.decode("latin-1").lower()
                break
        if "application/x-www-form-urlencoded" not in content_type:
            await self.app(scope, receive, send)
            return

        chunks: list[bytes] = []
        total_bytes = 0
        while True:
            message = await receive()
            if message["type"] == "http.request":
                chunk = message.get("body", b"")
                total_bytes += len(chunk)
                if total_bytes > DEFAULT_MAX_REQUEST_BODY_SIZE:
                    resp = JSONResponse(
                        {"error": "invalid_request", "error_description": "Request body too large."},
                        status_code=413,
                    )
                    await resp(scope, receive, send)
                    return
                chunks.append(chunk)
                if not message.get("more_body", False):
                    break
            elif message["type"] == "http.disconnect":
                break

        raw_body = b"".join(chunks)
        pairs = parse_qsl(raw_body.decode("utf-8", errors="replace"), keep_blank_values=True)
        basic_id, basic_secret = basic_creds
        keys = {k for k, _ in pairs}

        if "client_id" not in keys:
            pairs.append(("client_id", basic_id))

        effective_id = next((v for k, v in pairs if k == "client_id"), basic_id)
        existing_secret = next((v for k, v in pairs if k == "client_secret"), None)
        if existing_secret is not None and not hmac.compare_digest(existing_secret, basic_secret):
            resp = JSONResponse(
                {
                    "error": "invalid_client",
                    "error_description": "Conflicting client_secret in Basic header and form body.",
                },
                status_code=401,
                headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
            )
            await resp(scope, receive, send)
            return
        if existing_secret is None and (
            basic_secret
            or (self.static_client_id and hmac.compare_digest(effective_id, self.static_client_id))
            or path == "/revoke"
        ):
            pairs.append(("client_secret", basic_secret))

        new_body = urlencode(pairs).encode("utf-8")
        new_headers = [
            (k, str(len(new_body)).encode("ascii") if k.lower() == b"content-length" else v)
            for k, v in headers
        ]
        new_scope = {**scope, "headers": new_headers}

        sent_body = False

        async def replay_receive() -> Message:
            nonlocal sent_body
            if not sent_body:
                sent_body = True
                return {"type": "http.request", "body": new_body, "more_body": False}
            return {"type": "http.disconnect"}

        await self.app(new_scope, replay_receive, send)


def build_transport_security(settings: Settings) -> TransportSecuritySettings | None:
    """Construct DNS rebinding protection settings when explicit hosts/origins are configured."""
    if not settings.mcp_allowed_hosts and not settings.mcp_allowed_origins:
        return None
    return TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=settings.mcp_allowed_hosts,
        allowed_origins=settings.mcp_allowed_origins,
    )


def _wrap_cors_mcp(app: ASGIApp, settings: Settings) -> ASGIApp:
    origins = settings.mcp_allowed_origins or ["*"]
    return CORSMiddleware(
        app=app,
        allow_origins=origins,
        allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
        allow_headers=[
            "Authorization",
            "Content-Type",
            "Accept",
            "Mcp-Session-Id",
            MCP_PROTOCOL_VERSION_HEADER,
            "Last-Event-ID",
        ],
        expose_headers=["WWW-Authenticate", "Mcp-Session-Id"],
    )


ASSIGNMENT_UPLOAD_PORTAL_PATH = "/assignment-upload"
ASSIGNMENT_UPLOAD_API_PATH = "/api/assignments/upload"
_UPLOAD_CSRF_COOKIE = "stmik_upload_csrf"


async def _read_upload_form_file(upload_file: Any, *, max_bytes: int) -> tuple[str, bytes]:
    if upload_file is None or not hasattr(upload_file, "read"):
        raise ValueError("Field 'file_tugas' (file) wajib disertakan.")
    filename = str(getattr(upload_file, "filename", "") or "").strip() or "assignment.pdf"
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = await upload_file.read(64 * 1024)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            limit_mb = max_bytes / (1024 * 1024)
            raise ValueError(f"File '{filename}' melebihi batas unggah {limit_mb:.1f} MB.")
        chunks.append(chunk)
    raw = b"".join(chunks)
    if not raw:
        raise ValueError(f"File '{filename}' kosong.")
    return filename, raw


def _render_assignment_upload_html(
    *,
    token: str = "",
    csrf_token: str = "",
    tugas_id: int | None = None,
    kelas_id: int | None = None,
    sesi_id: int | None = None,
    error_message: str | None = None,
    success_message: str | None = None,
) -> str:
    allowed_str = ", ".join(sorted(ALLOWED_ASSIGNMENT_EXTENSIONS))
    status_block = ""
    if error_message:
        status_block = (
            f'<div class="alert alert-error" role="alert">{html.escape(error_message)}</div>'
        )
    elif success_message:
        status_block = (
            f'<div class="alert alert-success" role="status">{html.escape(success_message)}</div>'
        )

    form_block = ""
    if not success_message and token and tugas_id and kelas_id and sesi_id:
        form_block = f"""
        <div class="meta">
          <span>Kelas ID: <strong>{kelas_id}</strong></span>
          <span>Sesi ID: <strong>{sesi_id}</strong></span>
          <span>Tugas ID: <strong>{tugas_id}</strong></span>
        </div>
        <form method="post" action="{ASSIGNMENT_UPLOAD_PORTAL_PATH}" enctype="multipart/form-data">
          <input type="hidden" name="t" value="{html.escape(token)}" />
          <input type="hidden" name="csrf" value="{html.escape(csrf_token)}" />
          <label class="dropzone" for="file_tugas">
            <span class="dz-title">Pilih atau letakkan file tugas di sini</span>
            <span class="dz-sub">Format: {html.escape(allowed_str)} &bull; Maks 3 MB</span>
            <input id="file_tugas" name="file_tugas" type="file" accept="{html.escape(allowed_str)}" required />
          </label>
          <button type="submit" class="btn">Upload Langsung ke LMS</button>
        </form>
        """

    return f"""<!DOCTYPE html>
<html lang="id">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Upload Tugas LMS &mdash; STMIK-MI</title>
  <style>
    :root {{ color-scheme: light dark; --bg: #f8fafc; --card: #ffffff; --fg: #0f172a; --muted: #475569; --border: #cbd5e1; --accent: #0f766e; --accent-hover: #115e59; }}
    @media (prefers-color-scheme: dark) {{
      :root {{ --bg: #0f172a; --card: #1e293b; --fg: #f8fafc; --muted: #94a3b8; --border: #334155; --accent: #14b8a6; --accent-hover: #0d9488; }}
    }}
    * {{ box-sizing: border-box; }}
    body {{ margin: 0; font-family: system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--fg); min-height: 100vh; display: grid; place-items: center; padding: 16px; }}
    .card {{ width: 100%; max-width: 460px; background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 24px; }}
    h1 {{ margin: 0 0 8px; font-size: 1.25rem; }}
    p.lead {{ margin: 0 0 16px; color: var(--muted); font-size: 0.92rem; }}
    .meta {{ display: flex; flex-wrap: wrap; gap: 10px; font-size: 0.85rem; color: var(--muted); margin-bottom: 16px; }}
    .meta span {{ background: rgba(148,163,184,0.14); padding: 4px 8px; border-radius: 6px; }}
    .dropzone {{ display: flex; flex-direction: column; gap: 8px; border: 2px dashed var(--border); border-radius: 10px; padding: 20px; text-align: center; cursor: pointer; margin-bottom: 16px; }}
    .dropzone:focus-within {{ border-color: var(--accent); }}
    .dz-title {{ font-weight: 600; font-size: 0.95rem; }}
    .dz-sub {{ font-size: 0.82rem; color: var(--muted); }}
    input[type="file"] {{ margin-top: 6px; font-size: 0.88rem; }}
    .btn {{ width: 100%; padding: 11px 16px; border: 0; border-radius: 8px; background: var(--accent); color: #ffffff; font-weight: 600; font-size: 0.95rem; cursor: pointer; }}
    .btn:hover {{ background: var(--accent-hover); }}
    .alert {{ padding: 12px 14px; border-radius: 8px; margin-bottom: 16px; font-size: 0.9rem; }}
    .alert-error {{ background: #fef2f2; color: #991b1b; border: 1px solid #fecaca; }}
    .alert-success {{ background: #f0fdf4; color: #166534; border: 1px solid #bbf7d0; }}
  </style>
</head>
<body>
  <main class="card">
    <h1>Upload Tugas ke LMS</h1>
    <p class="lead">File yang kamu pilih akan langsung dikirim ke STMIK-MI LMS.</p>
    {status_block}
    {form_block}
  </main>
</body>
</html>"""


def _build_assignment_upload_handlers(
    settings: Settings,
    manager: ToolkitManager,
) -> tuple[Any, Any, Any]:
    def _verify_token(raw_token: str) -> dict[str, Any] | None:
        secret = settings.effective_encryption_secret
        if not secret or len(secret.strip()) < 16 or not raw_token:
            return None
        return SecretBox(secret).verify_upload_token(raw_token)

    async def handle_api_assignment_upload(request: Request) -> Response:
        try:
            form = await request.form()
            tugas_id = int(str(form.get("tugas_id") or "0"))
            kelas_id = int(str(form.get("kelas_id") or "0"))
            sesi_id = int(str(form.get("sesi_id") or "0"))
            if tugas_id <= 0 or kelas_id <= 0 or sesi_id <= 0:
                return JSONResponse(
                    {"error": "tugas_id, kelas_id, and sesi_id must be positive integers."},
                    status_code=400,
                )
            filename, raw_bytes = await _read_upload_form_file(
                form.get("file_tugas"),
                max_bytes=DEFAULT_MAX_ASSIGNMENT_BYTES,
            )
            toolkit = await manager.get_current_toolkit()
            result = await toolkit.submit_assignment(
                tugas_id=tugas_id,
                kelas_id=kelas_id,
                sesi_id=sesi_id,
                jenis_tugas="upload",
                file_bytes=raw_bytes,
                file_name=filename,
            )
            return JSONResponse({"ok": True, "filename": filename, "result": result})
        except (ValueError, LmsError) as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)

    async def handle_portal_get(request: Request) -> Response:
        raw_token = str(request.query_params.get("t") or "").strip()
        payload = _verify_token(raw_token)
        if payload is None:
            return HTMLResponse(
                _render_assignment_upload_html(
                    error_message="Tautan upload tidak valid atau sudah kedaluwarsa. Minta AI agent membuat tautan baru."
                ),
                status_code=400,
            )
        csrf_token = secrets.token_urlsafe(24)
        resp = HTMLResponse(
            _render_assignment_upload_html(
                token=raw_token,
                csrf_token=csrf_token,
                tugas_id=int(payload["tugas_id"]),
                kelas_id=int(payload["kelas_id"]),
                sesi_id=int(payload["sesi_id"]),
            )
        )
        resp.set_cookie(
            _UPLOAD_CSRF_COOKIE,
            csrf_token,
            httponly=True,
            samesite="lax",
            secure=request.url.scheme == "https",
            path=ASSIGNMENT_UPLOAD_PORTAL_PATH,
            max_age=900,
        )
        return resp

    async def handle_portal_post(request: Request) -> Response:
        form = await request.form()
        raw_token = str(form.get("t") or "").strip()
        payload = _verify_token(raw_token)
        if payload is None:
            return HTMLResponse(
                _render_assignment_upload_html(
                    error_message="Tautan upload tidak valid atau sudah kedaluwarsa. Minta AI agent membuat tautan baru."
                ),
                status_code=400,
            )

        tugas_id = int(payload["tugas_id"])
        kelas_id = int(payload["kelas_id"])
        sesi_id = int(payload["sesi_id"])
        user_id = int(payload.get("user_id") or 0)
        csrf_form = str(form.get("csrf") or "")
        csrf_cookie = str(request.cookies.get(_UPLOAD_CSRF_COOKIE) or "")
        if not csrf_form or not csrf_cookie or not hmac.compare_digest(csrf_form, csrf_cookie):
            return HTMLResponse(
                _render_assignment_upload_html(
                    token=raw_token,
                    csrf_token=csrf_cookie or secrets.token_urlsafe(24),
                    tugas_id=tugas_id,
                    kelas_id=kelas_id,
                    sesi_id=sesi_id,
                    error_message="Verifikasi CSRF gagal. Muat ulang halaman lalu coba lagi.",
                ),
                status_code=403,
            )

        try:
            filename, raw_bytes = await _read_upload_form_file(
                form.get("file_tugas"),
                max_bytes=DEFAULT_MAX_ASSIGNMENT_BYTES,
            )
            toolkit = await manager.get_toolkit_for_user_id(user_id, remote_http_mode=True)
            result = await toolkit.submit_assignment(
                tugas_id=tugas_id,
                kelas_id=kelas_id,
                sesi_id=sesi_id,
                jenis_tugas="upload",
                file_bytes=raw_bytes,
                file_name=filename,
            )
            flash = result.get("flash") if isinstance(result, dict) else {}
            flash_msg = (
                flash.get("success") if isinstance(flash, dict) else None
            ) or f"File '{filename}' berhasil diupload ke LMS."
            resp = HTMLResponse(
                _render_assignment_upload_html(success_message=str(flash_msg))
            )
            resp.delete_cookie(_UPLOAD_CSRF_COOKIE, path=ASSIGNMENT_UPLOAD_PORTAL_PATH)
            return resp
        except (ValueError, LmsError, PermissionError) as exc:
            return HTMLResponse(
                _render_assignment_upload_html(
                    token=raw_token,
                    csrf_token=csrf_form,
                    tugas_id=tugas_id,
                    kelas_id=kelas_id,
                    sesi_id=sesi_id,
                    error_message=str(exc),
                ),
                status_code=400,
            )

    return handle_api_assignment_upload, handle_portal_get, handle_portal_post


def _protect_transport_routes(
    routes: list[BaseRoute],
    settings: Settings,
    resource_metadata_url: AnyHttpUrl,
) -> list[BaseRoute]:
    protected_paths = (
        {settings.mcp_path}
        if settings.mcp_transport == "streamable-http"
        else {settings.mcp_path, "/messages"}
    )
    wrapped: list[BaseRoute] = []
    for route in routes:
        route_path = getattr(route, "path", None)
        if isinstance(route, Route) and route_path in protected_paths:
            methods = sorted({*(route.methods or ()), "OPTIONS"}) if route.methods else None
            wrapped.append(
                Route(
                    route.path,
                    endpoint=_wrap_cors_mcp(
                        RequireAuthMiddleware(route.app, [], resource_metadata_url),
                        settings,
                    ),
                    methods=methods,
                    name=route.name,
                )
            )
        elif isinstance(route, Mount) and route_path in protected_paths:
            wrapped.append(
                Mount(
                    route.path,
                    app=_wrap_cors_mcp(
                        RequireAuthMiddleware(route.app, [], resource_metadata_url),
                        settings,
                    ),
                    name=route.name,
                )
            )
        else:
            wrapped.append(route)
    return wrapped


def _build_oauth_http_app(
    inner_app: Starlette,
    settings: Settings,
    *,
    db: AppDatabase,
    manager: ToolkitManager,
) -> ASGIApp:
    provider = GoogleProxyOAuthProvider(settings, db=db)
    verifier = DualTokenVerifier(provider, settings)
    reg_options = ClientRegistrationOptions(
        enabled=settings.mcp_oauth_dcr_enabled,
        valid_scopes=None,
        default_scopes=list(DEFAULT_OAUTH_SCOPES),
    )
    rev_options = RevocationOptions(enabled=True)
    auth_settings = AuthSettings(
        issuer_url=provider.public_url,  # type: ignore[arg-type]
        resource_server_url=provider.resource_server_url,  # type: ignore[arg-type]
        validate_token_resource=True,
        client_registration_options=reg_options,
        revocation_options=rev_options,
    )
    issuer_url = auth_settings.issuer_url
    resource_server_url = auth_settings.resource_server_url
    assert resource_server_url is not None
    resource_metadata_url = build_resource_metadata_url(resource_server_url)

    as_metadata = build_metadata(
        issuer_url=issuer_url,
        service_documentation_url=None,
        client_registration_options=reg_options,
        revocation_options=rev_options,
    ).model_copy(
        update={
            "scopes_supported": list(DEFAULT_OAUTH_SCOPES),
            "token_endpoint_auth_methods_supported": [
                "client_secret_post",
                "client_secret_basic",
                "none",
            ],
            "revocation_endpoint_auth_methods_supported": (
                ["client_secret_post", "client_secret_basic", "none"]
                if rev_options.enabled
                else None
            ),
        }
    )
    as_metadata_endpoint = cors_middleware(
        MetadataHandler(as_metadata).handle,
        ["GET", "OPTIONS"],
    )
    as_metadata_paths: list[str] = [
        "/.well-known/oauth-authorization-server",
        "/.well-known/openid-configuration",
    ]
    if settings.mcp_path != "/":
        as_metadata_paths.extend(
            [
                f"/.well-known/oauth-authorization-server{settings.mcp_path}",
                f"/.well-known/openid-configuration{settings.mcp_path}",
            ]
        )

    auth_routes = create_auth_routes(
        provider=provider,
        issuer_url=issuer_url,
        client_registration_options=reg_options,
        revocation_options=rev_options,
    )
    auth_routes = [
        route
        for route in auth_routes
        if getattr(route, "path", None) != "/.well-known/oauth-authorization-server"
    ]
    for meta_path in as_metadata_paths:
        auth_routes.append(
            Route(
                meta_path,
                endpoint=as_metadata_endpoint,
                methods=["GET", "OPTIONS"],
            )
        )
    if settings.mcp_oauth_dcr_enabled:
        stateless_register = StatelessRegistrationHandler(provider, reg_options)
        limited_register = RequestBodyLimitMiddleware(
            request_response(stateless_register.handle),
            DEFAULT_MAX_REQUEST_BODY_SIZE,
        )
        register_route = Route(
            REGISTRATION_PATH,
            endpoint=CORSMiddleware(
                app=limited_register,
                allow_origins="*",
                allow_methods=["POST", "OPTIONS"],
                allow_headers=[MCP_PROTOCOL_VERSION_HEADER],
            ),
            methods=["POST", "OPTIONS"],
        )
        auth_routes = [
            register_route if getattr(route, "path", None) == REGISTRATION_PATH else route
            for route in auth_routes
        ]

    protected_resource_routes = create_protected_resource_routes(
        resource_url=resource_server_url,
        authorization_servers=[issuer_url],
        scopes_supported=list(DEFAULT_OAUTH_SCOPES),
        resource_name="STMIK-MI LMS & SIAKAD MCP",
    )

    root_metadata_handler = ProtectedResourceMetadataHandler(
        ProtectedResourceMetadata(
            resource=resource_server_url,
            authorization_servers=[issuer_url],
            scopes_supported=list(DEFAULT_OAUTH_SCOPES),
            resource_name="STMIK-MI LMS & SIAKAD MCP",
        )
    )
    handle_api_upload, handle_portal_get, handle_portal_post = _build_assignment_upload_handlers(
        settings, manager
    )
    extra_routes: list[BaseRoute] = [
        Route(
            "/.well-known/oauth-protected-resource",
            endpoint=cors_middleware(root_metadata_handler.handle, ["GET", "OPTIONS"]),
            methods=["GET", "OPTIONS"],
        ),
        Route(
            GOOGLE_CALLBACK_PATH,
            endpoint=provider.handle_google_callback,
            methods=["GET"],
        ),
        Route(
            LMS_LINK_PATH,
            endpoint=provider.handle_lms_link_get,
            methods=["GET"],
        ),
        Route(
            LMS_LINK_PATH,
            endpoint=provider.handle_lms_link_post,
            methods=["POST"],
        ),
        Route(
            ASSIGNMENT_UPLOAD_PORTAL_PATH,
            endpoint=handle_portal_get,
            methods=["GET"],
        ),
        Route(
            ASSIGNMENT_UPLOAD_PORTAL_PATH,
            endpoint=handle_portal_post,
            methods=["POST"],
        ),
        Route(
            ASSIGNMENT_UPLOAD_API_PATH,
            endpoint=_wrap_cors_mcp(
                RequireAuthMiddleware(
                    request_response(handle_api_upload),
                    [],
                    resource_metadata_url,
                ),
                settings,
            ),
            methods=["POST", "OPTIONS"],
        ),
    ]

    transport_routes = _protect_transport_routes(
        list(inner_app.router.routes),
        settings,
        resource_metadata_url,
    )

    @asynccontextmanager
    async def _lifespan(app_instance: Starlette) -> AsyncIterator[None]:
        await db.ensure_schema()
        await manager.sync_app_settings(force=True)
        async with inner_app.router.lifespan_context(app_instance):
            try:
                yield
            finally:
                await manager.aclose()
                await db.close()

    oauth_app = Starlette(
        debug=inner_app.debug,
        routes=[*auth_routes, *protected_resource_routes, *extra_routes, *transport_routes],
        middleware=[
            Middleware(
                TokenEndpointBasicCompatMiddleware,
                static_client_id=settings.mcp_oauth_client_id,
            ),
            Middleware(
                AuthenticationMiddleware,
                backend=BearerAuthBackend(verifier, resource_server_url=resource_server_url),
            ),
            Middleware(AuthContextMiddleware),
        ],
        lifespan=_lifespan,
    )
    return ToolkitManagerMiddleware(oauth_app, manager)


def build_http_app(
    mcp_server: MCPServer[Any],
    settings: Settings,
    *,
    db: AppDatabase | None = None,
    toolkit_manager: ToolkitManager | None = None,
) -> ASGIApp:
    """Create the configured HTTP ASGI app with Google OAuth 2.1 proxy or Bearer auth."""
    settings.validate_http_security(require_database_for_oauth=(db is None))
    transport_security = build_transport_security(settings)

    if settings.mcp_transport == "streamable-http":
        app: Starlette = mcp_server.streamable_http_app(
            streamable_http_path=settings.mcp_path,
            stateless_http=settings.mcp_stateless_http,
            transport_security=transport_security,
            host=settings.mcp_host,
        )
    elif settings.mcp_transport == "sse":
        app = mcp_server.sse_app(
            sse_path=settings.mcp_path,
            transport_security=transport_security,
            host=settings.mcp_host,
        )
    else:
        raise ValueError(f"Unsupported HTTP transport: {settings.mcp_transport!r}")

    resolved_db: AppDatabase | None = db
    if resolved_db is None and (settings.oauth_enabled or settings.database_url):
        resolved_db = PostgresDatabase(settings)

    manager = toolkit_manager or ToolkitManager(settings, db=resolved_db)

    if settings.oauth_enabled:
        assert resolved_db is not None
        return _build_oauth_http_app(app, settings, db=resolved_db, manager=manager)

    base_lifespan = app.router.lifespan_context

    @asynccontextmanager
    async def _non_oauth_lifespan(app_instance: Starlette) -> AsyncIterator[None]:
        if resolved_db is not None:
            await resolved_db.ensure_schema()
            await manager.sync_app_settings(force=True)
        async with base_lifespan(app_instance):
            try:
                yield
            finally:
                await manager.aclose()
                if resolved_db is not None:
                    await resolved_db.close()

    app.router.lifespan_context = _non_oauth_lifespan
    handle_api_upload, handle_portal_get, handle_portal_post = _build_assignment_upload_handlers(
        settings, manager
    )
    app.router.routes.extend(
        [
            Route(ASSIGNMENT_UPLOAD_PORTAL_PATH, endpoint=handle_portal_get, methods=["GET"]),
            Route(ASSIGNMENT_UPLOAD_PORTAL_PATH, endpoint=handle_portal_post, methods=["POST"]),
            Route(ASSIGNMENT_UPLOAD_API_PATH, endpoint=handle_api_upload, methods=["POST"]),
        ]
    )
    wrapped_app: ASGIApp = ToolkitManagerMiddleware(app, manager)
    if settings.mcp_auth_token:
        return BearerTokenAuthMiddleware(wrapped_app, expected_token=settings.mcp_auth_token)
    return wrapped_app
