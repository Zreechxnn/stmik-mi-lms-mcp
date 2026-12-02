"""HTTP transport builders, Bearer middleware, OAuth 2.1 wiring, and signed download handler."""

from __future__ import annotations

import base64
import binascii
import hmac
import mimetypes
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any
from urllib.parse import parse_qsl, quote, unquote, urlencode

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
from starlette.responses import JSONResponse, Response
from starlette.routing import BaseRoute, Mount, Route, request_response
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from .client import LmsError
from .config import Settings, sanitize_upload_filename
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
    reset_active_request_origin,
    reset_active_toolkit_manager,
    resolve_http_download_secret_box,
    set_active_request_origin,
    set_active_toolkit_manager,
)


def _extract_validated_request_origin(scope: Scope, settings: Settings) -> str | None:
    """Derive a safe HTTP origin from Host only when it matches loopback or MCP_ALLOWED_HOSTS."""
    if settings.mcp_public_url:
        return settings.mcp_public_url
    host_header = ""
    forwarded_proto = ""
    for raw_name, raw_value in scope.get("headers") or ():
        lower = raw_name.lower()
        if lower == b"host":
            host_header = raw_value.decode("latin-1").strip()
        elif lower == b"x-forwarded-proto":
            forwarded_proto = raw_value.decode("latin-1").split(",", 1)[0].strip().lower()
    if not host_header or any(ch.isspace() for ch in host_header) or "/" in host_header:
        return None
    hostname = host_header.split(":", 1)[0].strip("[]").lower()
    is_loopback = hostname in {"localhost", "127.0.0.1", "::1"}
    allowed = {item.strip().lower() for item in settings.mcp_allowed_hosts if item.strip()}
    is_explicit_allowed = host_header.lower() in allowed or hostname in allowed
    if not (is_loopback or is_explicit_allowed):
        return None
    raw_scheme = (
        forwarded_proto
        if forwarded_proto in {"http", "https"}
        else str(scope.get("scheme") or "http").lower()
    )
    scheme = raw_scheme if raw_scheme in {"http", "https"} else "http"
    if not is_loopback and scheme != "https":
        scheme = "https"
    return f"{scheme}://{host_header}"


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
        origin_token = set_active_request_origin(
            _extract_validated_request_origin(scope, self.manager.settings)
        )
        try:
            await self.app(scope, receive, send)
        finally:
            reset_active_request_origin(origin_token)
            reset_active_toolkit_manager(token)


class BearerTokenAuthMiddleware:
    """Pure ASGI middleware enforcing static Bearer-token auth on HTTP MCP endpoints."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        expected_token: str,
        public_paths: tuple[str, ...] = ("/", "/health"),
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
        if (path in self._public_paths and method in {"GET", "HEAD"}) or (
            path.startswith("/downloads/") and method in {"GET", "HEAD", "OPTIONS"}
        ):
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


def _build_content_disposition(filename: str) -> str:
    """Build RFC 5987 Content-Disposition header with safe ASCII fallback and UTF-8 filename*."""
    ascii_name = (
        filename.encode("ascii", "ignore")
        .decode("ascii")
        .replace('"', "")
        .replace("\\", "")
        .strip()
        or "download.bin"
    )
    utf8_name = quote(filename, safe="")
    return f'attachment; filename="{ascii_name}"; filename*=UTF-8\'\'{utf8_name}'


def _download_cors_headers(request: Request, settings: Settings) -> dict[str, str]:
    allowed = settings.mcp_allowed_origins
    origin_hdr = request.headers.get("origin")
    allow_origin = "*"
    if allowed:
        allow_origin = origin_hdr if origin_hdr and origin_hdr in allowed else allowed[0]
    return {
        "Access-Control-Allow-Origin": allow_origin,
        "Access-Control-Allow-Methods": "GET, HEAD, OPTIONS",
        "Access-Control-Allow-Headers": "Content-Type",
        "Access-Control-Expose-Headers": "Content-Disposition, Content-Length",
    }


def _build_signed_download_handler(manager: ToolkitManager) -> Any:
    async def handle_download(request: Request) -> Response:
        cors_headers = _download_cors_headers(request, manager.settings)
        if request.method == "OPTIONS":
            return Response(status_code=204, headers={**cors_headers, "Cache-Control": "no-store"})

        if manager.secret_box is None:
            return JSONResponse({"error": "downloads_unavailable"}, status_code=404, headers=cors_headers)

        raw_token = str(request.path_params.get("download_token") or "")
        payload = manager.secret_box.verify_download_token(raw_token)
        if payload is None or payload.get("uid") is None:
            return JSONResponse(
                {"error": "invalid_or_expired_token"},
                status_code=403,
                headers={**cors_headers, "Cache-Control": "no-store"},
            )

        uid = int(payload["uid"])
        kind = str(payload.get("kind") or "get")
        portal = str(payload.get("portal") or "lms")
        rel = payload.get("rel")
        src = payload.get("src")
        sem = payload.get("sem")

        try:
            toolkit = await manager.get_toolkit_for_user_id(uid)
        except (PermissionError, RuntimeError):
            return JSONResponse(
                {"error": "user_not_found"},
                status_code=404,
                headers={**cors_headers, "Cache-Control": "no-store"},
            )

        raw_bytes: bytes | None = None
        filename: str = "download.bin"
        content_type: str = "application/octet-stream"

        if rel:
            try:
                safe_rel = sanitize_upload_filename(str(rel))
            except ValueError:
                return JSONResponse({"error": "invalid_filename"}, status_code=400, headers=cors_headers)
            user_root = toolkit.download_dir.resolve()
            candidate = (user_root / safe_rel).resolve()
            if candidate.is_relative_to(user_root) and candidate.is_file():
                raw_bytes = candidate.read_bytes()
                filename = candidate.name
                guessed, _ = mimetypes.guess_type(filename)
                if guessed:
                    content_type = guessed

        if raw_bytes is None:
            try:
                if manager.settings.mcp_stateless_http or manager.db is not None:
                    await toolkit.refresh_sessions()
                if kind == "dhs":
                    raw_bytes, fetched_name, content_type = await toolkit.siakad.fetch_dhs_bytes(
                        semesters=sem,
                        target_filename=str(rel) if rel else None,
                    )
                else:
                    if not src:
                        return JSONResponse({"error": "file_not_found"}, status_code=404, headers=cors_headers)
                    client = toolkit.siakad if portal == "siakad" else toolkit.client
                    raw_bytes, fetched_name, content_type = await client.fetch_download_bytes(
                        str(src),
                        fallback_filename=str(rel) if rel else None,
                    )
                filename = sanitize_upload_filename(str(rel or fetched_name))
            except (LmsError, ValueError) as exc:
                return JSONResponse(
                    {"error": "download_failed", "error_description": str(exc)},
                    status_code=502,
                    headers={**cors_headers, "Cache-Control": "no-store"},
                )

        media_type = content_type.split(";")[0].strip()
        if not media_type or media_type == "application/octet-stream":
            guessed_ct, _ = mimetypes.guess_type(filename)
            if guessed_ct:
                media_type = guessed_ct
        media_type = media_type or "application/octet-stream"

        headers = {
            **cors_headers,
            "Content-Disposition": _build_content_disposition(filename),
            "Content-Length": str(len(raw_bytes)),
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store",
        }
        return Response(
            content=b"" if request.method == "HEAD" else raw_bytes,
            media_type=media_type,
            headers=headers,
        )

    return handle_download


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
            "/downloads/{download_token}",
            endpoint=_build_signed_download_handler(manager),
            methods=["GET", "HEAD", "OPTIONS"],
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
    if manager.secret_box is None:
        manager.secret_box = resolve_http_download_secret_box(settings)

    if settings.oauth_enabled:
        assert resolved_db is not None
        return _build_oauth_http_app(app, settings, db=resolved_db, manager=manager)

    app.router.routes.append(
        Route(
            "/downloads/{download_token}",
            endpoint=_build_signed_download_handler(manager),
            methods=["GET", "HEAD", "OPTIONS"],
        )
    )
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
    wrapped_app: ASGIApp = ToolkitManagerMiddleware(app, manager)
    if settings.mcp_auth_token:
        return BearerTokenAuthMiddleware(wrapped_app, expected_token=settings.mcp_auth_token)
    return wrapped_app
