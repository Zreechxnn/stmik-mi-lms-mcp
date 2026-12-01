"""HTTP transport builders, Bearer middleware, and OAuth 2.1 wiring for remote MCP deployment."""

from __future__ import annotations

import base64
import binascii
import hmac
from typing import Any
from urllib.parse import parse_qsl, unquote, urlencode, urlparse

from mcp.server.auth.handlers.metadata import ProtectedResourceMetadataHandler
from mcp.server.auth.middleware.auth_context import AuthContextMiddleware
from mcp.server.auth.middleware.bearer_auth import BearerAuthBackend, RequireAuthMiddleware
from mcp.server.auth.routes import (
    REGISTRATION_PATH,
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
from starlette.responses import JSONResponse
from starlette.routing import BaseRoute, Mount, Route, request_response
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from .config import Settings
from .oauth_provider import (
    DEFAULT_OAUTH_SCOPES,
    GOOGLE_CALLBACK_PATH,
    DualTokenVerifier,
    GoogleProxyOAuthProvider,
    StatelessRegistrationHandler,
)


class BearerTokenAuthMiddleware:
    """Pure ASGI middleware enforcing static Bearer-token auth on HTTP MCP endpoints.

    Uses pure ASGI rather than Starlette's BaseHTTPMiddleware so Streamable HTTP and
    SSE responses stream without buffering.
    """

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

        await self.app(scope, receive, send)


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
        if (
            self.static_client_id
            and hmac.compare_digest(effective_id, self.static_client_id)
        ):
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
            if existing_secret is None:
                pairs.append(("client_secret", basic_secret))
        elif path == "/revoke" and "client_secret" not in keys:
            pairs.append(("client_secret", ""))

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
            wrapped.append(
                Route(
                    route.path,
                    endpoint=RequireAuthMiddleware(route.app, [], resource_metadata_url),
                    methods=list(route.methods) if route.methods else None,
                    name=route.name,
                )
            )
        elif isinstance(route, Mount) and route_path in protected_paths:
            wrapped.append(
                Mount(
                    route.path,
                    app=RequireAuthMiddleware(route.app, [], resource_metadata_url),
                    name=route.name,
                )
            )
        else:
            wrapped.append(route)
    return wrapped


def _build_oauth_http_app(inner_app: Starlette, settings: Settings) -> ASGIApp:
    provider = GoogleProxyOAuthProvider(settings)
    verifier = DualTokenVerifier(provider, settings)
    reg_options = ClientRegistrationOptions(
        enabled=settings.mcp_oauth_dcr_enabled,
        valid_scopes=list(DEFAULT_OAUTH_SCOPES),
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

    auth_routes = create_auth_routes(
        provider=provider,
        issuer_url=issuer_url,
        client_registration_options=reg_options,
        revocation_options=rev_options,
    )
    if settings.mcp_oauth_dcr_enabled:
        stateless_register = StatelessRegistrationHandler(provider, reg_options)
        limited_register = RequestBodyLimitMiddleware(
            request_response(stateless_register.handle),
            DEFAULT_MAX_REQUEST_BODY_SIZE,
        )
        # Replace SDK RegistrationHandler so registered client_id/secret stay stateless across lambdas.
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
        resource_name="STMIK-MI LMS MCP",
    )

    root_metadata_handler = ProtectedResourceMetadataHandler(
        ProtectedResourceMetadata(
            resource=resource_server_url,
            authorization_servers=[issuer_url],
            scopes_supported=list(DEFAULT_OAUTH_SCOPES),
            resource_name="STMIK-MI LMS MCP",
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
    ]

    transport_routes = _protect_transport_routes(
        list(inner_app.router.routes),
        settings,
        resource_metadata_url,
    )

    return Starlette(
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
        lifespan=inner_app.router.lifespan_context,
    )


def build_http_app(mcp_server: MCPServer[Any], settings: Settings) -> ASGIApp:
    """Create the configured HTTP ASGI app with Google OAuth 2.1 proxy or Bearer auth."""
    settings.validate_http_security()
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

    if settings.oauth_enabled:
        return _build_oauth_http_app(app, settings)

    if settings.mcp_auth_token:
        return BearerTokenAuthMiddleware(app, expected_token=settings.mcp_auth_token)
    return app
