"""HTTP transport builders and Bearer-token ASGI middleware for remote MCP deployment."""

from __future__ import annotations

import hmac
from typing import Any

from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

from .config import Settings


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


def build_transport_security(settings: Settings) -> TransportSecuritySettings | None:
    """Construct DNS rebinding protection settings when explicit hosts/origins are configured."""
    if not settings.mcp_allowed_hosts and not settings.mcp_allowed_origins:
        return None
    return TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=settings.mcp_allowed_hosts,
        allowed_origins=settings.mcp_allowed_origins,
    )


def build_http_app(mcp_server: MCPServer[Any], settings: Settings) -> ASGIApp:
    """Create the configured HTTP ASGI app (Streamable HTTP or SSE) with optional Bearer auth."""
    settings.validate_http_security()
    transport_security = build_transport_security(settings)

    if settings.mcp_transport == "streamable-http":
        app: ASGIApp = mcp_server.streamable_http_app(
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

    if settings.mcp_auth_token:
        return BearerTokenAuthMiddleware(app, expected_token=settings.mcp_auth_token)
    return app
