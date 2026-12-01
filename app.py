"""Vercel zero-config Python ASGI entrypoint for stmik-mi-lms-mcp."""

from __future__ import annotations

import sys
from pathlib import Path

from starlette.types import ASGIApp

_SRC_DIR = Path(__file__).resolve().parent / "src"
if str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))

from stmik_mi_lms_mcp.config import Settings
from stmik_mi_lms_mcp.http_app import build_http_app
from stmik_mi_lms_mcp.server import mcp


def create_vercel_app() -> ASGIApp:
    """Build stateless Streamable HTTP ASGI app configured for Vercel serverless."""
    settings = Settings(
        mcp_transport="streamable-http",
        mcp_host="0.0.0.0",
        mcp_stateless_http=True,
    )
    return build_http_app(mcp, settings)


app: ASGIApp = create_vercel_app()
