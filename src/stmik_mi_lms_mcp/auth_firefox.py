"""Interactive Mozilla Firefox Google OAuth login flow for STMIK-MI LMS."""

from __future__ import annotations

import asyncio
import json
import os
import sys
from typing import Any
from urllib.parse import urlparse

from .config import Settings
from .session_store import SessionData, SessionStore


def _is_authenticated_lms_url(url: str, base_url: str) -> bool:
    parsed = urlparse(url)
    base_parsed = urlparse(base_url)
    if parsed.scheme != "https" or parsed.hostname != base_parsed.hostname:
        return False
    path = parsed.path or "/"
    return not (path.startswith("/login") or path.startswith("/auth"))


async def _read_inertia_auth_state(page: Any) -> tuple[dict[str, Any] | None, str | None]:
    raw = await page.evaluate(
        "() => document.querySelector('#app')?.getAttribute('data-page') || null"
    )
    if not raw:
        return None, None
    try:
        parsed = json.loads(raw)
    except ValueError:
        return None, None

    props = parsed.get("props")
    if not isinstance(props, dict):
        return None, parsed.get("version")
    auth = props.get("auth")
    user = auth.get("user") if isinstance(auth, dict) else None
    if isinstance(user, dict) and user:
        return user, parsed.get("version")
    return None, parsed.get("version")


async def login_via_firefox(
    settings: Settings,
    store: SessionStore,
    *,
    auto_google: bool = True,
    timeout_seconds: int = 180,
) -> dict[str, Any]:
    """Open Mozilla Firefox so the user can interactively sign in via Google SSO."""
    if (
        sys.platform.startswith("linux")
        and not os.environ.get("DISPLAY")
        and not os.environ.get("WAYLAND_DISPLAY")
    ):
        raise RuntimeError(
            "Interactive Google SSO via Mozilla Firefox requires a desktop display "
            "(DISPLAY/WAYLAND_DISPLAY not found). In serverless/headless deployments, "
            "use lms_login_credentials with LMS_EMAIL/LMS_PASSWORD."
        )

    try:
        from playwright.async_api import Error as PlaywrightError
        from playwright.async_api import async_playwright
    except ImportError as exc:
        raise RuntimeError(
            "Interactive Google SSO via Mozilla Firefox requires the optional 'browser' "
            "dependency. Install with: uv sync --extra browser"
        ) from exc

    settings.firefox_profile_dir.mkdir(parents=True, exist_ok=True)
    start_url = f"{settings.base_url}/auth/redirect" if auto_google else f"{settings.base_url}/login"

    async with async_playwright() as pw:
        context = await pw.firefox.launch_persistent_context(
            user_data_dir=str(settings.firefox_profile_dir),
            headless=False,
        )
        try:
            page = context.pages[0] if context.pages else await context.new_page()
            await page.goto(start_url, wait_until="domcontentloaded")

            deadline = asyncio.get_running_loop().time() + timeout_seconds
            while asyncio.get_running_loop().time() < deadline:
                if page.is_closed():
                    raise RuntimeError("Firefox window was closed before LMS login completed.")

                current_url = page.url
                if _is_authenticated_lms_url(current_url, settings.base_url):
                    cookies_list = await context.cookies([settings.base_url])
                    cookie_map = {
                        c["name"]: c["value"]
                        for c in cookies_list
                        if c.get("name") and c.get("value") is not None
                    }
                    if "lms_mi_session" in cookie_map:
                        user, version = await _read_inertia_auth_state(page)
                        if user:
                            store.save(
                                SessionData(cookies=cookie_map, inertia_version=version)
                            )
                            return {
                                "authenticated": True,
                                "user": {
                                    "id": user.get("id"),
                                    "name": user.get("name"),
                                    "email": user.get("email"),
                                    "type_user_id": user.get("type_user_id"),
                                },
                                "landing_url": current_url,
                            }

                await asyncio.sleep(1.0)

            raise TimeoutError(
                f"Timed out after {timeout_seconds}s waiting for Google SSO login in Firefox."
            )
        except PlaywrightError as exc:
            raise RuntimeError(f"Firefox authentication failed: {exc}") from exc
        finally:
            await context.close()
