"""Interactive Mozilla Firefox Google OAuth login flow for STMIK-MI LMS and SIAKAD."""

from __future__ import annotations

import asyncio
import json
import os
import sys
from typing import Any, Literal
from urllib.parse import urlparse

from .config import Settings, extract_hostname
from .session_store import SessionStore

FirefoxAuthService = Literal["lms", "siakad", "both"]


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


async def _authenticate_origin(
    context: Any,
    page: Any,
    store: SessionStore,
    *,
    base_url: str,
    origin_key: str | None,
    session_cookie_name: str,
    service_label: str,
    auto_google: bool,
    deadline: float,
    timeout_seconds: int,
) -> dict[str, Any]:
    start_url = f"{base_url}/auth/redirect" if auto_google else f"{base_url}/login"
    await page.goto(start_url, wait_until="domcontentloaded")

    while asyncio.get_running_loop().time() < deadline:
        if page.is_closed():
            raise RuntimeError(
                f"Firefox window was closed before {service_label} login completed."
            )

        current_url = page.url
        if _is_authenticated_lms_url(current_url, base_url):
            cookies_list = await context.cookies([base_url])
            cookie_map = {
                c["name"]: c["value"]
                for c in cookies_list
                if c.get("name") and c.get("value") is not None
            }
            if session_cookie_name in cookie_map:
                user, version = await _read_inertia_auth_state(page)
                if user:
                    store.update_origin(
                        origin_key,
                        cookies=cookie_map,
                        inertia_version=version,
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
        f"Timed out after {timeout_seconds}s waiting for {service_label} Google SSO login in Firefox."
    )


async def login_via_firefox(
    settings: Settings,
    store: SessionStore,
    *,
    auto_google: bool = True,
    timeout_seconds: int = 180,
    service: FirefoxAuthService = "both",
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
            "use lms_login_credentials."
        )

    try:
        from playwright.async_api import Error as PlaywrightError
        from playwright.async_api import async_playwright
    except ImportError as exc:
        raise RuntimeError(
            "Interactive Google SSO via Mozilla Firefox requires the optional 'browser' "
            "dependency. Install with: uv sync --extra browser"
        ) from exc

    siakad_host = extract_hostname(settings.siakad_base_url)
    targets: list[tuple[str, str, str | None, str, str]] = []
    if service in ("lms", "both"):
        targets.append(("lms", settings.base_url, None, "lms_mi_session", "LMS"))
    if service in ("siakad", "both"):
        targets.append(
            ("siakad", settings.siakad_base_url, siakad_host, "siakad_session", "SIAKAD")
        )
    if not targets:
        raise ValueError(f"Unsupported Firefox auth service: {service!r}")

    settings.firefox_profile_dir.mkdir(parents=True, exist_ok=True)

    async with async_playwright() as pw:
        context = await pw.firefox.launch_persistent_context(
            user_data_dir=str(settings.firefox_profile_dir),
            headless=False,
        )
        try:
            page = context.pages[0] if context.pages else await context.new_page()
            deadline = asyncio.get_running_loop().time() + timeout_seconds
            results: dict[str, dict[str, Any]] = {}
            for key, base_url, origin_key, cookie_name, label in targets:
                results[key] = await _authenticate_origin(
                    context,
                    page,
                    store,
                    base_url=base_url,
                    origin_key=origin_key,
                    session_cookie_name=cookie_name,
                    service_label=label,
                    auto_google=auto_google,
                    deadline=deadline,
                    timeout_seconds=timeout_seconds,
                )

            primary = results.get("lms") or results["siakad"]
            response: dict[str, Any] = {
                "authenticated": True,
                "user": primary["user"],
                "landing_url": primary["landing_url"],
            }
            if len(results) > 1 or service != "lms":
                response["services"] = results
            return response
        except PlaywrightError as exc:
            raise RuntimeError(f"Firefox authentication failed: {exc}") from exc
        finally:
            await context.close()
