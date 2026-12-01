"""Configuration and input-validation helpers for the STMIK-MI LMS MCP server."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Literal
from urllib.parse import urlparse

from dotenv import load_dotenv
from pydantic import BaseModel, ConfigDict, Field, field_validator

PROJECT_ROOT = Path(__file__).resolve().parents[2]
load_dotenv(dotenv_path=PROJECT_ROOT / ".env", override=False)

ALLOWED_ASSIGNMENT_EXTENSIONS: frozenset[str] = frozenset(
    {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx"}
)
DEFAULT_MAX_ASSIGNMENT_BYTES: int = 3 * 1024 * 1024  # Matches LMS 3MB upload limit
DEFAULT_MAX_QUIZ_BYTES: int = 10 * 1024 * 1024
ALLOWED_EXAM_EXTENSIONS: frozenset[str] = frozenset({".pdf"})
DEFAULT_MAX_EXAM_BYTES: int = 5 * 1024 * 1024  # Matches LMS SoalUjianUpload 5MB .pdf limit


def _is_vercel_env() -> bool:
    return bool(_env_str("VERCEL") or _env_str("VERCEL_ENV"))


def _default_session_path() -> Path:
    if _is_vercel_env():
        return Path("/tmp/stmik-mi-lms/session.json")
    base_dir = Path(os.environ.get("LOCALAPPDATA") or Path.home())
    return base_dir / "stmik-mi-lms" / "session.json"


def _default_download_dir() -> Path:
    if _is_vercel_env():
        return Path("/tmp/stmik-mi-lms/downloads")
    return PROJECT_ROOT / "downloads"


def _default_public_url() -> str | None:
    explicit = _env_str("MCP_PUBLIC_URL")
    if explicit:
        return explicit
    if _env_str("VERCEL_ENV") == "production":
        prod_host = _env_str("VERCEL_PROJECT_PRODUCTION_URL")
        if prod_host:
            cleaned = prod_host.removeprefix("https://").removeprefix("http://").rstrip("/")
            if cleaned:
                return f"https://{cleaned}"
    return None


def _env_str(name: str, default: str | None = None) -> str | None:
    raw = os.environ.get(name)
    if raw is None:
        return default
    cleaned = raw.strip()
    return cleaned if cleaned else default


def _env_bool(name: str, default: bool = False) -> bool:
    raw = _env_str(name)
    if raw is None:
        return default
    return raw.lower() in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int, *, fallback_name: str | None = None) -> int:
    raw = _env_str(name)
    if raw is None and fallback_name:
        raw = _env_str(fallback_name)
    if raw is None:
        return default
    try:
        return int(raw)
    except ValueError as exc:
        raise ValueError(f"Environment variable {name} must be an integer, got {raw!r}.") from exc


def _env_csv(name: str) -> list[str]:
    raw = _env_str(name)
    if not raw:
        return []
    return [item.strip() for item in raw.split(",") if item.strip()]


def is_allowed_stmik_url(url: str) -> bool:
    """Return True if URL uses HTTPS and points to lms/stmik-mi.ac.id domain."""
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname:
        return False
    host = parsed.hostname.lower()
    return host == "stmik-mi.ac.id" or host.endswith(".stmik-mi.ac.id")


McpTransport = Literal["stdio", "streamable-http", "sse"]
_RESERVED_MCP_PATHS: frozenset[str] = frozenset(
    {
        "/",
        "/health",
        "/authorize",
        "/token",
        "/register",
        "/revoke",
        "/oauth/google/callback",
    }
)
_LOOPBACK_HOSTS: frozenset[str] = frozenset({"localhost", "127.0.0.1", "::1", "[::1]"})


def _clean_optional(value: str | None) -> str | None:
    if value is None:
        return None
    cleaned = value.strip()
    return cleaned if cleaned else None


class Settings(BaseModel):
    """Runtime settings loaded from environment variables and defaults."""

    model_config = ConfigDict(validate_default=True)

    base_url: str = Field(
        default_factory=lambda: _env_str("LMS_BASE_URL", "https://lms.stmik-mi.ac.id") or "https://lms.stmik-mi.ac.id"
    )
    email: str | None = Field(default_factory=lambda: _env_str("LMS_EMAIL"))
    password: str | None = Field(default_factory=lambda: os.environ.get("LMS_PASSWORD") or None)
    download_dir: Path = Field(
        default_factory=lambda: Path(_env_str("LMS_DOWNLOAD_DIR") or _default_download_dir())
    )
    session_path: Path = Field(
        default_factory=lambda: Path(_env_str("LMS_SESSION_PATH") or _default_session_path())
    )
    request_timeout_seconds: float = 30.0

    mcp_transport: McpTransport = Field(
        default_factory=lambda: (_env_str("MCP_TRANSPORT", "streamable-http" if _is_vercel_env() else "stdio") or "stdio").lower()  # type: ignore[return-value]
    )
    mcp_host: str = Field(
        default_factory=lambda: _env_str("MCP_HOST", "0.0.0.0" if _is_vercel_env() else "127.0.0.1") or "127.0.0.1"
    )
    mcp_port: int = Field(
        default_factory=lambda: _env_int("MCP_PORT", 8000, fallback_name="PORT"),
        ge=1,
        le=65535,
    )
    mcp_path: str = Field(default_factory=lambda: _env_str("MCP_PATH", "/mcp") or "/mcp")
    mcp_auth_token: str | None = Field(default_factory=lambda: _env_str("MCP_AUTH_TOKEN"))
    mcp_allow_unauthenticated: bool = Field(
        default_factory=lambda: _env_bool("MCP_ALLOW_UNAUTHENTICATED", False)
    )
    mcp_stateless_http: bool = Field(
        default_factory=lambda: _env_bool("MCP_STATELESS_HTTP", _is_vercel_env())
    )
    mcp_allowed_hosts: list[str] = Field(default_factory=lambda: _env_csv("MCP_ALLOWED_HOSTS"))
    mcp_allowed_origins: list[str] = Field(default_factory=lambda: _env_csv("MCP_ALLOWED_ORIGINS"))

    mcp_public_url: str | None = Field(default_factory=_default_public_url)
    google_client_id: str | None = Field(default_factory=lambda: _env_str("GOOGLE_CLIENT_ID"))
    google_client_secret: str | None = Field(default_factory=lambda: _env_str("GOOGLE_CLIENT_SECRET"))
    mcp_oauth_allowed_emails: list[str] = Field(
        default_factory=lambda: _env_csv("MCP_OAUTH_ALLOWED_EMAILS")
    )
    mcp_oauth_signing_secret: str | None = Field(
        default_factory=lambda: _env_str("MCP_OAUTH_SIGNING_SECRET")
    )
    mcp_oauth_client_id: str | None = Field(
        default_factory=lambda: _env_str("MCP_OAUTH_CLIENT_ID")
    )
    mcp_oauth_client_secret: str | None = Field(
        default_factory=lambda: _env_str("MCP_OAUTH_CLIENT_SECRET")
    )
    mcp_oauth_client_redirect_uris: list[str] = Field(
        default_factory=lambda: _env_csv("MCP_OAUTH_CLIENT_REDIRECT_URIS")
    )
    mcp_oauth_dcr_enabled: bool = Field(
        default_factory=lambda: _env_bool("MCP_OAUTH_DCR_ENABLED", True)
    )
    mcp_oauth_access_ttl_seconds: int = Field(
        default_factory=lambda: _env_int("MCP_OAUTH_ACCESS_TTL_SECONDS", 3600),
        ge=60,
        le=86400,
    )
    mcp_oauth_refresh_ttl_seconds: int = Field(
        default_factory=lambda: _env_int("MCP_OAUTH_REFRESH_TTL_SECONDS", 2592000),
        ge=300,
        le=31536000,
    )

    @field_validator("base_url")
    @classmethod
    def _validate_base_url(cls, value: str) -> str:
        normalized = value.strip().rstrip("/")
        if not is_allowed_stmik_url(normalized):
            raise ValueError(
                "LMS_BASE_URL must be an HTTPS URL under the stmik-mi.ac.id domain."
            )
        return normalized

    @field_validator("mcp_path")
    @classmethod
    def _validate_mcp_path(cls, value: str) -> str:
        normalized = "/" + value.strip().lstrip("/")
        if len(normalized) > 1:
            normalized = normalized.rstrip("/")
        if normalized in _RESERVED_MCP_PATHS or normalized.startswith("/.well-known"):
            raise ValueError(
                f"MCP_PATH {normalized!r} is reserved for health probes or OAuth endpoints."
            )
        return normalized

    @field_validator(
        "mcp_auth_token",
        "google_client_id",
        "google_client_secret",
        "mcp_oauth_signing_secret",
        "mcp_oauth_client_id",
        "mcp_oauth_client_secret",
    )
    @classmethod
    def _normalize_optional_secret(cls, value: str | None) -> str | None:
        return _clean_optional(value)

    @field_validator("mcp_public_url")
    @classmethod
    def _validate_public_url(cls, value: str | None) -> str | None:
        cleaned = _clean_optional(value)
        if cleaned is None:
            return None
        normalized = cleaned.rstrip("/")
        parsed = urlparse(normalized)
        host = (parsed.hostname or "").lower()
        if not host:
            raise ValueError("MCP_PUBLIC_URL must include a valid hostname.")
        if parsed.scheme != "https" and not (
            parsed.scheme == "http" and host in _LOOPBACK_HOSTS
        ):
            raise ValueError(
                "MCP_PUBLIC_URL must use HTTPS (HTTP is only allowed for localhost/127.0.0.1)."
            )
        if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
            raise ValueError(
                "MCP_PUBLIC_URL must be an origin URL without path, query, or fragment."
            )
        return normalized

    @field_validator("mcp_oauth_allowed_emails")
    @classmethod
    def _normalize_allowed_emails(cls, value: list[str]) -> list[str]:
        normalized: list[str] = []
        seen: set[str] = set()
        for raw_email in value:
            email = raw_email.strip().lower()
            if not email:
                continue
            if "@" not in email or email.startswith("@") or email.endswith("@"):
                raise ValueError(f"Invalid email in MCP_OAUTH_ALLOWED_EMAILS: {raw_email!r}")
            if email not in seen:
                seen.add(email)
                normalized.append(email)
        return normalized

    @property
    def oauth_enabled(self) -> bool:
        """Return True when Google OAuth 2.1 proxy configuration is present."""
        return bool(self.google_client_id or self.google_client_secret)

    def validate_http_security(self) -> None:
        """Fail closed if HTTP transport lacks valid Bearer or OAuth configuration."""
        if self.mcp_transport == "stdio":
            return

        if bool(self.mcp_oauth_client_id) != bool(self.mcp_oauth_client_secret):
            raise ValueError(
                "MCP_OAUTH_CLIENT_ID and MCP_OAUTH_CLIENT_SECRET must both be set together."
            )

        if self.oauth_enabled:
            missing: list[str] = []
            if not self.google_client_id:
                missing.append("GOOGLE_CLIENT_ID")
            if not self.google_client_secret:
                missing.append("GOOGLE_CLIENT_SECRET")
            if not self.mcp_public_url:
                missing.append("MCP_PUBLIC_URL")
            if not self.mcp_oauth_signing_secret:
                missing.append("MCP_OAUTH_SIGNING_SECRET")
            if not self.mcp_oauth_allowed_emails:
                missing.append("MCP_OAUTH_ALLOWED_EMAILS")
            if missing:
                raise ValueError(
                    "Google OAuth 2.1 requires the following environment variables: "
                    + ", ".join(missing)
                )
            if len(self.mcp_oauth_signing_secret or "") < 32:
                raise ValueError(
                    "MCP_OAUTH_SIGNING_SECRET must be at least 32 characters long."
                )
            if not self.mcp_oauth_dcr_enabled and not self.mcp_oauth_client_id:
                raise ValueError(
                    "Enable MCP_OAUTH_DCR_ENABLED=true or set MCP_OAUTH_CLIENT_ID and MCP_OAUTH_CLIENT_SECRET."
                )
            return

        if not self.mcp_auth_token and not self.mcp_allow_unauthenticated:
            raise ValueError(
                "MCP_AUTH_TOKEN is required when running over HTTP transport "
                f"({self.mcp_transport!r}). Set MCP_AUTH_TOKEN, configure Google OAuth, or set "
                "MCP_ALLOW_UNAUTHENTICATED=true only behind a trusted reverse proxy or private network."
            )

    @property
    def firefox_profile_dir(self) -> Path:
        """Dedicated persistent Mozilla Firefox profile directory for Google SSO."""
        return self.session_path.parent / "firefox-profile"


def validate_upload_file(
    file_path: str | Path,
    *,
    allowed_extensions: frozenset[str] | None,
    max_bytes: int,
) -> Path:
    """Validate an existing local file before multipart upload to the LMS."""
    resolved = Path(file_path).expanduser().resolve()
    if not resolved.exists() or not resolved.is_file():
        raise ValueError(f"Upload file not found: {file_path}")

    size = resolved.stat().st_size
    if size <= 0:
        raise ValueError(f"Upload file is empty: {resolved.name}")
    if size > max_bytes:
        limit_mb = max_bytes / (1024 * 1024)
        raise ValueError(
            f"File '{resolved.name}' ({size} bytes) exceeds the {limit_mb:.1f} MB limit."
        )

    if allowed_extensions is not None:
        ext = resolved.suffix.lower()
        if ext not in allowed_extensions:
            allowed_list = ", ".join(sorted(allowed_extensions))
            raise ValueError(
                f"Unsupported file extension '{ext or '(none)'}'. Allowed: {allowed_list}"
            )

    return resolved
