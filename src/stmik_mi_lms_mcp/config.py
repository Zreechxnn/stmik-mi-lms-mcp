"""Configuration and input-validation helpers for the STMIK-MI LMS & SIAKAD MCP server."""

from __future__ import annotations

import base64
import binascii
import ipaddress
import json
import os
import re
import socket
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlparse

from dotenv import load_dotenv
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

PROJECT_ROOT = Path(__file__).resolve().parents[2]
load_dotenv(dotenv_path=PROJECT_ROOT / ".env", override=False)

ALLOWED_ASSIGNMENT_EXTENSIONS: frozenset[str] = frozenset(
    {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx"}
)
DEFAULT_MAX_ASSIGNMENT_BYTES: int = 3 * 1024 * 1024  # Matches LMS 3MB upload limit
DEFAULT_MAX_QUIZ_BYTES: int = 10 * 1024 * 1024
ALLOWED_EXAM_EXTENSIONS: frozenset[str] = frozenset({".pdf"})
DEFAULT_MAX_EXAM_BYTES: int = 5 * 1024 * 1024  # Matches LMS SoalUjianUpload 5MB .pdf limit
ALLOWED_IMAGE_EXTENSIONS: frozenset[str] = frozenset({".jpg", ".jpeg", ".png", ".webp"})
DEFAULT_MAX_PHOTO_BYTES: int = 2 * 1024 * 1024
ALLOWED_PAYMENT_PROOF_EXTENSIONS: frozenset[str] = frozenset(
    {".jpg", ".jpeg", ".png", ".pdf"}
)
DEFAULT_MAX_PAYMENT_PROOF_BYTES: int = 5 * 1024 * 1024
ALLOWED_RESEARCH_EXTENSIONS: frozenset[str] = frozenset({".pdf"})
DEFAULT_MAX_RESEARCH_BYTES: int = 5 * 1024 * 1024  # Matches SIAKAD 5MB .pdf proposal limit
ALLOWED_DOCUMENT_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".pdf",
        ".docx",
        ".pptx",
        ".xlsx",
        ".xlsm",
        ".txt",
        ".md",
        ".csv",
        ".tsv",
        ".json",
        ".html",
        ".htm",
        ".xml",
        ".sql",
        ".py",
        ".java",
        ".js",
        ".ts",
        ".jpg",
        ".jpeg",
        ".png",
        ".webp",
    }
)
DEFAULT_MAX_RAG_FILE_BYTES: int = 15 * 1024 * 1024
DEFAULT_MAX_DRIVE_UPLOAD_BYTES: int = 50 * 1024 * 1024
_DRIVE_FOLDER_ID_RE = re.compile(r"^[A-Za-z0-9_-]{4,128}$")
_DEFAULT_GOOGLE_TOKEN_URI = "https://oauth2.googleapis.com/token"

_INVALID_FILENAME_CHARS_RE = re.compile(r'[<>:"/\\|?*\x00-\x1f]')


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
    render_url = _env_str("RENDER_EXTERNAL_URL")
    if render_url:
        cleaned_render = render_url.rstrip("/")
        if cleaned_render.startswith(("https://", "http://")):
            return cleaned_render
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


def _default_allowed_domains() -> tuple[str, ...]:
    raw = os.environ.get("LMS_ALLOWED_DOMAINS")
    if raw is None:
        return ("stmik-mi.ac.id",)
    return tuple(
        item.strip().lower().lstrip(".")
        for item in raw.split(",")
        if item.strip()
    )


def is_valid_https_url(url: str) -> bool:
    """Return True if URL uses HTTPS, has a valid hostname/port, and has no embedded credentials."""
    parsed = urlparse(url)
    try:
        port = parsed.port
    except ValueError:
        return False
    if port is not None and not (1 <= port <= 65535):
        return False
    return (
        parsed.scheme == "https"
        and bool(parsed.hostname)
        and parsed.username is None
        and parsed.password is None
    )


def extract_hostname(url: str) -> str:
    """Return the normalized lowercase hostname for a URL."""
    hostname = urlparse(url).hostname
    if not hostname:
        raise ValueError(f"URL is missing a hostname: {url}")
    return hostname.lower()


def is_allowed_stmik_url(url: str) -> bool:
    """Return True if URL uses HTTPS and points to the stmik-mi.ac.id domain."""
    if not is_valid_https_url(url):
        return False
    host = extract_hostname(url)
    return host == "stmik-mi.ac.id" or host.endswith(".stmik-mi.ac.id")


def _is_blocked_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def validate_public_https_url(url: str) -> str:
    """Validate that url is a public HTTPS URL and does not target private/loopback networks."""
    cleaned = url.strip()
    if not is_valid_https_url(cleaned):
        raise ValueError("file_url must be a valid https:// URL without embedded credentials.")
    host = extract_hostname(cleaned)
    if host in {"localhost", "localhost.localdomain"} or host.endswith((".local", ".internal", ".localhost")):
        raise ValueError(f"Blocked non-public host in file_url: {host}")
    try:
        ip_literal = ipaddress.ip_address(host)
    except ValueError:
        ip_literal = None
    if ip_literal is not None:
        if _is_blocked_ip(ip_literal):
            raise ValueError(f"Blocked non-public IP in file_url: {host}")
        return cleaned

    try:
        addr_infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        addr_infos = []
    for info in addr_infos:
        raw_ip = info[4][0].split("%", 1)[0]
        try:
            resolved_ip = ipaddress.ip_address(raw_ip)
        except ValueError:
            continue
        if _is_blocked_ip(resolved_ip):
            raise ValueError(f"Blocked non-public resolved IP for file_url host: {host}")
    return cleaned


McpTransport = Literal["stdio", "streamable-http", "sse"]
DatabaseSslMode = Literal["disable", "prefer", "require"]
RagEmbeddingProvider = Literal["auto", "gemini", "openai", "none"]

_RESERVED_MCP_PATHS: frozenset[str] = frozenset(
    {
        "/",
        "/health",
        "/authorize",
        "/token",
        "/register",
        "/revoke",
        "/oauth/google/callback",
        "/oauth/lms-link",
    }
)
_LOOPBACK_HOSTS: frozenset[str] = frozenset({"localhost", "127.0.0.1", "::1", "[::1]"})


def parse_google_drive_token_json(raw: str) -> dict[str, Any]:
    """Parse and validate an authorized Google Drive OAuth2 token JSON payload."""
    cleaned = raw.strip()
    if len(cleaned) >= 2 and (
        (cleaned.startswith("'") and cleaned.endswith("'"))
        or (cleaned.startswith('"') and cleaned.endswith('"'))
    ):
        cleaned = cleaned[1:-1].strip()
    try:
        parsed = json.loads(cleaned)
    except ValueError as exc:
        raise ValueError("GoogleDrive__TokenJson must be a valid JSON object.") from exc
    if not isinstance(parsed, dict):
        raise ValueError("GoogleDrive__TokenJson must decode to a JSON object.")

    token_uri = _clean_optional(
        str(parsed.get("token_uri")) if parsed.get("token_uri") is not None else None
    ) or _DEFAULT_GOOGLE_TOKEN_URI
    if not is_valid_https_url(token_uri):
        raise ValueError("GoogleDrive__TokenJson token_uri must be a valid HTTPS URL.")

    token = _clean_optional(
        str(parsed.get("token")) if parsed.get("token") is not None else None
    )
    refresh_token = _clean_optional(
        str(parsed.get("refresh_token")) if parsed.get("refresh_token") is not None else None
    )
    client_id = _clean_optional(
        str(parsed.get("client_id")) if parsed.get("client_id") is not None else None
    )
    client_secret = _clean_optional(
        str(parsed.get("client_secret")) if parsed.get("client_secret") is not None else None
    )
    has_refresh_creds = bool(refresh_token and client_id and client_secret)
    if not has_refresh_creds and not token:
        raise ValueError(
            "GoogleDrive__TokenJson must include refresh_token, client_id, and client_secret "
            "(or a non-empty access token)."
        )

    expiry = _clean_optional(
        str(parsed.get("expiry")) if parsed.get("expiry") is not None else None
    )
    return {
        "token": token,
        "refresh_token": refresh_token,
        "client_id": client_id,
        "client_secret": client_secret,
        "token_uri": token_uri,
        "expiry": expiry,
    }


def _clean_optional(value: str | None) -> str | None:
    if value is None:
        return None
    cleaned = value.strip()
    return cleaned if cleaned else None


class Settings(BaseModel):
    """Runtime settings loaded from environment variables and defaults."""

    model_config = ConfigDict(validate_default=True)

    base_url: str = Field(
        default_factory=lambda: _env_str("LMS_BASE_URL", "https://lms.stmik-mi.ac.id")
        or "https://lms.stmik-mi.ac.id"
    )
    siakad_base_url: str = Field(
        default_factory=lambda: _env_str("SIAKAD_BASE_URL", "https://siakadmi.stmik-mi.ac.id")
        or "https://siakadmi.stmik-mi.ac.id"
    )
    download_dir: Path = Field(
        default_factory=lambda: Path(_env_str("LMS_DOWNLOAD_DIR") or _default_download_dir())
    )
    session_path: Path = Field(
        default_factory=lambda: Path(_env_str("LMS_SESSION_PATH") or _default_session_path())
    )
    allowed_domains: tuple[str, ...] = Field(default_factory=_default_allowed_domains)
    request_timeout_seconds: float = 30.0

    mcp_transport: McpTransport = Field(
        default_factory=lambda: (
            _env_str("MCP_TRANSPORT", "streamable-http" if _is_vercel_env() else "stdio")
            or "stdio"
        ).lower()  # type: ignore[return-value]
    )
    mcp_host: str = Field(
        default_factory=lambda: _env_str(
            "MCP_HOST", "0.0.0.0" if _is_vercel_env() else "127.0.0.1"
        )
        or "127.0.0.1"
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
    google_drive_token_json: str | None = Field(
        default_factory=lambda: _env_str("GoogleDrive__TokenJson")
    )
    google_drive_folder_id: str | None = Field(
        default_factory=lambda: _env_str("GoogleDrive__FolderId")
    )
    google_drive_max_upload_bytes: int = Field(
        default_factory=lambda: _env_int(
            "GOOGLE_DRIVE_MAX_UPLOAD_BYTES", DEFAULT_MAX_DRIVE_UPLOAD_BYTES
        ),
        ge=1024 * 1024,
        le=250 * 1024 * 1024,
    )

    mcp_public_url: str | None = Field(default_factory=_default_public_url)
    google_client_id: str | None = Field(default_factory=lambda: _env_str("GOOGLE_CLIENT_ID"))
    google_client_secret: str | None = Field(
        default_factory=lambda: _env_str("GOOGLE_CLIENT_SECRET")
    )
    mcp_oauth_public_access: bool = Field(
        default_factory=lambda: _env_bool("MCP_OAUTH_PUBLIC_ACCESS", True)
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

    database_url: str | None = Field(default_factory=lambda: _env_str("DATABASE_URL"))
    database_ssl_mode: DatabaseSslMode | None = Field(
        default_factory=lambda: (
            _env_str("DATABASE_SSL_MODE").lower()  # type: ignore[union-attr]
            if _env_str("DATABASE_SSL_MODE")
            else None
        )
    )
    database_pool_min_size: int = Field(
        default_factory=lambda: _env_int("DATABASE_POOL_MIN_SIZE", 1),
        ge=1,
        le=20,
    )
    database_pool_max_size: int = Field(
        default_factory=lambda: _env_int(
            "DATABASE_POOL_MAX_SIZE", 2 if _is_vercel_env() else 10
        ),
        ge=1,
        le=50,
    )
    credential_encryption_key: str | None = Field(
        default_factory=lambda: _env_str("CREDENTIAL_ENCRYPTION_KEY")
    )

    rag_embedding_provider: RagEmbeddingProvider = Field(
        default_factory=lambda: (
            _env_str("RAG_EMBEDDING_PROVIDER", "auto") or "auto"
        ).lower()  # type: ignore[return-value]
    )
    gemini_api_key: str | None = Field(default_factory=lambda: _env_str("GEMINI_API_KEY"))
    openai_api_key: str | None = Field(default_factory=lambda: _env_str("OPENAI_API_KEY"))
    rag_gemini_embedding_model: str = Field(
        default_factory=lambda: _env_str("RAG_GEMINI_EMBEDDING_MODEL", "gemini-embedding-001")
        or "gemini-embedding-001"
    )
    rag_openai_embedding_model: str = Field(
        default_factory=lambda: _env_str("RAG_OPENAI_EMBEDDING_MODEL", "text-embedding-3-small")
        or "text-embedding-3-small"
    )
    rag_embedding_dimensions: int = Field(
        default_factory=lambda: _env_int("RAG_EMBEDDING_DIMENSIONS", 768),
        ge=256,
        le=1536,
    )
    rag_ocr_enabled: bool = Field(
        default_factory=lambda: _env_bool("RAG_OCR_ENABLED", True)
    )
    rag_gemini_ocr_model: str = Field(
        default_factory=lambda: _env_str("RAG_GEMINI_OCR_MODEL", "gemini-2.5-flash")
        or "gemini-2.5-flash"
    )
    rag_openai_ocr_model: str = Field(
        default_factory=lambda: _env_str("RAG_OPENAI_OCR_MODEL", "gpt-4o-mini") or "gpt-4o-mini"
    )
    rag_max_file_bytes: int = Field(
        default_factory=lambda: _env_int("RAG_MAX_FILE_BYTES", DEFAULT_MAX_RAG_FILE_BYTES),
        ge=1024,
        le=50 * 1024 * 1024,
    )
    rag_max_docs_per_user: int = Field(
        default_factory=lambda: _env_int("RAG_MAX_DOCS_PER_USER", 200),
        ge=1,
        le=5000,
    )
    rag_max_chunks_per_user: int = Field(
        default_factory=lambda: _env_int("RAG_MAX_CHUNKS_PER_USER", 10_000),
        ge=10,
        le=200_000,
    )
    rag_db_path: Path | None = Field(
        default_factory=lambda: Path(raw) if (raw := _env_str("RAG_DB_PATH")) else None
    )

    @field_validator("base_url", "siakad_base_url")
    @classmethod
    def _validate_base_url(cls, value: str) -> str:
        normalized = value.strip().rstrip("/")
        if not is_valid_https_url(normalized):
            raise ValueError("LMS_BASE_URL and SIAKAD_BASE_URL must be valid HTTPS URLs.")
        return normalized

    @field_validator("allowed_domains")
    @classmethod
    def _normalize_allowed_domains(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(
            item.strip().lower().lstrip(".")
            for item in value
            if item and item.strip()
        )

    @field_validator("mcp_path")
    @classmethod
    def _validate_mcp_path(cls, value: str) -> str:
        normalized = "/" + value.strip().lstrip("/")
        if len(normalized) > 1:
            normalized = normalized.rstrip("/")
        if (
            normalized in _RESERVED_MCP_PATHS
            or normalized.startswith("/.well-known")
        ):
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
        "database_url",
        "credential_encryption_key",
    )
    @classmethod
    def _normalize_optional_secret(cls, value: str | None) -> str | None:
        return _clean_optional(value)

    @field_validator("google_drive_token_json")
    @classmethod
    def _validate_google_drive_token_json(cls, value: str | None) -> str | None:
        cleaned = _clean_optional(value)
        if cleaned is None:
            return None
        parse_google_drive_token_json(cleaned)
        return cleaned

    @field_validator("google_drive_folder_id")
    @classmethod
    def _validate_google_drive_folder_id(cls, value: str | None) -> str | None:
        cleaned = _clean_optional(value)
        if cleaned is None:
            return None
        if not _DRIVE_FOLDER_ID_RE.fullmatch(cleaned):
            raise ValueError(
                "GoogleDrive__FolderId must be a valid Google Drive folder ID (alphanumeric, '-', or '_')."
            )
        return cleaned

    @field_validator("database_url")
    @classmethod
    def _validate_database_url(cls, value: str | None) -> str | None:
        if value is None:
            return None
        parsed = urlparse(value)
        if parsed.scheme not in {"postgres", "postgresql"} or not parsed.hostname:
            raise ValueError(
                "DATABASE_URL must be a valid postgresql:// or postgres:// connection string."
            )
        return value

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

    @model_validator(mode="after")
    def _normalize_pool_and_ssl(self) -> Settings:
        if self.database_pool_max_size < self.database_pool_min_size:
            raise ValueError("DATABASE_POOL_MAX_SIZE must be >= DATABASE_POOL_MIN_SIZE.")
        if self.database_ssl_mode is None:
            if self.database_url:
                host = (urlparse(self.database_url).hostname or "").lower()
                self.database_ssl_mode = "prefer" if host in _LOOPBACK_HOSTS else "require"
            else:
                self.database_ssl_mode = "require"
        return self

    @staticmethod
    def _host_and_port(url: str) -> tuple[str, int]:
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        return host, port

    def is_allowed_url(self, url: str) -> bool:
        """Return True if URL uses HTTPS and targets a configured LMS/SIAKAD host or domain."""
        if not is_valid_https_url(url):
            return False
        target_host, target_port = self._host_and_port(url)
        allowed_endpoints = {
            self._host_and_port(self.base_url),
            self._host_and_port(self.siakad_base_url),
        }
        if (target_host, target_port) in allowed_endpoints:
            return True
        if target_port == 443 and any(
            target_host == domain or target_host.endswith(f".{domain}")
            for domain in self.allowed_domains
        ):
            return True
        return False

    @property
    def oauth_enabled(self) -> bool:
        """Return True when Google OAuth 2.1 proxy configuration is present."""
        return bool(self.google_client_id or self.google_client_secret)

    @property
    def google_drive_enabled(self) -> bool:
        """Return True when Google Drive remote download storage is configured."""
        return bool(self.google_drive_token_json and self.google_drive_folder_id)

    @property
    def effective_encryption_secret(self) -> str | None:
        """Return explicit CREDENTIAL_ENCRYPTION_KEY or fallback to MCP_OAUTH_SIGNING_SECRET."""
        return self.credential_encryption_key or self.mcp_oauth_signing_secret

    def validate_http_security(self, *, require_database_for_oauth: bool = True) -> None:
        """Fail closed if HTTP transport lacks valid Bearer, OAuth, or database config."""
        if self.mcp_transport == "stdio":
            return

        if bool(self.google_drive_token_json) != bool(self.google_drive_folder_id):
            raise ValueError(
                "GoogleDrive__TokenJson and GoogleDrive__FolderId must both be set together."
            )

        if bool(self.mcp_oauth_client_id) != bool(self.mcp_oauth_client_secret):
            raise ValueError(
                "MCP_OAUTH_CLIENT_ID and MCP_OAUTH_CLIENT_SECRET must both be set together."
            )

        if self.credential_encryption_key and len(self.credential_encryption_key) < 32:
            raise ValueError("CREDENTIAL_ENCRYPTION_KEY must be at least 32 characters long.")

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
            if require_database_for_oauth and not self.database_url:
                missing.append("DATABASE_URL")
            if missing:
                raise ValueError(
                    "Google OAuth 2.1 requires the following environment variables: "
                    + ", ".join(missing)
                )
            if len(self.mcp_oauth_signing_secret or "") < 32:
                raise ValueError(
                    "MCP_OAUTH_SIGNING_SECRET must be at least 32 characters long."
                )
            if not self.mcp_oauth_public_access:
                raise ValueError(
                    "MCP_OAUTH_PUBLIC_ACCESS=false is unsupported; set MCP_OAUTH_PUBLIC_ACCESS=true "
                    "or disable Google OAuth and use MCP_AUTH_TOKEN."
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

    @property
    def resolved_rag_db_path(self) -> Path:
        """Path to the local SQLite FTS5 RAG index when PostgreSQL is not active."""
        if self.rag_db_path is not None:
            return self.rag_db_path
        if _is_vercel_env():
            return Path("/tmp/stmik-mi-lms/rag_index.sqlite3")
        return self.session_path.parent / "rag_index.sqlite3"

    def effective_embedding_backend(self) -> tuple[str | None, str | None]:
        """Return active (provider, model_name) for embeddings, or (None, None) for FTS-only."""
        mode = self.rag_embedding_provider
        if mode == "none":
            return None, None
        if mode == "gemini" or (mode == "auto" and self.gemini_api_key):
            if self.gemini_api_key:
                return "gemini", self.rag_gemini_embedding_model
            return None, None
        if mode == "openai" or (mode == "auto" and self.openai_api_key):
            if self.openai_api_key:
                return "openai", self.rag_openai_embedding_model
            return None, None
        return None, None

    def apply_db_app_settings(self, db_values: Mapping[str, str | None]) -> None:
        """Apply validated runtime settings loaded from mcp_app_settings (DB source of truth)."""
        key_map: dict[str, tuple[str, str]] = {
            "lms_base_url": ("base_url", "str"),
            "siakad_base_url": ("siakad_base_url", "str"),
            "lms_allowed_domains": ("allowed_domains", "domains"),
            "request_timeout_seconds": ("request_timeout_seconds", "float"),
            "rag_embedding_provider": ("rag_embedding_provider", "lower_str"),
            "gemini_api_key": ("gemini_api_key", "opt_str"),
            "openai_api_key": ("openai_api_key", "opt_str"),
            "rag_gemini_embedding_model": ("rag_gemini_embedding_model", "str"),
            "rag_openai_embedding_model": ("rag_openai_embedding_model", "str"),
            "rag_embedding_dimensions": ("rag_embedding_dimensions", "int"),
            "rag_ocr_enabled": ("rag_ocr_enabled", "bool"),
            "rag_gemini_ocr_model": ("rag_gemini_ocr_model", "str"),
            "rag_openai_ocr_model": ("rag_openai_ocr_model", "str"),
            "rag_max_file_bytes": ("rag_max_file_bytes", "int"),
            "rag_max_docs_per_user": ("rag_max_docs_per_user", "int"),
            "rag_max_chunks_per_user": ("rag_max_chunks_per_user", "int"),
        }
        updates: dict[str, Any] = {}
        for db_key, raw_val in db_values.items():
            spec = key_map.get(db_key)
            if spec is None:
                continue
            field_name, kind = spec
            if field_name in self.model_fields_set:
                continue
            cleaned = _clean_optional(raw_val)
            if kind == "opt_str":
                updates[field_name] = cleaned
            elif cleaned is None:
                continue
            elif kind == "str":
                updates[field_name] = cleaned
            elif kind == "lower_str":
                updates[field_name] = cleaned.lower()
            elif kind == "domains":
                updates[field_name] = tuple(
                    item.strip().lower().lstrip(".")
                    for item in cleaned.split(",")
                    if item.strip()
                )
            elif kind == "int":
                updates[field_name] = int(cleaned)
            elif kind == "float":
                updates[field_name] = float(cleaned)
            elif kind == "bool":
                updates[field_name] = cleaned.lower() in {"1", "true", "yes", "on"}

        if not updates:
            return
        merged = {field: getattr(self, field) for field in type(self).model_fields}
        merged.update(updates)
        validated = type(self).model_validate(merged)
        for field_name in updates:
            object.__setattr__(self, field_name, getattr(validated, field_name))


def sanitize_upload_filename(raw_name: str) -> str:
    """Normalize an upload filename, rejecting traversal segments."""
    base = Path(raw_name).name.strip()
    cleaned = _INVALID_FILENAME_CHARS_RE.sub("_", base).strip(". ")
    if not cleaned or cleaned in {".", ".."}:
        raise ValueError(f"Invalid upload filename: {raw_name!r}")
    return cleaned


def validate_upload_bytes(
    raw_bytes: bytes,
    filename: str,
    *,
    allowed_extensions: frozenset[str] | None,
    max_bytes: int,
) -> tuple[str, bytes]:
    """Validate in-memory upload bytes and filename against size and extension limits."""
    safe_name = sanitize_upload_filename(filename)
    size = len(raw_bytes)
    if size <= 0:
        raise ValueError(f"Upload file is empty: {safe_name}")
    if size > max_bytes:
        limit_mb = max_bytes / (1024 * 1024)
        raise ValueError(
            f"File '{safe_name}' ({size} bytes) exceeds the {limit_mb:.1f} MB limit."
        )
    if allowed_extensions is not None:
        ext = Path(safe_name).suffix.lower()
        if ext not in allowed_extensions:
            allowed_list = ", ".join(sorted(allowed_extensions))
            raise ValueError(
                f"Unsupported file extension '{ext or '(none)'}'. Allowed: {allowed_list}"
            )
    return safe_name, raw_bytes


def decode_base64_upload(
    file_base64: str,
    file_name: str | None,
    *,
    allowed_extensions: frozenset[str] | None,
    max_bytes: int,
) -> tuple[str, bytes]:
    """Decode base64 upload content (optionally data-URI prefixed) and validate size/extension."""
    if not file_name or not file_name.strip():
        raise ValueError("file_name is required when providing file_base64.")
    payload = file_base64.strip()
    if not payload:
        raise ValueError("file_base64 cannot be empty.")
    if payload.startswith("data:") and "," in payload:
        _, payload = payload.split(",", 1)
    compact = "".join(payload.split())
    max_b64_len = ((max_bytes + 2) // 3) * 4 + 16
    if len(compact) > max_b64_len:
        limit_mb = max_bytes / (1024 * 1024)
        raise ValueError(f"Encoded file exceeds the {limit_mb:.1f} MB upload limit.")
    try:
        raw = base64.b64decode(compact, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("file_base64 is not valid base64 data.") from exc
    return validate_upload_bytes(
        raw,
        file_name,
        allowed_extensions=allowed_extensions,
        max_bytes=max_bytes,
    )


def validate_upload_file(
    file_path: str | Path,
    *,
    allowed_extensions: frozenset[str] | None,
    max_bytes: int,
    allowed_dir: Path | None = None,
) -> Path:
    """Validate an existing local file before multipart upload to LMS/SIAKAD."""
    resolved = Path(file_path).expanduser().resolve()
    if allowed_dir is not None:
        scoped_root = allowed_dir.expanduser().resolve()
        if not resolved.is_relative_to(scoped_root):
            raise ValueError(
                "file_path access outside your user workspace is blocked in remote HTTP mode. "
                "Provide file_base64 and file_name instead."
            )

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
