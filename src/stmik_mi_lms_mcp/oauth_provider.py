"""Stateless OAuth 2.1 Authorization Server provider bridged to Google Sign-In and PostgreSQL."""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import secrets
import time
import zlib
from typing import Any
from urllib.parse import urlencode, urlparse

import httpx
from mcp.server.auth.errors import stringify_pydantic_error
from mcp.server.auth.json_response import PydanticJSONResponse
from mcp.server.auth.provider import (
    AccessToken,
    AuthorizationCode,
    AuthorizationParams,
    AuthorizeError,
    OAuthAuthorizationServerProvider,
    RefreshToken,
    RegistrationError,
    TokenError,
    TokenVerifier,
    construct_redirect_uri,
)
from mcp.server.auth.settings import ClientRegistrationOptions
from mcp.shared.auth import (
    JWT_BEARER_GRANT_TYPE,
    InvalidRedirectUriError,
    InvalidScopeError,
    OAuthClientInformationFull,
    OAuthClientMetadata,
    OAuthToken,
)
from pydantic import AnyUrl, ValidationError
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response

from .client import LmsClient, LmsError, SiakadClient
from .config import Settings
from .db import AppDatabase, PostgresAsyncSessionStore, PostgresDatabase

GOOGLE_AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
GOOGLE_USERINFO_URL = "https://openidconnect.googleapis.com/v1/userinfo"
GOOGLE_CALLBACK_PATH = "/oauth/google/callback"
LMS_LINK_PATH = "/oauth/lms-link"
LMS_LINK_CSRF_COOKIE = "stmik_lms_link_csrf"
DEFAULT_OAUTH_SCOPES: tuple[str, ...] = ("mcp:tools",)

_LOOPBACK_HOSTS: frozenset[str] = frozenset({"localhost", "127.0.0.1", "::1", "[::1]"})
_TRUSTED_STATIC_REDIRECT_HOSTS: frozenset[str] = frozenset(
    {
        "chatgpt.com",
        "chat.openai.com",
        "gemini.google.com",
        "business.gemini.google",
        "oauth-redirect.googleusercontent.com",
        "oauth-redirect-sandbox.googleusercontent.com",
        "vertexaisearch.cloud.google.com",
        "claude.ai",
    }
)
_PENDING_AUTH_TTL_SECONDS = 600
_LMS_LINK_TTL_SECONDS = 600
_AUTH_CODE_TTL_SECONDS = 120
_MAX_LMS_LINK_ATTEMPTS = 5

_NO_STORE_HTML_HEADERS = {
    "Cache-Control": "no-store, no-cache, must-revalidate",
    "Pragma": "no-cache",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": (
        "default-src 'none'; "
        "img-src data:; "
        "style-src 'unsafe-inline'; "
        "script-src 'unsafe-inline'; "
        "form-action 'self'; "
        "base-uri 'none'; "
        "frame-ancestors 'none'"
    ),
}


def _b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _b64u_decode(text: str) -> bytes:
    padding = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + padding)


def _is_allowed_redirect_uri(uri: AnyUrl | str, *, allowed_hosts: frozenset[str] | None = None) -> bool:
    parsed = urlparse(str(uri))
    host = (parsed.hostname or "").lower()
    if not host:
        return False
    if parsed.scheme == "http":
        return host in _LOOPBACK_HOSTS
    if parsed.scheme != "https":
        return False
    if allowed_hosts is not None:
        return host in allowed_hosts
    return True


def _normalize_url_key(url: str) -> str:
    return url.strip().rstrip("/")


class _IssuedAuthCode(AuthorizationCode):
    jti: str
    user_id: int | None = None


class _IssuedRefreshToken(RefreshToken):
    jti: str
    user_id: int | None = None


class _IssuedAccessToken(AccessToken):
    jti: str


def _validate_client_scope(allowed_scope_str: str | None, requested_scope: str | None) -> list[str] | None:
    if requested_scope is None:
        return None
    requested_scopes = [item for item in requested_scope.split(" ") if item]
    if not requested_scopes:
        return None
    allowed_scopes = set((allowed_scope_str or "").split())
    for scope in requested_scopes:
        if scope not in allowed_scopes:
            raise InvalidScopeError(f"Client was not registered with scope {scope}")
    return requested_scopes


class _DynamicClientInformation(OAuthClientInformationFull):
    """DCR client tolerating empty scope strings cleanly."""

    def validate_scope(self, requested_scope: str | None) -> list[str] | None:
        return _validate_client_scope(self.scope, requested_scope)


class _StaticClientInformation(OAuthClientInformationFull):
    """Static OAuth client validating redirects against explicit URIs or trusted AI hosts."""

    allowed_exact_uris: tuple[str, ...] = ()

    def validate_scope(self, requested_scope: str | None) -> list[str] | None:
        return _validate_client_scope(self.scope, requested_scope)

    def validate_redirect_uri(self, redirect_uri: AnyUrl | None) -> AnyUrl:
        if redirect_uri is None:
            if len(self.allowed_exact_uris) == 1:
                return AnyUrl(self.allowed_exact_uris[0])
            raise InvalidRedirectUriError("redirect_uri is required for static OAuth client")

        candidate = str(redirect_uri)
        if self.allowed_exact_uris:
            if candidate not in self.allowed_exact_uris:
                raise InvalidRedirectUriError(
                    f"Redirect URI '{candidate}' is not in MCP_OAUTH_CLIENT_REDIRECT_URIS"
                )
            return redirect_uri

        if not _is_allowed_redirect_uri(candidate, allowed_hosts=_TRUSTED_STATIC_REDIRECT_HOSTS):
            raise InvalidRedirectUriError(
                f"Redirect URI '{candidate}' is not an allowed connector redirect origin"
            )
        return redirect_uri


class _SealedTokenCodec:
    """Pure-stdlib HMAC-SHA256 signing and Encrypt-then-MAC sealing for stateless tokens."""

    def __init__(self, secret: str) -> None:
        secret_bytes = secret.encode("utf-8")
        self._sign_key = hmac.new(secret_bytes, b"stmik-lms-mcp:sign:v1", hashlib.sha256).digest()
        self._enc_key = hmac.new(secret_bytes, b"stmik-lms-mcp:enc:v1", hashlib.sha256).digest()

    def _keystream(self, nonce: bytes, length: int) -> bytes:
        blocks: list[bytes] = []
        counter = 0
        produced = 0
        while produced < length:
            block = hmac.new(
                self._enc_key,
                nonce + counter.to_bytes(4, "big"),
                hashlib.sha256,
            ).digest()
            blocks.append(block)
            produced += len(block)
            counter += 1
        return b"".join(blocks)[:length]

    @staticmethod
    def _encode_json_bytes(payload: dict[str, Any]) -> bytes:
        raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        compressed = b"\x01" + zlib.compress(raw, level=9)
        return compressed if len(compressed) < len(raw) else raw

    @staticmethod
    def _decode_json_bytes(data: bytes) -> dict[str, Any] | None:
        try:
            raw = zlib.decompress(data[1:]) if data.startswith(b"\x01") else data
            decoded = json.loads(raw.decode("utf-8"))
        except (zlib.error, ValueError, UnicodeDecodeError):
            return None
        return decoded if isinstance(decoded, dict) else None

    def sign_json(self, payload: dict[str, Any], *, prefix: str) -> str:
        raw = self._encode_json_bytes(payload)
        encoded = _b64u_encode(raw)
        sig_input = f"{prefix}.{encoded}".encode("ascii")
        sig = _b64u_encode(hmac.new(self._sign_key, sig_input, hashlib.sha256).digest())
        return f"{prefix}.{encoded}.{sig}"

    def verify_json(self, token: str, *, expected_prefix: str) -> dict[str, Any] | None:
        parts = token.split(".")
        if len(parts) != 3:
            return None
        prefix, encoded, sig = parts
        if prefix != expected_prefix:
            return None
        expected_sig = _b64u_encode(
            hmac.new(self._sign_key, f"{prefix}.{encoded}".encode("ascii"), hashlib.sha256).digest()
        )
        if not hmac.compare_digest(sig, expected_sig):
            return None
        try:
            raw = _b64u_decode(encoded)
        except ValueError:
            return None
        return self._decode_json_bytes(raw)

    def seal_json(self, payload: dict[str, Any], *, prefix: str) -> str:
        plaintext = self._encode_json_bytes(payload)
        nonce = secrets.token_bytes(16)
        stream = self._keystream(nonce, len(plaintext))
        ciphertext = bytes(a ^ b for a, b in zip(plaintext, stream, strict=True))
        body = _b64u_encode(nonce + ciphertext)
        tag = _b64u_encode(
            hmac.new(self._sign_key, f"{prefix}.{body}".encode("ascii"), hashlib.sha256).digest()
        )
        return f"{prefix}.{body}.{tag}"

    def unseal_json(self, token: str, *, expected_prefix: str) -> dict[str, Any] | None:
        parts = token.split(".")
        if len(parts) != 3:
            return None
        prefix, body, tag = parts
        if prefix != expected_prefix:
            return None
        expected_tag = _b64u_encode(
            hmac.new(self._sign_key, f"{prefix}.{body}".encode("ascii"), hashlib.sha256).digest()
        )
        if not hmac.compare_digest(tag, expected_tag):
            return None
        try:
            raw = _b64u_decode(body)
        except ValueError:
            return None
        if len(raw) < 16:
            return None
        nonce, ciphertext = raw[:16], raw[16:]
        stream = self._keystream(nonce, len(ciphertext))
        plaintext = bytes(a ^ b for a, b in zip(ciphertext, stream, strict=True))
        return self._decode_json_bytes(plaintext)

    def derive_client_secret(self, client_id: str) -> str:
        return hmac.new(
            self._sign_key,
            f"dcr-secret:{client_id}".encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()


def _render_lms_link_page(
    *,
    oauth_email: str,
    lms_email: str,
    link_token: str,
    csrf_token: str,
    error_message: str | None = None,
    attempts_remaining: int = _MAX_LMS_LINK_ATTEMPTS,
) -> str:
    safe_oauth_email = html.escape(oauth_email, quote=True)
    safe_lms_email = html.escape(lms_email, quote=True)
    safe_link_token = html.escape(link_token, quote=True)
    safe_csrf_token = html.escape(csrf_token, quote=True)
    error_block = ""
    if error_message:
        safe_err = html.escape(error_message, quote=True)
        error_block = (
            '<div class="alert-error" role="alert">'
            f"<strong>Error:</strong> {safe_err} "
            f"(Sisa percobaan: {int(attempts_remaining)})"
            "</div>"
        )

    return f"""<!DOCTYPE html>
<html lang="id">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <link rel="icon" href="data:," />
  <title>Hubungkan Akun LMS &amp; SIAKAD STMIK-MI</title>
  <style>
    :root {{
      color-scheme: light;
      --bg-page: #F8FAFC;
      --bg-card: #FFFFFF;
      --bg-subtle: #F1F5F9;
      --text-primary: #0F172A;
      --text-secondary: #475569;
      --border-card: #CBD5E1;
      --border-input: #64748B;
      --accent: #1E3A8A;
      --accent-hover: #172554;
      --focus-ring: #1D4ED8;
      --error-bg: #FEF2F2;
      --error-border: #B91C1C;
      --error-text: #991B1B;
    }}
    * {{ box-sizing: border-box; }}
    html {{ font-size: 16px; }}
    body {{
      margin: 0;
      min-height: 100vh;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: clamp(1rem, 4vw, 2rem);
      background-color: var(--bg-page);
      color: var(--text-primary);
      font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
      line-height: 1.5;
    }}
    .card {{
      width: 100%;
      max-width: 29rem;
      background-color: var(--bg-card);
      border: 1px solid var(--border-card);
      border-radius: 10px;
      padding: clamp(1.25rem, 4vw, 2rem);
      box-shadow: 0 1px 3px rgba(15, 23, 42, 0.08);
    }}
    .org-label {{
      margin: 0 0 0.375rem 0;
      font-size: 0.875rem;
      font-weight: 600;
      color: var(--accent);
    }}
    h1 {{
      margin: 0 0 0.5rem 0;
      font-size: 1.375rem;
      line-height: 1.3;
      color: var(--text-primary);
    }}
    .subtitle {{
      margin: 0 0 1.25rem 0;
      font-size: 0.9375rem;
      color: var(--text-secondary);
    }}
    .identity-box {{
      background-color: var(--bg-subtle);
      border: 1px solid var(--border-card);
      border-radius: 6px;
      padding: 0.75rem 0.875rem;
      margin-bottom: 1.25rem;
      font-size: 0.875rem;
      color: #1E293B;
      word-break: break-word;
    }}
    .alert-error {{
      background-color: var(--error-bg);
      border: 1px solid var(--error-border);
      color: var(--error-text);
      border-radius: 6px;
      padding: 0.75rem 0.875rem;
      margin-bottom: 1rem;
      font-size: 0.9rem;
    }}
    .field {{
      margin-bottom: 1rem;
    }}
    label {{
      display: block;
      margin-bottom: 0.375rem;
      font-size: 0.9375rem;
      font-weight: 600;
      color: var(--text-primary);
    }}
    input[type="email"],
    input[type="password"] {{
      width: 100%;
      min-height: 44px;
      padding: 0.625rem 0.75rem;
      font-size: 1rem;
      color: var(--text-primary);
      background-color: var(--bg-card);
      border: 1px solid var(--border-input);
      border-radius: 6px;
    }}
    .hint {{
      margin: 0.375rem 0 0 0;
      font-size: 0.8125rem;
      color: var(--text-secondary);
    }}
    .actions {{
      display: flex;
      flex-direction: column;
      gap: 0.625rem;
      margin-top: 1.25rem;
    }}
    button {{
      width: 100%;
      min-height: 44px;
      padding: 0.625rem 1rem;
      font-size: 0.9375rem;
      font-weight: 600;
      border-radius: 6px;
      cursor: pointer;
    }}
    .btn-primary {{
      background-color: var(--accent);
      color: #FFFFFF;
      border: 1px solid var(--accent);
    }}
    .btn-primary:hover:not(:disabled) {{
      background-color: var(--accent-hover);
    }}
    .btn-primary:disabled {{
      opacity: 0.75;
      cursor: wait;
    }}
    .btn-secondary {{
      background-color: var(--bg-card);
      color: var(--text-primary);
      border: 1px solid var(--border-input);
    }}
    .btn-secondary:hover {{
      background-color: var(--bg-subtle);
    }}
    input:focus-visible,
    button:focus-visible {{
      outline: 3px solid var(--focus-ring);
      outline-offset: 2px;
    }}
    .status-note {{
      margin: 0.75rem 0 0 0;
      font-size: 0.8125rem;
      color: var(--text-secondary);
      min-height: 1.25rem;
    }}
    .footer-note {{
      margin: 1rem 0 0 0;
      font-size: 0.8125rem;
      color: var(--text-secondary);
    }}
  </style>
</head>
<body>
  <main class="card">
    <p class="org-label">STMIK Mardira Indonesia MCP</p>
    <h1>Hubungkan Akun LMS &amp; SIAKAD</h1>
    <p class="subtitle">
      Masukkan kredensial portal mahasiswa agar tool LMS dan SIAKAD dapat mengakses akun Anda secara terisolasi.
    </p>
    <div class="identity-box">
      <strong>Akun Google OAuth:</strong> {safe_oauth_email}
    </div>
    {error_block}
    <form id="lms-link-form" method="post" action="{LMS_LINK_PATH}">
      <input type="hidden" name="link_token" value="{safe_link_token}" />
      <input type="hidden" name="csrf_token" value="{safe_csrf_token}" />
      <div class="field">
        <label for="lms_email">Email LMS / SIAKAD</label>
        <input
          id="lms_email"
          name="lms_email"
          type="email"
          required
          autocomplete="username"
          value="{safe_lms_email}"
        />
        <p class="hint">
          Default mengikuti email Google OAuth Anda. Ubah jika email portal LMS kampus berbeda.
        </p>
      </div>
      <div class="field">
        <label for="lms_password">Password LMS / SIAKAD</label>
        <input
          id="lms_password"
          name="lms_password"
          type="password"
          autocomplete="current-password"
          placeholder="Masukkan password portal LMS"
        />
        <p class="hint">
          Password diverifikasi ke portal kampus lalu disimpan terenkripsi AES-256-GCM khusus akun Anda.
        </p>
      </div>
      <div class="actions">
        <button id="btn-submit" class="btn-primary" type="submit" name="action" value="connect">
          Verifikasi &amp; Hubungkan Akun
        </button>
        <button id="btn-skip" class="btn-secondary" type="submit" name="action" value="skip" formnovalidate>
          Lewati dulu (login nanti lewat chat tool)
        </button>
      </div>
      <p id="status-note" class="status-note" aria-live="polite"></p>
    </form>
    <p class="footer-note">
      Anda tetap dapat memperbarui atau menghapus kredensial tersimpan kapan saja melalui tool
      <code>lms_login_credentials</code> atau <code>lms_logout</code>.
    </p>
  </main>
  <script>
    (function () {{
      var form = document.getElementById("lms-link-form");
      var submitBtn = document.getElementById("btn-submit");
      var skipBtn = document.getElementById("btn-skip");
      var statusNote = document.getElementById("status-note");
      var clickedAction = "connect";
      if (submitBtn) {{
        submitBtn.addEventListener("click", function () {{ clickedAction = "connect"; }});
      }}
      if (skipBtn) {{
        skipBtn.addEventListener("click", function () {{ clickedAction = "skip"; }});
      }}
      if (form) {{
        form.addEventListener("submit", function () {{
          if (clickedAction === "connect" && submitBtn) {{
            submitBtn.disabled = true;
            submitBtn.textContent = "Memverifikasi ke LMS & SIAKAD...";
            if (statusNote) {{
              statusNote.textContent = "Sedang menghubungi portal STMIK-MI, mohon tunggu...";
            }}
          }} else if (statusNote) {{
            statusNote.textContent = "Melanjutkan ke aplikasi AI...";
          }}
        }});
      }}
    }})();
  </script>
</body>
</html>"""


class GoogleProxyOAuthProvider(
    OAuthAuthorizationServerProvider[_IssuedAuthCode, _IssuedRefreshToken, _IssuedAccessToken]
):
    """Public multi-tenant OAuth 2.1 provider using Google Sign-In and PostgreSQL."""

    def __init__(self, settings: Settings, *, db: AppDatabase | None = None) -> None:
        if not settings.oauth_enabled:
            raise ValueError("Google OAuth settings are not configured.")
        settings.validate_http_security(require_database_for_oauth=(db is None))

        self.settings = settings
        assert settings.mcp_public_url is not None
        assert settings.mcp_oauth_signing_secret is not None

        self.public_url = settings.mcp_public_url
        self.resource_server_url = f"{self.public_url}{settings.mcp_path}"
        self.google_callback_url = f"{self.public_url}{GOOGLE_CALLBACK_PATH}"
        self.codec = _SealedTokenCodec(settings.mcp_oauth_signing_secret)
        self.db: AppDatabase = db if db is not None else PostgresDatabase(settings)

    def _build_static_client(self) -> _StaticClientInformation | None:
        if not self.settings.mcp_oauth_client_id or not self.settings.mcp_oauth_client_secret:
            return None
        return _StaticClientInformation(
            client_id=self.settings.mcp_oauth_client_id,
            client_secret=self.settings.mcp_oauth_client_secret,
            token_endpoint_auth_method="client_secret_post",
            grant_types=["authorization_code", "refresh_token"],
            response_types=["code"],
            scope=" ".join(DEFAULT_OAUTH_SCOPES),
            allowed_exact_uris=tuple(self.settings.mcp_oauth_client_redirect_uris),
        )

    def issue_dynamic_client(
        self, metadata: OAuthClientMetadata, *, secret_expiry_seconds: int | None = None
    ) -> OAuthClientInformationFull:
        """Mint a stateless HMAC-signed client_id and derived client_secret for DCR."""
        redirect_uris = metadata.redirect_uris or []
        for uri in redirect_uris:
            if not _is_allowed_redirect_uri(uri):
                raise RegistrationError(
                    error="invalid_redirect_uri",
                    error_description="Redirect URIs must use HTTPS or localhost HTTP.",
                )

        now = int(time.time())
        payload = {
            "jti": secrets.token_urlsafe(10),
            "iat": now,
            "ru": [str(uri) for uri in redirect_uris],
            "am": metadata.token_endpoint_auth_method or "client_secret_post",
            "gt": list(metadata.grant_types),
            "rt": list(metadata.response_types),
            "sc": metadata.scope,
            "at": metadata.application_type,
            "exp": (now + secret_expiry_seconds) if secret_expiry_seconds else 0,
        }
        client_id = self.codec.sign_json(payload, prefix="dcr")
        client_secret = (
            None
            if payload["am"] == "none"
            else self.codec.derive_client_secret(client_id)
        )
        secret_expires_at = None if client_secret is None else int(payload["exp"])

        return OAuthClientInformationFull.model_validate(
            {
                **metadata.model_dump(),
                "client_id": client_id,
                "client_id_issued_at": now,
                "client_secret": client_secret,
                "client_secret_expires_at": secret_expires_at,
            }
        )

    async def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        static_client = self._build_static_client()
        if static_client is not None and hmac.compare_digest(client_id, static_client.client_id):
            return static_client

        if not self.settings.mcp_oauth_dcr_enabled:
            return None

        payload = self.codec.verify_json(client_id, expected_prefix="dcr")
        if payload is None:
            return None

        auth_method = payload.get("am") or "client_secret_post"
        client_secret = (
            None
            if auth_method == "none"
            else self.codec.derive_client_secret(client_id)
        )
        secret_exp = payload.get("exp")
        return _DynamicClientInformation.model_validate(
            {
                "client_id": client_id,
                "client_id_issued_at": payload.get("iat"),
                "client_secret": client_secret,
                "client_secret_expires_at": None if client_secret is None else int(secret_exp or 0),
                "redirect_uris": payload.get("ru") or [],
                "token_endpoint_auth_method": auth_method,
                "grant_types": payload.get("gt") or ["authorization_code", "refresh_token"],
                "response_types": payload.get("rt") or ["code"],
                "scope": payload.get("sc"),
                "application_type": payload.get("at") or "native",
            }
        )

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        if not self.settings.mcp_oauth_dcr_enabled:
            raise RegistrationError(
                error="invalid_client_metadata",
                error_description="Dynamic client registration is disabled.",
            )

    def _validate_target_resource(self, requested_resource: str | None) -> str:
        if requested_resource is not None:
            normalized = _normalize_url_key(requested_resource)
            allowed = {
                _normalize_url_key(self.resource_server_url),
                _normalize_url_key(self.public_url),
            }
            if normalized not in allowed:
                raise AuthorizeError(
                    error="invalid_target",
                    error_description="Requested resource does not match this MCP server.",
                )
        return self.resource_server_url

    async def authorize(
        self, client: OAuthClientInformationFull, params: AuthorizationParams
    ) -> str:
        resource = self._validate_target_resource(params.resource)
        scopes = params.scopes if params.scopes is not None else list(DEFAULT_OAUTH_SCOPES)

        upstream_verifier = secrets.token_urlsafe(48)
        digest = hashlib.sha256(upstream_verifier.encode("ascii")).digest()
        upstream_challenge = _b64u_encode(digest)

        now = int(time.time())
        pending_payload = {
            "jti": secrets.token_urlsafe(12),
            "cid": client.client_id,
            "st": params.state,
            "sc": scopes,
            "cc": params.code_challenge,
            "ru": str(params.redirect_uri),
            "rue": params.redirect_uri_provided_explicitly,
            "res": resource,
            "uv": upstream_verifier,
            "exp": now + _PENDING_AUTH_TTL_SECONDS,
        }
        sealed_state = self.codec.seal_json(pending_payload, prefix="gst")

        query = urlencode(
            {
                "client_id": self.settings.google_client_id,
                "redirect_uri": self.google_callback_url,
                "response_type": "code",
                "scope": "openid email profile",
                "state": sealed_state,
                "code_challenge": upstream_challenge,
                "code_challenge_method": "S256",
                "access_type": "online",
                "prompt": "select_account",
            }
        )
        return f"{GOOGLE_AUTH_URL}?{query}"

    def _issue_mcp_code_redirect(
        self,
        *,
        user_id: int,
        oauth_email: str,
        client_id: str,
        scopes: list[str],
        code_challenge: str,
        redirect_uri: str,
        redirect_uri_explicit: bool,
        resource: str,
        client_state: str | None,
    ) -> RedirectResponse:
        now = int(time.time())
        code_payload = {
            "jti": secrets.token_urlsafe(16),
            "uid": user_id,
            "cid": client_id,
            "sub": oauth_email,
            "sc": scopes,
            "cc": code_challenge,
            "ru": redirect_uri,
            "rue": bool(redirect_uri_explicit),
            "res": resource,
            "exp": now + _AUTH_CODE_TTL_SECONDS,
        }
        mcp_code = self.codec.seal_json(code_payload, prefix="mc")
        return RedirectResponse(
            url=construct_redirect_uri(redirect_uri, code=mcp_code, state=client_state),
            status_code=302,
            headers={"Cache-Control": "no-store"},
        )

    async def handle_google_callback(self, request: Request) -> Response:
        """Complete Google OAuth callback, upsert public user, and redirect or link LMS."""
        raw_state = request.query_params.get("state") or ""
        pending = self.codec.unseal_json(raw_state, expected_prefix="gst")
        now = int(time.time())
        if pending is None or int(pending.get("exp") or 0) < now:
            return JSONResponse(
                {
                    "error": "invalid_request",
                    "error_description": "Invalid or expired OAuth state.",
                },
                status_code=400,
                headers={"Cache-Control": "no-store"},
            )

        state_jti = str(pending.get("jti") or "")
        consumed = await self.db.consume_jti("state", state_jti, int(pending["exp"]))
        if not consumed:
            return JSONResponse(
                {
                    "error": "invalid_request",
                    "error_description": "OAuth state has already been used.",
                },
                status_code=400,
                headers={"Cache-Control": "no-store"},
            )

        redirect_uri = str(pending["ru"])
        client_state = pending.get("st")

        google_error = request.query_params.get("error")
        if google_error:
            return RedirectResponse(
                url=construct_redirect_uri(
                    redirect_uri,
                    error="access_denied",
                    error_description=request.query_params.get("error_description") or google_error,
                    state=client_state,
                ),
                status_code=302,
                headers={"Cache-Control": "no-store"},
            )

        google_code = request.query_params.get("code")
        if not google_code:
            return RedirectResponse(
                url=construct_redirect_uri(
                    redirect_uri,
                    error="server_error",
                    error_description="Missing authorization code from Google.",
                    state=client_state,
                ),
                status_code=302,
                headers={"Cache-Control": "no-store"},
            )

        try:
            identity = await self._exchange_google_identity(
                google_code=google_code,
                code_verifier=str(pending["uv"]),
            )
        except PermissionError as exc:
            return RedirectResponse(
                url=construct_redirect_uri(
                    redirect_uri,
                    error="access_denied",
                    error_description=str(exc),
                    state=client_state,
                ),
                status_code=302,
                headers={"Cache-Control": "no-store"},
            )
        except RuntimeError as exc:
            return RedirectResponse(
                url=construct_redirect_uri(
                    redirect_uri,
                    error="server_error",
                    error_description=str(exc),
                    state=client_state,
                ),
                status_code=302,
                headers={"Cache-Control": "no-store"},
            )

        user = await self.db.upsert_oauth_user(
            identity["email"],
            google_sub=identity.get("sub"),
            display_name=identity.get("name"),
        )

        if user.has_lms_password:
            return self._issue_mcp_code_redirect(
                user_id=user.id,
                oauth_email=user.oauth_email,
                client_id=str(pending["cid"]),
                scopes=list(pending["sc"]),
                code_challenge=str(pending["cc"]),
                redirect_uri=redirect_uri,
                redirect_uri_explicit=bool(pending["rue"]),
                resource=str(pending["res"]),
                client_state=client_state,
            )

        link_payload = {
            "jti": secrets.token_urlsafe(16),
            "uid": user.id,
            "oe": user.oauth_email,
            "le": user.lms_email or user.oauth_email,
            "cid": pending["cid"],
            "st": client_state,
            "sc": pending["sc"],
            "cc": pending["cc"],
            "ru": redirect_uri,
            "rue": bool(pending["rue"]),
            "res": pending["res"],
            "att": 0,
            "exp": now + _LMS_LINK_TTL_SECONDS,
        }
        sealed_link = self.codec.seal_json(link_payload, prefix="lt")
        target = f"{LMS_LINK_PATH}?{urlencode({'lt': sealed_link})}"
        return RedirectResponse(
            url=target,
            status_code=303,
            headers={"Cache-Control": "no-store"},
        )

    def _is_https_request(self, request: Request) -> bool:
        if request.url.scheme == "https":
            return True
        if request.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower() == "https":
            return True
        host = (request.url.hostname or "").lower()
        return self.public_url.startswith("https://") and host not in {
            "testserver",
            "localhost",
            "127.0.0.1",
            "::1",
        }

    def _build_link_html_response(
        self,
        *,
        request: Request,
        link_payload: dict[str, Any],
        link_token: str,
        lms_email: str,
        error_message: str | None = None,
        status_code: int = 200,
    ) -> HTMLResponse:
        csrf_token = secrets.token_urlsafe(24)
        body = _render_lms_link_page(
            oauth_email=str(link_payload["oe"]),
            lms_email=lms_email,
            link_token=link_token,
            csrf_token=csrf_token,
            error_message=error_message,
            attempts_remaining=max(0, _MAX_LMS_LINK_ATTEMPTS - int(link_payload.get("att") or 0)),
        )
        response = HTMLResponse(
            content=body,
            status_code=status_code,
            headers=_NO_STORE_HTML_HEADERS,
        )
        response.set_cookie(
            key=LMS_LINK_CSRF_COOKIE,
            value=csrf_token,
            max_age=_LMS_LINK_TTL_SECONDS,
            path=LMS_LINK_PATH,
            httponly=True,
            secure=self._is_https_request(request),
            samesite="lax",
        )
        return response

    async def handle_lms_link_get(self, request: Request) -> Response:
        """Render the HTTPS LMS/SIAKAD linking form for a newly authenticated OAuth user."""
        raw_lt = request.query_params.get("lt") or ""
        link_payload = self.codec.unseal_json(raw_lt, expected_prefix="lt")
        now = int(time.time())
        if link_payload is None or int(link_payload.get("exp") or 0) < now:
            return JSONResponse(
                {
                    "error": "invalid_request",
                    "error_description": "Invalid or expired LMS linking session.",
                },
                status_code=400,
                headers={"Cache-Control": "no-store"},
            )

        lt_jti = str(link_payload.get("jti") or "")
        if await self.db.is_jti_consumed("link", lt_jti):
            return JSONResponse(
                {
                    "error": "invalid_request",
                    "error_description": "LMS linking session has already completed.",
                },
                status_code=400,
                headers={"Cache-Control": "no-store"},
            )

        return self._build_link_html_response(
            request=request,
            link_payload=link_payload,
            link_token=raw_lt,
            lms_email=str(link_payload.get("le") or link_payload["oe"]),
        )

    async def handle_lms_link_post(self, request: Request) -> Response:
        """Verify submitted LMS/SIAKAD credentials, store encrypted in DB, or skip to MCP redirect."""
        form = await request.form()
        raw_lt = str(form.get("link_token") or "")
        form_csrf = str(form.get("csrf_token") or "")
        cookie_csrf = request.cookies.get(LMS_LINK_CSRF_COOKIE) or ""

        link_payload = self.codec.unseal_json(raw_lt, expected_prefix="lt")
        now = int(time.time())
        if link_payload is None or int(link_payload.get("exp") or 0) < now:
            return JSONResponse(
                {
                    "error": "invalid_request",
                    "error_description": "Invalid or expired LMS linking session.",
                },
                status_code=400,
                headers={"Cache-Control": "no-store"},
            )

        if (
            not form_csrf
            or not cookie_csrf
            or not hmac.compare_digest(form_csrf, cookie_csrf)
        ):
            return JSONResponse(
                {
                    "error": "invalid_request",
                    "error_description": "Invalid CSRF verification token.",
                },
                status_code=403,
                headers={"Cache-Control": "no-store"},
            )

        lt_jti = str(link_payload.get("jti") or "")
        lt_exp = int(link_payload["exp"])
        if await self.db.is_jti_consumed("link", lt_jti):
            return JSONResponse(
                {
                    "error": "invalid_request",
                    "error_description": "LMS linking session has already completed.",
                },
                status_code=400,
                headers={"Cache-Control": "no-store"},
            )

        user_id = int(link_payload["uid"])
        oauth_email = str(link_payload["oe"])
        redirect_uri = str(link_payload["ru"])
        client_state = link_payload.get("st")
        action = str(form.get("action") or "connect").strip().lower()

        if action == "skip":
            if not await self.db.consume_jti("link", lt_jti, lt_exp):
                return JSONResponse(
                    {
                        "error": "invalid_request",
                        "error_description": "LMS linking session has already completed.",
                    },
                    status_code=400,
                    headers={"Cache-Control": "no-store"},
                )
            resp = self._issue_mcp_code_redirect(
                user_id=user_id,
                oauth_email=oauth_email,
                client_id=str(link_payload["cid"]),
                scopes=list(link_payload["sc"]),
                code_challenge=str(link_payload["cc"]),
                redirect_uri=redirect_uri,
                redirect_uri_explicit=bool(link_payload["rue"]),
                resource=str(link_payload["res"]),
                client_state=client_state,
            )
            resp.delete_cookie(LMS_LINK_CSRF_COOKIE, path=LMS_LINK_PATH)
            return resp

        submitted_email = str(form.get("lms_email") or oauth_email).strip().lower()
        submitted_password = str(form.get("lms_password") or "")
        if "@" not in submitted_email or not submitted_password:
            return self._build_link_html_response(
                request=request,
                link_payload=link_payload,
                link_token=raw_lt,
                lms_email=submitted_email or oauth_email,
                error_message="Email LMS dan password wajib diisi.",
                status_code=400,
            )

        attempts = int(link_payload.get("att") or 0)
        if attempts >= _MAX_LMS_LINK_ATTEMPTS:
            await self.db.consume_jti("link", lt_jti, lt_exp)
            return RedirectResponse(
                url=construct_redirect_uri(
                    redirect_uri,
                    error="access_denied",
                    error_description="Too many failed LMS verification attempts.",
                    state=client_state,
                ),
                status_code=302,
                headers={"Cache-Control": "no-store"},
            )

        user_store = PostgresAsyncSessionStore(self.db, user_id)
        lms_client = LmsClient(self.settings, user_store)
        siakad_client = SiakadClient(self.settings, user_store)
        try:
            await lms_client.login_with_credentials(submitted_email, submitted_password)
            try:
                await siakad_client.login_with_credentials(submitted_email, submitted_password)
            except LmsError:
                # LMS succeeded; SIAKAD can still auto-reauth later with saved credentials.
                pass
        except LmsError as exc:
            next_attempts = attempts + 1
            if next_attempts >= _MAX_LMS_LINK_ATTEMPTS:
                await self.db.consume_jti("link", lt_jti, lt_exp)
                return RedirectResponse(
                    url=construct_redirect_uri(
                        redirect_uri,
                        error="access_denied",
                        error_description="Too many failed LMS verification attempts.",
                        state=client_state,
                    ),
                    status_code=302,
                    headers={"Cache-Control": "no-store"},
                )
            updated_payload = {
                **link_payload,
                "le": submitted_email,
                "att": next_attempts,
            }
            updated_lt = self.codec.seal_json(updated_payload, prefix="lt")
            return self._build_link_html_response(
                request=request,
                link_payload=updated_payload,
                link_token=updated_lt,
                lms_email=submitted_email,
                error_message=f"Login LMS gagal: {exc}",
                status_code=400,
            )
        finally:
            await lms_client.aclose()
            await siakad_client.aclose()

        if not await self.db.consume_jti("link", lt_jti, lt_exp):
            return JSONResponse(
                {
                    "error": "invalid_request",
                    "error_description": "LMS linking session has already completed.",
                },
                status_code=400,
                headers={"Cache-Control": "no-store"},
            )

        await self.db.set_user_lms_credentials(user_id, submitted_email, submitted_password)
        resp = self._issue_mcp_code_redirect(
            user_id=user_id,
            oauth_email=oauth_email,
            client_id=str(link_payload["cid"]),
            scopes=list(link_payload["sc"]),
            code_challenge=str(link_payload["cc"]),
            redirect_uri=redirect_uri,
            redirect_uri_explicit=bool(link_payload["rue"]),
            resource=str(link_payload["res"]),
            client_state=client_state,
        )
        resp.delete_cookie(LMS_LINK_CSRF_COOKIE, path=LMS_LINK_PATH)
        return resp

    async def _exchange_google_identity(
        self, *, google_code: str, code_verifier: str
    ) -> dict[str, str | None]:
        async with httpx.AsyncClient(timeout=15.0) as http:
            try:
                token_resp = await http.post(
                    GOOGLE_TOKEN_URL,
                    data={
                        "code": google_code,
                        "client_id": self.settings.google_client_id,
                        "client_secret": self.settings.google_client_secret,
                        "redirect_uri": self.google_callback_url,
                        "grant_type": "authorization_code",
                        "code_verifier": code_verifier,
                    },
                )
            except httpx.HTTPError as exc:
                raise RuntimeError("Failed contacting Google token endpoint.") from exc

            if token_resp.status_code != 200:
                raise RuntimeError(
                    f"Google token exchange failed with HTTP {token_resp.status_code}."
                )

            token_json = token_resp.json()
            google_access_token = token_json.get("access_token")
            if not isinstance(google_access_token, str) or not google_access_token:
                raise RuntimeError("Google token response did not include an access_token.")

            try:
                userinfo_resp = await http.get(
                    GOOGLE_USERINFO_URL,
                    headers={"Authorization": f"Bearer {google_access_token}"},
                )
            except httpx.HTTPError as exc:
                raise RuntimeError("Failed contacting Google userinfo endpoint.") from exc

            if userinfo_resp.status_code != 200:
                raise RuntimeError(
                    f"Google userinfo request failed with HTTP {userinfo_resp.status_code}."
                )

            userinfo = userinfo_resp.json()

        email = str(userinfo.get("email") or "").strip().lower()
        email_verified = userinfo.get("email_verified") is True
        if not email or not email_verified:
            raise PermissionError("Google account email is missing or unverified.")
        sub = str(userinfo.get("sub") or "").strip() or None
        name = str(userinfo.get("name") or "").strip() or None
        return {"email": email, "sub": sub, "name": name}

    async def load_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: str
    ) -> _IssuedAuthCode | None:
        payload = self.codec.unseal_json(authorization_code, expected_prefix="mc")
        if payload is None:
            return None

        jti = str(payload.get("jti") or "")
        if not jti or await self.db.is_jti_consumed("code", jti):
            return None
        if payload.get("cid") != client.client_id:
            return None

        return _IssuedAuthCode(
            code=authorization_code,
            jti=jti,
            user_id=int(payload["uid"]) if payload.get("uid") is not None else None,
            scopes=list(payload.get("sc") or DEFAULT_OAUTH_SCOPES),
            expires_at=float(payload["exp"]),
            client_id=str(payload["cid"]),
            code_challenge=str(payload["cc"]),
            redirect_uri=AnyUrl(str(payload["ru"])),
            redirect_uri_provided_explicitly=bool(payload["rue"]),
            resource=payload.get("res") or self.resource_server_url,
            subject=payload.get("sub"),
        )

    def _issue_tokens(
        self,
        *,
        client_id: str,
        scopes: list[str],
        resource: str | None,
        subject: str | None,
        user_id: int | None,
    ) -> OAuthToken:
        now = int(time.time())
        target_resource = resource or self.resource_server_url
        access_exp = now + self.settings.mcp_oauth_access_ttl_seconds
        refresh_exp = now + self.settings.mcp_oauth_refresh_ttl_seconds

        access_token = self.codec.sign_json(
            {
                "typ": "at",
                "jti": secrets.token_urlsafe(16),
                "cid": client_id,
                "sub": subject,
                "uid": user_id,
                "sc": scopes,
                "res": target_resource,
                "iat": now,
                "exp": access_exp,
            },
            prefix="at",
        )
        refresh_token = self.codec.sign_json(
            {
                "typ": "rt",
                "jti": secrets.token_urlsafe(16),
                "cid": client_id,
                "sub": subject,
                "uid": user_id,
                "sc": scopes,
                "res": target_resource,
                "iat": now,
                "exp": refresh_exp,
            },
            prefix="rt",
        )
        return OAuthToken(
            access_token=access_token,
            token_type="Bearer",
            expires_in=self.settings.mcp_oauth_access_ttl_seconds,
            scope=" ".join(scopes) if scopes else None,
            refresh_token=refresh_token,
        )

    async def exchange_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: _IssuedAuthCode
    ) -> OAuthToken:
        consumed = await self.db.consume_jti(
            "code",
            authorization_code.jti,
            int(authorization_code.expires_at),
        )
        if not consumed:
            raise TokenError(
                error="invalid_grant",
                error_description="authorization code has already been used",
            )

        return self._issue_tokens(
            client_id=client.client_id,
            scopes=authorization_code.scopes,
            resource=authorization_code.resource,
            subject=authorization_code.subject,
            user_id=authorization_code.user_id,
        )

    async def load_refresh_token(
        self, client: OAuthClientInformationFull, refresh_token: str
    ) -> _IssuedRefreshToken | None:
        payload = self.codec.verify_json(refresh_token, expected_prefix="rt")
        if payload is None or payload.get("typ") != "rt":
            return None

        jti = str(payload.get("jti") or "")
        if not jti or await self.db.is_jti_consumed("revoked", jti):
            return None
        if payload.get("cid") != client.client_id:
            return None

        return _IssuedRefreshToken(
            token=refresh_token,
            jti=jti,
            user_id=int(payload["uid"]) if payload.get("uid") is not None else None,
            client_id=str(payload["cid"]),
            scopes=list(payload.get("sc") or DEFAULT_OAUTH_SCOPES),
            expires_at=int(payload["exp"]),
            resource=payload.get("res") or self.resource_server_url,
            subject=payload.get("sub"),
        )

    async def exchange_refresh_token(
        self,
        client: OAuthClientInformationFull,
        refresh_token: _IssuedRefreshToken,
        scopes: list[str],
    ) -> OAuthToken:
        exp = refresh_token.expires_at or (
            int(time.time()) + self.settings.mcp_oauth_refresh_ttl_seconds
        )
        revoked_now = await self.db.consume_jti("revoked", refresh_token.jti, exp)
        if not revoked_now:
            raise TokenError(
                error="invalid_grant",
                error_description="refresh token has been revoked",
            )
        return self._issue_tokens(
            client_id=client.client_id,
            scopes=scopes,
            resource=refresh_token.resource,
            subject=refresh_token.subject,
            user_id=refresh_token.user_id,
        )

    async def load_access_token(self, token: str) -> _IssuedAccessToken | None:
        payload = self.codec.verify_json(token, expected_prefix="at")
        if payload is None or payload.get("typ") != "at":
            return None

        jti = str(payload.get("jti") or "")
        if not jti or await self.db.is_jti_consumed("revoked", jti):
            return None

        now = int(time.time())
        exp = int(payload.get("exp") or 0)
        if exp < now:
            return None

        uid = int(payload["uid"]) if payload.get("uid") is not None else None
        subject = payload.get("sub")
        return _IssuedAccessToken(
            token=token,
            jti=jti,
            client_id=str(payload["cid"]),
            scopes=list(payload.get("sc") or DEFAULT_OAUTH_SCOPES),
            expires_at=exp,
            resource=payload.get("res") or self.resource_server_url,
            subject=subject,
            claims={
                "iss": self.public_url,
                "uid": uid,
                "email": subject,
            },
        )

    async def revoke_token(self, token: _IssuedAccessToken | _IssuedRefreshToken) -> None:
        exp = token.expires_at or (
            int(time.time()) + self.settings.mcp_oauth_refresh_ttl_seconds
        )
        await self.db.consume_jti("revoked", token.jti, exp)


class StatelessRegistrationHandler:
    """RFC 7591 registration endpoint backed by stateless HMAC-signed client credentials."""

    def __init__(
        self,
        provider: GoogleProxyOAuthProvider,
        options: ClientRegistrationOptions,
    ) -> None:
        self.provider = provider
        self.options = options

    async def handle(self, request: Request) -> Response:
        try:
            body = await request.body()
            raw_json = json.loads(body)
            if isinstance(raw_json, dict):
                cleaned = {k: v for k, v in raw_json.items() if v is not None}
                if isinstance(cleaned.get("scope"), str) and not cleaned["scope"].strip():
                    cleaned.pop("scope")
                client_metadata = OAuthClientMetadata.model_validate(cleaned)
            else:
                client_metadata = OAuthClientMetadata.model_validate(raw_json)
        except (ValueError, ValidationError) as validation_error:
            detail = (
                stringify_pydantic_error(validation_error)
                if isinstance(validation_error, ValidationError)
                else "Request body must be valid JSON."
            )
            return PydanticJSONResponse(
                content={"error": "invalid_client_metadata", "error_description": detail},
                status_code=400,
            )

        if client_metadata.token_endpoint_auth_method is None:
            client_metadata.token_endpoint_auth_method = "client_secret_post"
        if client_metadata.token_endpoint_auth_method == "private_key_jwt":
            return PydanticJSONResponse(
                content={
                    "error": "invalid_client_metadata",
                    "error_description": "token_endpoint_auth_method 'private_key_jwt' is not supported",
                },
                status_code=400,
            )

        requested_scopes = client_metadata.scope.split() if client_metadata.scope else []
        if self.options.valid_scopes is not None:
            valid_scopes = set(self.options.valid_scopes)
            invalid = set(requested_scopes) - valid_scopes
            if invalid:
                return PydanticJSONResponse(
                    content={
                        "error": "invalid_client_metadata",
                        "error_description": "Requested scopes are not valid: "
                        + ", ".join(sorted(invalid)),
                    },
                    status_code=400,
                )
        merged_scopes = list(dict.fromkeys([*requested_scopes, *(self.options.default_scopes or [])]))
        if merged_scopes:
            client_metadata.scope = " ".join(merged_scopes)

        if "authorization_code" not in client_metadata.grant_types:
            return PydanticJSONResponse(
                content={
                    "error": "invalid_client_metadata",
                    "error_description": "grant_types must include 'authorization_code'",
                },
                status_code=400,
            )

        if JWT_BEARER_GRANT_TYPE in client_metadata.grant_types:
            return PydanticJSONResponse(
                content={
                    "error": "invalid_client_metadata",
                    "error_description": f"grant_types must not include '{JWT_BEARER_GRANT_TYPE}'",
                },
                status_code=400,
            )

        if "code" not in client_metadata.response_types:
            return PydanticJSONResponse(
                content={
                    "error": "invalid_client_metadata",
                    "error_description": "response_types must include 'code'",
                },
                status_code=400,
            )

        try:
            client_info = self.provider.issue_dynamic_client(
                client_metadata,
                secret_expiry_seconds=self.options.client_secret_expiry_seconds,
            )
        except RegistrationError as exc:
            return PydanticJSONResponse(
                content={"error": exc.error, "error_description": exc.error_description},
                status_code=400,
            )

        return PydanticJSONResponse(content=client_info, status_code=201)


class DualTokenVerifier(TokenVerifier):
    """Accept both OAuth 2.1 access tokens and optional static MCP_AUTH_TOKEN."""

    def __init__(self, provider: GoogleProxyOAuthProvider, settings: Settings) -> None:
        self.provider = provider
        self._static_bytes = (
            settings.mcp_auth_token.encode("utf-8") if settings.mcp_auth_token else None
        )

    async def verify_token(self, token: str) -> AccessToken | None:
        if self._static_bytes is not None and token:
            if hmac.compare_digest(token.encode("utf-8"), self._static_bytes):
                return AccessToken(
                    token=token,
                    client_id="static-bearer",
                    scopes=list(DEFAULT_OAUTH_SCOPES),
                    resource=self.provider.resource_server_url,
                    subject="static-bearer",
                    claims={"iss": self.provider.public_url, "uid": None},
                )
        return await self.provider.load_access_token(token)
