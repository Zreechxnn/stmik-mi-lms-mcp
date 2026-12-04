"""Authenticated field-level encryption (AES-256-GCM) and signed token helpers."""

from __future__ import annotations

import base64
import json
import os
import time
import zlib
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

_TOKEN_VERSION = "v1"
_NONCE_SIZE = 12


def _b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _b64u_decode(text: str) -> bytes:
    padding = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + padding)


class SecretBox:
    """AES-256-GCM authenticated encryption wrapper with per-record AAD binding."""

    def __init__(self, secret: str) -> None:
        cleaned = secret.strip()
        if len(cleaned) < 16:
            raise ValueError("Encryption secret must be at least 16 characters long.")
        key_bytes = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=b"stmik-mi-lms-mcp:secretbox:v1",
            info=b"aes-256-gcm",
        ).derive(cleaned.encode("utf-8"))
        self._aesgcm = AESGCM(key_bytes)

    def encrypt_text(self, plaintext: str, *, aad: str) -> str:
        """Encrypt a UTF-8 string bound to the supplied AAD context."""
        nonce = os.urandom(_NONCE_SIZE)
        ciphertext = self._aesgcm.encrypt(
            nonce,
            plaintext.encode("utf-8"),
            aad.encode("utf-8"),
        )
        return f"{_TOKEN_VERSION}.{_b64u_encode(nonce + ciphertext)}"

    def decrypt_text(self, token: str, *, aad: str) -> str:
        """Decrypt and authenticate a ciphertext token against the expected AAD."""
        version, sep, body = token.partition(".")
        if not sep or version != _TOKEN_VERSION or not body:
            raise ValueError("Unsupported ciphertext format.")
        try:
            raw = _b64u_decode(body)
        except ValueError as exc:
            raise ValueError("Malformed ciphertext encoding.") from exc
        if len(raw) <= _NONCE_SIZE:
            raise ValueError("Truncated ciphertext payload.")
        nonce, ciphertext = raw[:_NONCE_SIZE], raw[_NONCE_SIZE:]
        try:
            plaintext = self._aesgcm.decrypt(nonce, ciphertext, aad.encode("utf-8"))
        except InvalidTag as exc:
            raise ValueError("Ciphertext authentication failed.") from exc
        return plaintext.decode("utf-8")

    def encrypt_json(self, payload: dict[str, Any], *, aad: str) -> str:
        """Serialize, optionally compress, and encrypt a JSON dictionary."""
        raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        compressed = b"\x01" + zlib.compress(raw, level=9)
        data = compressed if len(compressed) < len(raw) else b"\x00" + raw
        nonce = os.urandom(_NONCE_SIZE)
        ciphertext = self._aesgcm.encrypt(nonce, data, aad.encode("utf-8"))
        return f"{_TOKEN_VERSION}.{_b64u_encode(nonce + ciphertext)}"

    def decrypt_json(self, token: str, *, aad: str) -> dict[str, Any]:
        """Decrypt and deserialize an encrypted JSON payload."""
        version, sep, body = token.partition(".")
        if not sep or version != _TOKEN_VERSION or not body:
            raise ValueError("Unsupported ciphertext format.")
        try:
            raw = _b64u_decode(body)
        except ValueError as exc:
            raise ValueError("Malformed ciphertext encoding.") from exc
        if len(raw) <= _NONCE_SIZE:
            raise ValueError("Truncated ciphertext payload.")
        nonce, ciphertext = raw[:_NONCE_SIZE], raw[_NONCE_SIZE:]
        try:
            data = self._aesgcm.decrypt(nonce, ciphertext, aad.encode("utf-8"))
        except InvalidTag as exc:
            raise ValueError("Ciphertext authentication failed.") from exc
        if not data:
            raise ValueError("Empty decrypted JSON payload.")
        if data[0] == 1:
            raw_json = zlib.decompress(data[1:])
        elif data[0] == 0:
            raw_json = data[1:]
        else:
            raw_json = data
        decoded = json.loads(raw_json.decode("utf-8"))
        if not isinstance(decoded, dict):
            raise ValueError("Decrypted payload must be a JSON object.")
        return decoded

    def sign_download_token(self, payload: dict[str, Any], *, ttl_seconds: int = 900) -> str:
        """Create an encrypted, expiring download token for /downloads/{token}."""
        now = int(time.time())
        body = {**payload, "iat": now, "exp": now + ttl_seconds}
        return self.encrypt_json(body, aad="download-token:v1")

    def verify_download_token(self, token: str) -> dict[str, Any] | None:
        """Decrypt and validate expiry of a download token."""
        try:
            payload = self.decrypt_json(token, aad="download-token:v1")
        except (ValueError, zlib.error, UnicodeDecodeError):
            return None
        if int(payload.get("exp") or 0) < int(time.time()):
            return None
        return payload

    def sign_upload_token(self, payload: dict[str, Any], *, ttl_seconds: int = 900) -> str:
        """Create an encrypted, expiring upload token for /assignment-upload."""
        now = int(time.time())
        body = {**payload, "iat": now, "exp": now + ttl_seconds}
        return self.encrypt_json(body, aad="assignment-upload-token:v1")

    def verify_upload_token(self, token: str) -> dict[str, Any] | None:
        """Decrypt and validate expiry of an assignment upload token."""
        try:
            payload = self.decrypt_json(token, aad="assignment-upload-token:v1")
        except (ValueError, zlib.error, UnicodeDecodeError):
            return None
        if int(payload.get("exp") or 0) < int(time.time()):
            return None
        return payload
