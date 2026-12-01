"""Tests for AES-256-GCM SecretBox encryption, AAD isolation, and download tokens."""

from __future__ import annotations

import time

import pytest

from stmik_mi_lms_mcp.crypto import SecretBox


def test_secret_box_round_trip_and_aad_isolation() -> None:
    box = SecretBox("super-secret-encryption-key-0123456789")
    token = box.encrypt_text("my-lms-password", aad="user:1:lms_password")
    assert token.startswith("v1.")
    assert "my-lms-password" not in token

    assert box.decrypt_text(token, aad="user:1:lms_password") == "my-lms-password"

    # Cross-user or cross-field AAD mismatch must fail authentication
    with pytest.raises(ValueError, match="authentication failed"):
        box.decrypt_text(token, aad="user:2:lms_password")

    with pytest.raises(ValueError, match="authentication failed"):
        box.decrypt_text(token, aad="user:1:origin:lms")

    # Wrong key fails authentication
    other_box = SecretBox("another-secret-encryption-key-0123456789")
    with pytest.raises(ValueError, match="authentication failed"):
        other_box.decrypt_text(token, aad="user:1:lms_password")

    # Tampered body fails
    tampered = token[:-4] + ("AAAA" if not token.endswith("AAAA") else "BBBB")
    with pytest.raises(ValueError):
        box.decrypt_text(tampered, aad="user:1:lms_password")


def test_secret_box_json_and_download_tokens(monkeypatch: pytest.MonkeyPatch) -> None:
    box = SecretBox("super-secret-encryption-key-0123456789")
    cookies = {"lms_mi_session": "abc123", "XSRF-TOKEN": "tok-xyz"}
    sealed = box.encrypt_json(cookies, aad="user:7:origin:lms")
    assert box.decrypt_json(sealed, aad="user:7:origin:lms") == cookies

    now = 1_700_000_000
    monkeypatch.setattr(time, "time", lambda: now)
    dl_token = box.sign_download_token(
        {"uid": 7, "kind": "get", "portal": "lms", "rel": "modul.pdf", "src": "/file/1"},
        ttl_seconds=60,
    )
    verified = box.verify_download_token(dl_token)
    assert verified is not None
    assert verified["uid"] == 7
    assert verified["rel"] == "modul.pdf"

    # Expired token rejected
    monkeypatch.setattr(time, "time", lambda: now + 61)
    assert box.verify_download_token(dl_token) is None
    assert box.verify_download_token("v1.bad") is None
