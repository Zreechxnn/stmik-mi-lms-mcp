"""Tests for LMS/SIAKAD URL validation, base64 upload validation, and scoped path checks."""

from __future__ import annotations

import base64
from pathlib import Path

import pytest

from stmik_mi_lms_mcp.config import (
    ALLOWED_EXAM_EXTENSIONS,
    Settings,
    decode_base64_upload,
    validate_upload_file,
)


@pytest.fixture(autouse=True)
def _isolate_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for key in (
        "LMS_BASE_URL",
        "SIAKAD_BASE_URL",
        "LMS_DOWNLOAD_DIR",
        "LMS_SESSION_PATH",
        "LMS_ALLOWED_DOMAINS",
        "DATABASE_URL",
        "GoogleDrive__TokenJson",
        "GoogleDrive__FolderId",
        "GOOGLE_DRIVE_MAX_UPLOAD_BYTES",
    ):
        monkeypatch.delenv(key, raising=False)


def test_settings_allowed_urls_and_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LMS_BASE_URL", "https://lms.example.test/")
    monkeypatch.setenv("SIAKAD_BASE_URL", "https://siakad.example.test/")
    monkeypatch.setenv("LMS_DOWNLOAD_DIR", str(tmp_path / "dl"))
    monkeypatch.setenv("LMS_SESSION_PATH", str(tmp_path / "sess.json"))
    monkeypatch.setenv("LMS_ALLOWED_DOMAINS", "cdn.example.test")

    settings = Settings()
    assert settings.base_url == "https://lms.example.test"
    assert settings.siakad_base_url == "https://siakad.example.test"
    assert settings.allowed_domains == ("cdn.example.test",)
    assert not hasattr(settings, "email")
    assert not hasattr(settings, "password")

    assert settings.is_allowed_url("https://lms.example.test/gate") is True
    assert settings.is_allowed_url("https://siakad.example.test/akademik") is True
    assert settings.is_allowed_url("https://files.cdn.example.test/file.pdf") is True
    assert settings.is_allowed_url("http://lms.example.test/gate") is False
    assert settings.is_allowed_url("https://evil.example.com/gate") is False
    assert settings.is_allowed_url("https://lms.example.test:8443/gate") is False
    assert settings.is_allowed_url("https://user:pass@lms.example.test/gate") is False

    with pytest.raises(ValueError, match="LMS_BASE_URL"):
        Settings(base_url="http://lms.example.test")
    with pytest.raises(ValueError, match="SIAKAD_BASE_URL"):
        Settings(siakad_base_url="https://user:pass@siakad.example.test")


def test_scoped_file_upload_and_base64_decode(tmp_path: Path) -> None:
    user_dir = tmp_path / "u_123"
    user_dir.mkdir(parents=True)
    inside = user_dir / "exam.pdf"
    inside.write_bytes(b"%PDF-1.4\nhello")
    outside = tmp_path / "secret.pdf"
    outside.write_bytes(b"%PDF-1.4\nsecret")

    assert validate_upload_file(
        inside,
        allowed_extensions=ALLOWED_EXAM_EXTENSIONS,
        max_bytes=1024,
        allowed_dir=user_dir,
    ) == inside.resolve()

    with pytest.raises(ValueError, match="blocked in remote HTTP mode"):
        validate_upload_file(
            outside,
            allowed_extensions=ALLOWED_EXAM_EXTENSIONS,
            max_bytes=1024,
            allowed_dir=user_dir,
        )

    b64 = base64.b64encode(b"%PDF-1.4\nremote").decode("ascii")
    name, data = decode_base64_upload(
        f"data:application/pdf;base64,{b64}",
        "../../answer.pdf",
        allowed_extensions=ALLOWED_EXAM_EXTENSIONS,
        max_bytes=1024,
    )
    assert name == "answer.pdf"
    assert data == b"%PDF-1.4\nremote"

    with pytest.raises(ValueError, match="Unsupported file extension"):
        decode_base64_upload(
            b64,
            "answer.txt",
            allowed_extensions=ALLOWED_EXAM_EXTENSIONS,
            max_bytes=1024,
        )


def test_apply_db_app_settings_validates_and_respects_explicit_fields() -> None:
    default_settings = Settings()
    default_settings.apply_db_app_settings(
        {
            "lms_base_url": "https://lms-db.example.test/",
            "siakad_base_url": "https://siakad-db.example.test/",
            "lms_allowed_domains": "example.test, cdn.example.test",
            "request_timeout_seconds": "45",
            "rag_embedding_provider": "GEMINI",
            "gemini_api_key": "db-gemini-secret",
            "openai_api_key": None,
            "rag_ocr_enabled": "false",
            "rag_max_file_bytes": "2097152",
        }
    )
    assert default_settings.base_url == "https://lms-db.example.test"
    assert default_settings.siakad_base_url == "https://siakad-db.example.test"
    assert default_settings.allowed_domains == ("example.test", "cdn.example.test")
    assert default_settings.request_timeout_seconds == 45.0
    assert default_settings.rag_embedding_provider == "gemini"
    assert default_settings.gemini_api_key == "db-gemini-secret"
    assert default_settings.openai_api_key is None
    assert default_settings.rag_ocr_enabled is False
    assert default_settings.rag_max_file_bytes == 2097152

    explicit_settings = Settings(
        base_url="https://explicit-lms.stmik-mi.ac.id",
        gemini_api_key="explicit-gemini",
    )
    explicit_settings.apply_db_app_settings(
        {
            "lms_base_url": "https://db-should-not-override.example.test",
            "siakad_base_url": "https://siakad-db.example.test",
            "gemini_api_key": "db-gemini-should-not-override",
        }
    )
    assert explicit_settings.base_url == "https://explicit-lms.stmik-mi.ac.id"
    assert explicit_settings.gemini_api_key == "explicit-gemini"
    assert explicit_settings.siakad_base_url == "https://siakad-db.example.test"

    with pytest.raises(ValueError, match="LMS_BASE_URL"):
        default_settings.apply_db_app_settings({"lms_base_url": "http://insecure.example.test"})
    assert default_settings.base_url == "https://lms-db.example.test"
