"""Tests for PostgreSQL persistence contract, encryption-at-rest, and InMemoryDatabase."""

from __future__ import annotations

from pathlib import Path
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock

from mcp.server.auth.provider import AccessToken
import pytest

from stmik_mi_lms_mcp.config import Settings
from stmik_mi_lms_mcp.db import (
    OWNER_OAUTH_EMAIL,
    InMemoryDatabase,
    PostgresAsyncSessionStore,
    PostgresCredentialProvider,
    PostgresDatabase,
    _load_schema_sql,
)
from stmik_mi_lms_mcp.toolkit import ToolkitManager


async def test_inmemory_db_multi_user_isolation_and_encryption() -> None:
    db = InMemoryDatabase("0123456789abcdef0123456789abcdef")

    alice = await db.upsert_oauth_user(
        "Alice@gmail.com", google_sub="sub-alice", display_name="Alice"
    )
    bob = await db.upsert_oauth_user(
        "bob@stmik-mi.ac.id", google_sub="sub-bob", display_name="Bob"
    )
    assert alice.id != bob.id
    assert alice.oauth_email == "alice@gmail.com"
    assert alice.lms_email == "alice@gmail.com"
    assert alice.has_lms_password is False

    # Updating credentials for Alice uses custom LMS email and keeps encrypted value opaque
    updated_alice = await db.set_user_lms_credentials(
        alice.id, "23110001@stmik-mi.ac.id", "alice-pass-!"
    )
    assert updated_alice.has_lms_password is True
    assert updated_alice.lms_email == "23110001@stmik-mi.ac.id"
    raw_enc = db._users[alice.id]["lms_password_enc"]
    assert raw_enc.startswith("v1.")
    assert "alice-pass-!" not in raw_enc

    # Cross-user ciphertext swap must not decrypt Bob's password
    db._users[bob.id]["lms_password_enc"] = raw_enc
    _, bob_pw = await db.get_user_lms_credentials(bob.id)
    assert bob_pw is None

    # CredentialProvider and SessionStore isolate Alice vs Bob across LMS & SIAKAD
    alice_creds = PostgresCredentialProvider(db, alice.id, fallback_email=alice.oauth_email)
    bob_creds = PostgresCredentialProvider(db, bob.id, fallback_email=bob.oauth_email)
    assert await alice_creds.get_credentials() == ("23110001@stmik-mi.ac.id", "alice-pass-!")
    assert await bob_creds.has_credentials() is False
    assert await bob_creds.default_email() == "bob@stmik-mi.ac.id"

    alice_store = PostgresAsyncSessionStore(db, alice.id)
    bob_store = PostgresAsyncSessionStore(db, bob.id)
    await alice_store.update_origin(None, cookies={"lms_mi_session": "a-lms"}, inertia_version="v1")
    await alice_store.update_origin(
        "siakadmi.stmik-mi.ac.id", cookies={"siakad_session": "a-sk"}, inertia_version="sv1"
    )
    await bob_store.update_origin(None, cookies={"lms_mi_session": "b-lms"}, inertia_version="v2")

    alice_sess = await alice_store.load()
    bob_sess = await bob_store.load()
    assert alice_sess.get_origin(None) == ({"lms_mi_session": "a-lms"}, "v1")
    assert alice_sess.get_origin("siakadmi.stmik-mi.ac.id") == (
        {"siakad_session": "a-sk"},
        "sv1",
    )
    assert bob_sess.get_origin(None) == ({"lms_mi_session": "b-lms"}, "v2")
    assert bob_sess.get_origin("siakadmi.stmik-mi.ac.id") == ({}, None)

    # JTI single-use consumption
    exp = int(time.time()) + 120
    assert await db.consume_jti("code", "jti-1", exp) is True
    assert await db.consume_jti("code", "jti-1", exp) is False
    assert await db.is_jti_consumed("code", "jti-1") is True

    # Clearing credentials
    await alice_creds.clear_credentials()
    assert await alice_creds.has_credentials() is False


async def test_postgres_database_pool_settings_and_schema_bootstrap(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured_kwargs: dict[str, object] = {}
    executed_sql: list[tuple[str, tuple[object, ...]]] = []

    class _FakeTx:
        async def __aenter__(self) -> None:
            return None

        async def __aexit__(self, *args: object) -> None:
            return None

    class _FakeConn:
        def transaction(self) -> _FakeTx:
            return _FakeTx()

        async def execute(self, sql: str, *args: object) -> str:
            executed_sql.append((sql, args))
            return "OK"

        async def fetchval(self, sql: str, *args: object) -> object:
            executed_sql.append((sql, args))
            if "SELECT 1" in sql:
                return 1
            if "INSERT INTO mcp_oauth_jti_events" in sql:
                return args[1]
            return None

        async def fetchrow(self, sql: str, *args: object) -> object:
            executed_sql.append((sql, args))
            return None

        async def fetch(self, sql: str, *args: object) -> list[object]:
            executed_sql.append((sql, args))
            return []

    class _AcquireCtx:
        async def __aenter__(self) -> _FakeConn:
            return _FakeConn()

        async def __aexit__(self, *args: object) -> None:
            return None

    fake_pool = SimpleNamespace(
        acquire=lambda: _AcquireCtx(),
        close=AsyncMock(),
    )

    async def _fake_create_pool(**kwargs: object) -> object:
        captured_kwargs.update(kwargs)
        return fake_pool

    monkeypatch.setattr("asyncpg.create_pool", _fake_create_pool)

    settings = Settings(
        database_url="postgresql://postgres.proj:pw@aws-0-ap-northeast-1.pooler.supabase.com:5432/postgres",
        mcp_oauth_signing_secret="0123456789abcdef0123456789abcdef",
    )
    pg = PostgresDatabase(settings)
    await pg.ensure_schema()

    assert captured_kwargs["statement_cache_size"] == 0
    assert captured_kwargs["ssl"] == "require"
    assert any("pg_advisory_xact_lock" in sql for sql, _ in executed_sql)
    assert any("CREATE TABLE IF NOT EXISTS mcp_users" in sql for sql, _ in executed_sql)

    assert await pg.ping() is True
    assert await pg.consume_jti("state", "s-1", int(time.time()) + 60) is True

    await pg.close()
    assert fake_pool.close.await_count == 1


def test_schema_files_include_app_settings_rls_and_exclude_consolidated_script() -> None:
    root = Path(__file__).resolve().parents[1]
    runtime_sql = _load_schema_sql()
    assert "CREATE TABLE IF NOT EXISTS mcp_app_settings" in runtime_sql
    assert "ENABLE ROW LEVEL SECURITY" in runtime_sql
    assert "REVOKE ALL ON TABLE" in runtime_sql

    # Ensure _load_schema_sql() executes 001/002/003 only once and skips consolidated supabase_schema.sql
    assert runtime_sql.count("CREATE TABLE IF NOT EXISTS mcp_users") == 1
    assert runtime_sql.count("CREATE TABLE IF NOT EXISTS mcp_rag_documents") == 1

    consolidated = (root / "migrations" / "supabase_schema.sql").read_text(encoding="utf-8")
    for table_name in (
        "mcp_users",
        "mcp_portal_sessions",
        "mcp_oauth_jti_events",
        "mcp_rag_documents",
        "mcp_rag_chunks",
        "mcp_app_settings",
    ):
        assert f"ALTER TABLE {table_name} ENABLE ROW LEVEL SECURITY;" in consolidated
    assert "REVOKE ALL ON TABLE" in consolidated
    assert "FROM PUBLIC;" in consolidated
    assert "FROM anon;" in consolidated
    assert "FROM authenticated;" in consolidated


async def test_app_settings_encryption_owner_user_and_toolkit_sync(tmp_path: Path) -> None:
    db = InMemoryDatabase("0123456789abcdef0123456789abcdef")

    owner = await db.get_or_create_owner_user()
    owner_again = await db.get_or_create_owner_user()
    assert owner.id == owner_again.id
    assert owner.oauth_email == OWNER_OAUTH_EMAIL

    # Default seeds exist and support updating encrypted API keys & portal URLs
    await db.set_app_setting("lms_base_url", "https://lms-db.example.test")
    await db.set_app_setting("siakad_base_url", "https://siakad-db.example.test")
    await db.set_app_setting("lms_allowed_domains", "example.test")
    await db.set_app_setting("gemini_api_key", "AIza-secret-db-key", is_secret=True)

    val_text, val_enc, is_sec = db._app_settings["gemini_api_key"]
    assert val_text is None
    assert is_sec is True
    assert str(val_enc).startswith("v1.")
    assert "AIza-secret-db-key" not in str(val_enc)

    # Swapping encrypted value across keys fails AAD check and returns None
    db._app_settings["openai_api_key"] = (None, val_enc, True)

    loaded = await db.load_app_settings()
    assert loaded["lms_base_url"] == "https://lms-db.example.test"
    assert loaded["gemini_api_key"] == "AIza-secret-db-key"
    assert loaded["openai_api_key"] is None

    # ToolkitManager syncs DB settings dynamically and binds static-bearer/stdio owner to DB user
    settings = Settings(
        session_path=tmp_path / "session.json",
        download_dir=tmp_path / "downloads",
        mcp_transport="stdio",
    )
    manager = ToolkitManager(settings, db=db)
    await manager.sync_app_settings(force=True)
    assert settings.base_url == "https://lms-db.example.test"
    assert settings.siakad_base_url == "https://siakad-db.example.test"
    assert settings.allowed_domains == ("example.test",)
    assert settings.gemini_api_key == "AIza-secret-db-key"

    stdio_tk = await manager.get_toolkit_for_token(None)
    assert stdio_tk.remote_http_mode is False
    owner_tk = await manager.get_toolkit_for_token(
        AccessToken(
            token="static-tok",
            client_id="static-bearer",
            scopes=["stmik:lms"],
            subject="static-bearer",
            claims={"uid": None},
        )
    )
    assert owner_tk.remote_http_mode is True
    assert owner_tk.user_id == owner.id
    assert owner_tk.oauth_email == OWNER_OAUTH_EMAIL
    assert isinstance(owner_tk.credentials, PostgresCredentialProvider)
    assert isinstance(owner_tk.store, PostgresAsyncSessionStore)
    assert owner_tk.client.base_url == "https://lms-db.example.test"
    assert owner_tk.siakad.base_url == "https://siakad-db.example.test"
    await manager.aclose()
