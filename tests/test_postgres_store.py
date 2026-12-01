"""Tests for PostgreSQL persistence contract, encryption-at-rest, and InMemoryDatabase."""

from __future__ import annotations

import time
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from stmik_mi_lms_mcp.config import Settings
from stmik_mi_lms_mcp.db import (
    InMemoryDatabase,
    PostgresAsyncSessionStore,
    PostgresCredentialProvider,
    PostgresDatabase,
)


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
