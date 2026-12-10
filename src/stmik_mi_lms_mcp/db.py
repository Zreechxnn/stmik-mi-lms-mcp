"""PostgreSQL persistence layer and per-user session/credential stores."""

from __future__ import annotations

import asyncio
import json
import random
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal, Protocol, Sequence, runtime_checkable

import asyncpg
from pydantic import BaseModel

from .config import Settings
from .crypto import SecretBox
from .rag import (
    RagChunkInput,
    RagDocumentInput,
    RagDocumentSummary,
    RagQuotaExceededError,
    RagSearchHit,
    RagStore,
    SearchMode,
    cosine_dot,
    extract_query_terms,
    reciprocal_rank_fusion,
)
from .session_store import AsyncSessionStore, CredentialProvider, OriginSession, SessionData

JtiKind = Literal["state", "link", "code", "revoked"]

_SCHEMA_LOCK_ID = 847291042
_PRIMARY_ORIGIN_KEY = "lms"

_DEFAULT_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS mcp_users (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    oauth_email TEXT NOT NULL,
    google_sub TEXT,
    display_name TEXT,
    lms_email TEXT,
    lms_password_enc TEXT,
    credentials_verified_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_login_at TIMESTAMPTZ
);

CREATE UNIQUE INDEX IF NOT EXISTS mcp_users_oauth_email_uidx
    ON mcp_users (LOWER(oauth_email));

CREATE UNIQUE INDEX IF NOT EXISTS mcp_users_google_sub_uidx
    ON mcp_users (google_sub)
    WHERE google_sub IS NOT NULL;

CREATE TABLE IF NOT EXISTS mcp_portal_sessions (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id BIGINT NOT NULL REFERENCES mcp_users(id) ON DELETE CASCADE,
    origin_key TEXT NOT NULL,
    cookies_enc TEXT NOT NULL,
    inertia_version TEXT,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (user_id, origin_key)
);

CREATE INDEX IF NOT EXISTS mcp_portal_sessions_user_id_idx
    ON mcp_portal_sessions (user_id);

CREATE TABLE IF NOT EXISTS mcp_oauth_jti_events (
    kind TEXT NOT NULL CHECK (kind IN ('state', 'link', 'code', 'revoked')),
    jti TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (kind, jti)
);

CREATE INDEX IF NOT EXISTS mcp_oauth_jti_events_expires_idx
    ON mcp_oauth_jti_events (expires_at);

CREATE EXTENSION IF NOT EXISTS vector;
CREATE EXTENSION IF NOT EXISTS pg_trgm;

CREATE TABLE IF NOT EXISTS mcp_rag_documents (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id BIGINT NOT NULL REFERENCES mcp_users(id) ON DELETE CASCADE,
    source_key TEXT NOT NULL,
    kelas_id BIGINT,
    course_name TEXT,
    sesi_number INT,
    source_kind TEXT NOT NULL CHECK (
        source_kind IN ('materi', 'tugas', 'rps', 'kuis', 'ujian', 'pengumuman', 'dokumen')
    ),
    title TEXT NOT NULL,
    filename TEXT NOT NULL,
    source_url TEXT,
    content_sha256 TEXT NOT NULL,
    mime_type TEXT,
    char_count INT NOT NULL,
    chunk_count INT NOT NULL,
    page_count INT,
    extraction_method TEXT NOT NULL,
    embedding_model TEXT,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (user_id, source_key)
);

CREATE INDEX IF NOT EXISTS mcp_rag_documents_user_kelas_idx
    ON mcp_rag_documents (user_id, kelas_id, source_kind);

CREATE TABLE IF NOT EXISTS mcp_rag_chunks (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    document_id BIGINT NOT NULL REFERENCES mcp_rag_documents(id) ON DELETE CASCADE,
    user_id BIGINT NOT NULL REFERENCES mcp_users(id) ON DELETE CASCADE,
    chunk_index INT NOT NULL,
    page_label TEXT,
    content TEXT NOT NULL,
    embedding vector(768),
    embedding_model TEXT,
    ts_content tsvector GENERATED ALWAYS AS (
        to_tsvector('indonesian', content) || to_tsvector('simple', content)
    ) STORED,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    UNIQUE (document_id, chunk_index)
);

CREATE INDEX IF NOT EXISTS mcp_rag_chunks_user_doc_idx
    ON mcp_rag_chunks (user_id, document_id, chunk_index);

CREATE INDEX IF NOT EXISTS mcp_rag_chunks_fts_gin_idx
    ON mcp_rag_chunks USING gin (ts_content);

CREATE INDEX IF NOT EXISTS mcp_rag_chunks_trgm_idx
    ON mcp_rag_chunks USING gin (content gin_trgm_ops);

CREATE INDEX IF NOT EXISTS mcp_rag_chunks_hnsw_idx
    ON mcp_rag_chunks USING hnsw (embedding vector_cosine_ops)
    WHERE embedding IS NOT NULL;

CREATE TABLE IF NOT EXISTS mcp_app_settings (
    key TEXT PRIMARY KEY,
    value_text TEXT,
    value_enc TEXT,
    is_secret BOOLEAN NOT NULL DEFAULT false,
    description TEXT,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

INSERT INTO mcp_app_settings (key, value_text, is_secret, description)
VALUES
    ('lms_base_url', 'https://lms.stmik-mi.ac.id', false, 'Base HTTPS URL portal LMS kampus'),
    ('siakad_base_url', 'https://siakadmi.stmik-mi.ac.id', false, 'Base HTTPS URL portal SIAKAD kampus'),
    ('lms_allowed_domains', 'stmik-mi.ac.id', false, 'Daftar domain HTTPS yang diizinkan untuk request & unduhan'),
    ('request_timeout_seconds', '30', false, 'Timeout HTTP client ke portal LMS/SIAKAD dalam detik'),
    ('rag_embedding_provider', 'auto', false, 'Provider embedding RAG: auto, gemini, openai, atau none'),
    ('gemini_api_key', NULL, true, 'API key Google Gemini (opsional untuk embedding & Vision OCR)'),
    ('openai_api_key', NULL, true, 'API key OpenAI (opsional untuk embedding & Vision OCR)'),
    ('rag_gemini_embedding_model', 'gemini-embedding-001', false, 'Model embedding Google Gemini'),
    ('rag_openai_embedding_model', 'text-embedding-3-small', false, 'Model embedding OpenAI'),
    ('rag_embedding_dimensions', '768', false, 'Dimensi vektor embedding (harus sesuai vector(768))'),
    ('rag_ocr_enabled', 'true', false, 'Aktifkan Vision OCR untuk gambar atau PDF hasil scan'),
    ('rag_gemini_ocr_model', 'gemini-2.5-flash', false, 'Model Vision OCR Google Gemini'),
    ('rag_openai_ocr_model', 'gpt-4o-mini', false, 'Model Vision OCR OpenAI'),
    ('rag_max_file_bytes', '15728640', false, 'Batas maksimal ukuran file pembacaan dokumen (bytes)'),
    ('rag_max_docs_per_user', '200', false, 'Batas maksimal dokumen RAG per pengguna'),
    ('rag_max_chunks_per_user', '10000', false, 'Batas maksimal potongan teks (chunk) RAG per pengguna')
ON CONFLICT (key) DO NOTHING;

CREATE TABLE IF NOT EXISTS mcp_lms_files (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id BIGINT NOT NULL REFERENCES mcp_users(id) ON DELETE CASCADE,
    kelas_id BIGINT,
    sesi_number INT,
    source_kind TEXT,
    source_portal TEXT NOT NULL DEFAULT 'lms',
    filename TEXT NOT NULL,
    file_url TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (user_id, file_url)
);

CREATE INDEX IF NOT EXISTS mcp_lms_files_user_kelas_idx
    ON mcp_lms_files (user_id, kelas_id, sesi_number);

ALTER TABLE mcp_users ENABLE ROW LEVEL SECURITY;
ALTER TABLE mcp_portal_sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE mcp_oauth_jti_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE mcp_rag_documents ENABLE ROW LEVEL SECURITY;
ALTER TABLE mcp_rag_chunks ENABLE ROW LEVEL SECURITY;
ALTER TABLE mcp_app_settings ENABLE ROW LEVEL SECURITY;
ALTER TABLE mcp_lms_files ENABLE ROW LEVEL SECURITY;

DO $$
BEGIN
    REVOKE ALL ON TABLE
        mcp_users,
        mcp_portal_sessions,
        mcp_oauth_jti_events,
        mcp_rag_documents,
        mcp_rag_chunks,
        mcp_app_settings,
        mcp_lms_files
    FROM PUBLIC;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
        REVOKE ALL ON TABLE
            mcp_users,
            mcp_portal_sessions,
            mcp_oauth_jti_events,
            mcp_rag_documents,
            mcp_rag_chunks,
            mcp_app_settings,
            mcp_lms_files
        FROM anon;
    END IF;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
        REVOKE ALL ON TABLE
            mcp_users,
            mcp_portal_sessions,
            mcp_oauth_jti_events,
            mcp_rag_documents,
            mcp_rag_chunks,
            mcp_app_settings,
            mcp_lms_files
        FROM authenticated;
    END IF;
END
$$;
"""


def _load_schema_sql() -> str:
    migrations_dir = Path(__file__).resolve().parents[2] / "migrations"
    sql_files = (
        sorted(migrations_dir.glob("[0-9][0-9][0-9]_*.sql"))
        if migrations_dir.is_dir()
        else []
    )
    if sql_files:
        return "\n\n".join(path.read_text(encoding="utf-8") for path in sql_files)
    return _DEFAULT_SCHEMA_SQL


class UserRecord(BaseModel):
    """Persisted public OAuth user record (never stores plaintext LMS password)."""

    id: int
    oauth_email: str
    google_sub: str | None = None
    display_name: str | None = None
    lms_email: str | None = None
    has_lms_password: bool = False
    credentials_verified_at: datetime | None = None


@runtime_checkable
class AppDatabase(Protocol):
    """Repository interface for multi-tenant users, encrypted sessions, and OAuth JTIs."""

    async def ensure_schema(self) -> None: ...

    async def close(self) -> None: ...

    async def ping(self) -> bool: ...

    async def upsert_oauth_user(
        self,
        oauth_email: str,
        *,
        google_sub: str | None = None,
        display_name: str | None = None,
    ) -> UserRecord: ...

    async def get_user_by_id(self, user_id: int) -> UserRecord | None: ...

    async def get_user_by_oauth_email(self, oauth_email: str) -> UserRecord | None: ...

    async def set_user_lms_credentials(
        self, user_id: int, lms_email: str, lms_password: str
    ) -> UserRecord: ...

    async def get_user_lms_credentials(
        self, user_id: int
    ) -> tuple[str | None, str | None]: ...

    async def clear_user_lms_credentials(self, user_id: int) -> None: ...

    async def load_user_session(self, user_id: int) -> SessionData: ...

    async def update_user_origin_session(
        self,
        user_id: int,
        origin_key: str | None,
        *,
        cookies: dict[str, str],
        inertia_version: str | None,
    ) -> SessionData: ...

    async def clear_user_sessions(
        self, user_id: int, origin_key: str | None = None
    ) -> None: ...

    async def consume_jti(
        self, kind: JtiKind, jti: str, expires_at_epoch: int
    ) -> bool: ...

    async def is_jti_consumed(self, kind: JtiKind, jti: str) -> bool: ...

    async def get_rag_document_by_source_key(
        self, user_id: int, source_key: str
    ) -> RagDocumentSummary | None: ...

    async def replace_rag_document(
        self,
        user_id: int,
        doc: RagDocumentInput,
        chunks: Sequence[RagChunkInput],
        *,
        max_docs: int,
        max_chunks: int,
    ) -> RagDocumentSummary: ...

    async def list_rag_documents(
        self,
        user_id: int,
        *,
        kelas_id: int | None = None,
        source_kind: str | None = None,
        limit: int = 50,
    ) -> dict[str, Any]: ...

    async def search_rag_chunks(
        self,
        user_id: int,
        *,
        query: str,
        query_embedding: list[float] | None,
        embedding_model: str | None,
        kelas_id: int | None = None,
        source_kind: str | None = None,
        limit: int = 8,
        search_mode: SearchMode = "hybrid",
        include_neighbors: bool = True,
    ) -> list[RagSearchHit]: ...

    async def delete_rag_documents(
        self,
        user_id: int,
        *,
        document_id: int | None = None,
        kelas_id: int | None = None,
        clear_all: bool = False,
    ) -> int: ...

    async def get_or_create_owner_user(self) -> UserRecord: ...

    async def load_app_settings(self) -> dict[str, str | None]: ...

    async def set_app_setting(
        self,
        key: str,
        value: str | None,
        *,
        is_secret: bool = False,
        description: str | None = None,
    ) -> None: ...

    async def save_lms_file_url(
        self,
        user_id: int,
        *,
        file_url: str,
        filename: str,
        kelas_id: int | None = None,
        sesi_number: int | None = None,
        source_kind: str | None = None,
        source_portal: str = "lms",
    ) -> LmsFileRecord: ...


class LmsFileRecord(BaseModel):
    """Persisted LMS file URL metadata for a user."""

    id: int
    user_id: int
    kelas_id: int | None = None
    sesi_number: int | None = None
    source_kind: str | None = None
    source_portal: str = "lms"
    filename: str
    file_url: str


@runtime_checkable
class LmsFileStore(Protocol):
    """Per-user persistence interface for LMS file URLs."""

    async def save_file_url(
        self,
        *,
        file_url: str,
        filename: str,
        kelas_id: int | None = None,
        sesi_number: int | None = None,
        source_kind: str | None = None,
        source_portal: str = "lms",
    ) -> LmsFileRecord: ...


OWNER_OAUTH_EMAIL = "owner@local.mcp"


def _db_origin_key(origin_key: str | None) -> str:
    return _PRIMARY_ORIGIN_KEY if origin_key is None else origin_key


def _password_aad(user_id: int) -> str:
    return f"user:{user_id}:lms_password"


def _session_aad(user_id: int, db_origin: str) -> str:
    return f"user:{user_id}:origin:{db_origin}"


def _app_setting_aad(key: str) -> str:
    return f"app_setting:{key}"


class PostgresDatabase:
    """Async PostgreSQL repository backed by asyncpg pool (Supabase pooler compatible)."""

    def __init__(self, settings: Settings, *, secret_box: SecretBox | None = None) -> None:
        if not settings.database_url:
            raise ValueError("DATABASE_URL is required for PostgresDatabase.")
        enc_secret = settings.effective_encryption_secret
        if secret_box is None:
            if not enc_secret:
                raise ValueError(
                    "CREDENTIAL_ENCRYPTION_KEY or MCP_OAUTH_SIGNING_SECRET is required "
                    "to encrypt stored LMS credentials and session cookies."
                )
            secret_box = SecretBox(enc_secret)

        self.settings = settings
        self._dsn = settings.database_url
        self._ssl_mode = settings.database_ssl_mode or "require"
        self._min_size = settings.database_pool_min_size
        self._max_size = settings.database_pool_max_size
        self._box = secret_box

        self._pool: asyncpg.Pool | None = None
        self._pool_loop: asyncio.AbstractEventLoop | None = None
        self._pool_locks: dict[int, asyncio.Lock] = {}
        self._schema_ready = False

    def _get_loop_lock(self, loop: asyncio.AbstractEventLoop) -> asyncio.Lock:
        loop_id = id(loop)
        lock = self._pool_locks.get(loop_id)
        if lock is None:
            lock = asyncio.Lock()
            self._pool_locks[loop_id] = lock
        return lock

    async def _get_pool(self) -> asyncpg.Pool:
        loop = asyncio.get_running_loop()
        if self._pool is not None and self._pool_loop is loop:
            return self._pool

        async with self._get_loop_lock(loop):
            if self._pool is not None and self._pool_loop is loop:
                return self._pool
            if self._pool is not None and self._pool_loop is not loop:
                # Previous event loop closed (e.g. pytest or serverless runtime); rebuild cleanly.
                self._pool = None
                self._pool_loop = None

            ssl_arg: str | bool = False if self._ssl_mode == "disable" else self._ssl_mode
            self._pool = await asyncpg.create_pool(
                dsn=self._dsn,
                min_size=self._min_size,
                max_size=self._max_size,
                statement_cache_size=0,  # Required for PgBouncer / Supabase Supavisor pooler
                command_timeout=15.0,
                ssl=ssl_arg,
            )
            self._pool_loop = loop
            return self._pool

    async def ensure_schema(self) -> None:
        """Create required tables and indexes idempotently under an advisory transaction lock."""
        pool = await self._get_pool()
        schema_sql = _load_schema_sql()
        async with pool.acquire() as conn:
            async with conn.transaction():
                await conn.execute("SELECT pg_advisory_xact_lock($1)", _SCHEMA_LOCK_ID)
                await conn.execute(schema_sql)
        self._schema_ready = True

    async def _ensure_ready(self) -> asyncpg.Pool:
        pool = await self._get_pool()
        if not self._schema_ready:
            await self.ensure_schema()
        return pool

    async def close(self) -> None:
        """Close the active asyncpg pool."""
        if self._pool is not None:
            pool = self._pool
            self._pool = None
            self._pool_loop = None
            await pool.close()

    async def ping(self) -> bool:
        """Check PostgreSQL connectivity."""
        pool = await self._get_pool()
        async with pool.acquire() as conn:
            val = await conn.fetchval("SELECT 1")
            return val == 1

    @staticmethod
    def _row_to_user(row: asyncpg.Record) -> UserRecord:
        return UserRecord(
            id=int(row["id"]),
            oauth_email=str(row["oauth_email"]),
            google_sub=row["google_sub"],
            display_name=row["display_name"],
            lms_email=row["lms_email"],
            has_lms_password=bool(row["lms_password_enc"]),
            credentials_verified_at=row["credentials_verified_at"],
        )

    async def upsert_oauth_user(
        self,
        oauth_email: str,
        *,
        google_sub: str | None = None,
        display_name: str | None = None,
    ) -> UserRecord:
        clean_email = oauth_email.strip().lower()
        clean_sub = (google_sub or "").strip() or None
        clean_name = (display_name or "").strip() or None
        if not clean_email:
            raise ValueError("oauth_email is required.")

        pool = await self._ensure_ready()
        async with pool.acquire() as conn:
            async with conn.transaction():
                if clean_sub is not None:
                    by_sub = await conn.fetchrow(
                        """
                        UPDATE mcp_users
                        SET oauth_email = $1,
                            display_name = COALESCE($2, display_name),
                            lms_email = COALESCE(lms_email, $1),
                            last_login_at = now(),
                            updated_at = now()
                        WHERE google_sub = $3
                        RETURNING id, oauth_email, google_sub, display_name, lms_email,
                                  lms_password_enc, credentials_verified_at
                        """,
                        clean_email,
                        clean_name,
                        clean_sub,
                    )
                    if by_sub is not None:
                        return self._row_to_user(by_sub)

                row = await conn.fetchrow(
                    """
                    INSERT INTO mcp_users (oauth_email, google_sub, display_name, lms_email, last_login_at)
                    VALUES ($1, $2, $3, $1, now())
                    ON CONFLICT (LOWER(oauth_email)) DO UPDATE
                    SET google_sub = COALESCE(mcp_users.google_sub, EXCLUDED.google_sub),
                        display_name = COALESCE(EXCLUDED.display_name, mcp_users.display_name),
                        lms_email = COALESCE(mcp_users.lms_email, EXCLUDED.oauth_email),
                        last_login_at = now(),
                        updated_at = now()
                    RETURNING id, oauth_email, google_sub, display_name, lms_email,
                              lms_password_enc, credentials_verified_at
                    """,
                    clean_email,
                    clean_sub,
                    clean_name,
                )
                assert row is not None
                return self._row_to_user(row)

    async def get_user_by_id(self, user_id: int) -> UserRecord | None:
        pool = await self._ensure_ready()
        async with pool.acquire() as conn:
            row = await conn.fetchrow(
                """
                SELECT id, oauth_email, google_sub, display_name, lms_email,
                       lms_password_enc, credentials_verified_at
                FROM mcp_users
                WHERE id = $1
                """,
                user_id,
            )
            return self._row_to_user(row) if row is not None else None

    async def get_user_by_oauth_email(self, oauth_email: str) -> UserRecord | None:
        clean_email = oauth_email.strip().lower()
        pool = await self._ensure_ready()
        async with pool.acquire() as conn:
            row = await conn.fetchrow(
                """
                SELECT id, oauth_email, google_sub, display_name, lms_email,
                       lms_password_enc, credentials_verified_at
                FROM mcp_users
                WHERE LOWER(oauth_email) = $1
                """,
                clean_email,
            )
            return self._row_to_user(row) if row is not None else None

    async def set_user_lms_credentials(
        self, user_id: int, lms_email: str, lms_password: str
    ) -> UserRecord:
        clean_lms_email = lms_email.strip().lower()
        if not clean_lms_email or not lms_password:
            raise ValueError("lms_email and lms_password are required.")
        encrypted_pw = self._box.encrypt_text(lms_password, aad=_password_aad(user_id))
        pool = await self._ensure_ready()
        async with pool.acquire() as conn:
            row = await conn.fetchrow(
                """
                UPDATE mcp_users
                SET lms_email = $2,
                    lms_password_enc = $3,
                    credentials_verified_at = now(),
                    updated_at = now()
                WHERE id = $1
                RETURNING id, oauth_email, google_sub, display_name, lms_email,
                          lms_password_enc, credentials_verified_at
                """,
                user_id,
                clean_lms_email,
                encrypted_pw,
            )
            if row is None:
                raise KeyError(f"User {user_id} not found.")
            return self._row_to_user(row)

    async def get_user_lms_credentials(
        self, user_id: int
    ) -> tuple[str | None, str | None]:
        pool = await self._ensure_ready()
        async with pool.acquire() as conn:
            row = await conn.fetchrow(
                """
                SELECT oauth_email, lms_email, lms_password_enc
                FROM mcp_users
                WHERE id = $1
                """,
                user_id,
            )
            if row is None:
                return None, None
            effective_email = row["lms_email"] or row["oauth_email"]
            enc_pw = row["lms_password_enc"]
            if not enc_pw:
                return effective_email, None
            try:
                plain_pw = self._box.decrypt_text(enc_pw, aad=_password_aad(user_id))
            except ValueError:
                return effective_email, None
            return effective_email, plain_pw

    async def clear_user_lms_credentials(self, user_id: int) -> None:
        pool = await self._ensure_ready()
        async with pool.acquire() as conn:
            await conn.execute(
                """
                UPDATE mcp_users
                SET lms_password_enc = NULL,
                    credentials_verified_at = NULL,
                    updated_at = now()
                WHERE id = $1
                """,
                user_id,
            )

    async def load_user_session(self, user_id: int) -> SessionData:
        pool = await self._ensure_ready()
        async with pool.acquire() as conn:
            rows = await conn.fetch(
                """
                SELECT origin_key, cookies_enc, inertia_version, updated_at
                FROM mcp_portal_sessions
                WHERE user_id = $1
                """,
                user_id,
            )

        primary_cookies: dict[str, str] = {}
        primary_version: str | None = None
        origins: dict[str, OriginSession] = {}
        latest_updated: datetime | None = None

        for row in rows:
            db_origin = str(row["origin_key"])
            version = row["inertia_version"]
            row_updated = row["updated_at"]
            if row_updated is not None and (
                latest_updated is None or row_updated > latest_updated
            ):
                latest_updated = row_updated

            try:
                decoded = self._box.decrypt_json(
                    str(row["cookies_enc"]),
                    aad=_session_aad(user_id, db_origin),
                )
                cookies = {str(k): str(v) for k, v in decoded.items()}
            except ValueError:
                continue

            if db_origin == _PRIMARY_ORIGIN_KEY:
                primary_cookies = cookies
                primary_version = version
            else:
                origins[db_origin] = OriginSession(
                    cookies=cookies,
                    inertia_version=version,
                )

        return SessionData(
            cookies=primary_cookies,
            inertia_version=primary_version,
            origins=origins,
            updated_at=latest_updated.isoformat() if latest_updated else "",
        )

    async def update_user_origin_session(
        self,
        user_id: int,
        origin_key: str | None,
        *,
        cookies: dict[str, str],
        inertia_version: str | None,
    ) -> SessionData:
        db_origin = _db_origin_key(origin_key)
        pool = await self._ensure_ready()
        async with pool.acquire() as conn:
            if not cookies and inertia_version is None:
                await conn.execute(
                    """
                    DELETE FROM mcp_portal_sessions
                    WHERE user_id = $1 AND origin_key = $2
                    """,
                    user_id,
                    db_origin,
                )
            else:
                cookies_enc = self._box.encrypt_json(
                    dict(cookies),
                    aad=_session_aad(user_id, db_origin),
                )
                await conn.execute(
                    """
                    INSERT INTO mcp_portal_sessions (user_id, origin_key, cookies_enc, inertia_version, updated_at)
                    VALUES ($1, $2, $3, $4, now())
                    ON CONFLICT (user_id, origin_key) DO UPDATE
                    SET cookies_enc = EXCLUDED.cookies_enc,
                        inertia_version = EXCLUDED.inertia_version,
                        updated_at = now()
                    """,
                    user_id,
                    db_origin,
                    cookies_enc,
                    inertia_version,
                )
        return await self.load_user_session(user_id)

    async def clear_user_sessions(
        self, user_id: int, origin_key: str | None = None
    ) -> None:
        pool = await self._ensure_ready()
        async with pool.acquire() as conn:
            if origin_key is None:
                await conn.execute(
                    "DELETE FROM mcp_portal_sessions WHERE user_id = $1",
                    user_id,
                )
            else:
                await conn.execute(
                    "DELETE FROM mcp_portal_sessions WHERE user_id = $1 AND origin_key = $2",
                    user_id,
                    origin_key,
                )

    async def consume_jti(
        self, kind: JtiKind, jti: str, expires_at_epoch: int
    ) -> bool:
        if not jti:
            return False
        pool = await self._ensure_ready()
        expires_dt = datetime.fromtimestamp(expires_at_epoch, tz=timezone.utc)
        async with pool.acquire() as conn:
            inserted = await conn.fetchval(
                """
                INSERT INTO mcp_oauth_jti_events (kind, jti, expires_at)
                VALUES ($1, $2, $3)
                ON CONFLICT (kind, jti) DO NOTHING
                RETURNING jti
                """,
                kind,
                jti,
                expires_dt,
            )
            if random.random() < 0.05:
                await conn.execute(
                    "DELETE FROM mcp_oauth_jti_events WHERE expires_at <= now()"
                )
        return inserted is not None

    async def is_jti_consumed(self, kind: JtiKind, jti: str) -> bool:
        if not jti:
            return True
        pool = await self._ensure_ready()
        async with pool.acquire() as conn:
            row = await conn.fetchval(
                """
                SELECT 1
                FROM mcp_oauth_jti_events
                WHERE kind = $1 AND jti = $2 AND expires_at > now()
                """,
                kind,
                jti,
            )
            return row is not None

    @staticmethod
    def _format_pgvector(vec: Sequence[float] | None) -> str | None:
        if vec is None or len(vec) != 768:
            return None
        return "[" + ",".join(f"{float(v):.8f}" for v in vec) + "]"

    @staticmethod
    def _row_to_rag_summary(row: asyncpg.Record) -> RagDocumentSummary:
        return RagDocumentSummary(
            id=int(row["id"]),
            source_key=str(row["source_key"]),
            kelas_id=int(row["kelas_id"]) if row["kelas_id"] is not None else None,
            course_name=row["course_name"],
            sesi_number=int(row["sesi_number"]) if row["sesi_number"] is not None else None,
            source_kind=str(row["source_kind"]),
            title=str(row["title"]),
            filename=str(row["filename"]),
            source_url=row["source_url"],
            content_sha256=str(row["content_sha256"]),
            char_count=int(row["char_count"]),
            chunk_count=int(row["chunk_count"]),
            page_count=int(row["page_count"]) if row["page_count"] is not None else None,
            extraction_method=str(row["extraction_method"]),
            embedding_model=row["embedding_model"],
            updated_at=row["updated_at"],
        )

    async def get_rag_document_by_source_key(
        self, user_id: int, source_key: str
    ) -> RagDocumentSummary | None:
        pool = await self._ensure_ready()
        async with pool.acquire() as conn:
            row = await conn.fetchrow(
                """
                SELECT id, source_key, kelas_id, course_name, sesi_number, source_kind,
                       title, filename, source_url, content_sha256, char_count,
                       chunk_count, page_count, extraction_method, embedding_model, updated_at
                FROM mcp_rag_documents
                WHERE user_id = $1 AND source_key = $2
                """,
                user_id,
                source_key,
            )
            return self._row_to_rag_summary(row) if row is not None else None

    async def replace_rag_document(
        self,
        user_id: int,
        doc: RagDocumentInput,
        chunks: Sequence[RagChunkInput],
        *,
        max_docs: int,
        max_chunks: int,
    ) -> RagDocumentSummary:
        pool = await self._ensure_ready()
        async with pool.acquire() as conn:
            async with conn.transaction():
                other_docs = int(
                    await conn.fetchval(
                        """
                        SELECT COUNT(*)
                        FROM mcp_rag_documents
                        WHERE user_id = $1 AND source_key <> $2
                        """,
                        user_id,
                        doc.source_key,
                    )
                    or 0
                )
                other_chunks = int(
                    await conn.fetchval(
                        """
                        SELECT COUNT(*)
                        FROM mcp_rag_chunks c
                        JOIN mcp_rag_documents d ON d.id = c.document_id
                        WHERE c.user_id = $1 AND d.source_key <> $2
                        """,
                        user_id,
                        doc.source_key,
                    )
                    or 0
                )
                if other_docs + 1 > max_docs:
                    raise RagQuotaExceededError(
                        f"Kuota maksimum {max_docs} dokumen tercapai; hapus dokumen lama via lms_delete_indexed_materials."
                    )
                if other_chunks + len(chunks) > max_chunks:
                    raise RagQuotaExceededError(
                        f"Kuota maksimum {max_chunks} chunk tercapai; hapus dokumen lama via lms_delete_indexed_materials."
                    )

                row = await conn.fetchrow(
                    """
                    INSERT INTO mcp_rag_documents (
                        user_id, source_key, kelas_id, course_name, sesi_number, source_kind,
                        title, filename, source_url, content_sha256, mime_type,
                        char_count, chunk_count, page_count, extraction_method,
                        embedding_model, metadata
                    )
                    VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17::jsonb)
                    ON CONFLICT (user_id, source_key) DO UPDATE
                    SET kelas_id = EXCLUDED.kelas_id,
                        course_name = EXCLUDED.course_name,
                        sesi_number = EXCLUDED.sesi_number,
                        source_kind = EXCLUDED.source_kind,
                        title = EXCLUDED.title,
                        filename = EXCLUDED.filename,
                        source_url = EXCLUDED.source_url,
                        content_sha256 = EXCLUDED.content_sha256,
                        mime_type = EXCLUDED.mime_type,
                        char_count = EXCLUDED.char_count,
                        chunk_count = EXCLUDED.chunk_count,
                        page_count = EXCLUDED.page_count,
                        extraction_method = EXCLUDED.extraction_method,
                        embedding_model = EXCLUDED.embedding_model,
                        metadata = EXCLUDED.metadata,
                        updated_at = now()
                    RETURNING id, source_key, kelas_id, course_name, sesi_number, source_kind,
                              title, filename, source_url, content_sha256, char_count,
                              chunk_count, page_count, extraction_method, embedding_model, updated_at
                    """,
                    user_id,
                    doc.source_key,
                    doc.kelas_id,
                    doc.course_name,
                    doc.sesi_number,
                    doc.source_kind,
                    doc.title,
                    doc.filename,
                    doc.source_url,
                    doc.content_sha256,
                    doc.mime_type,
                    doc.char_count,
                    len(chunks),
                    doc.page_count,
                    doc.extraction_method,
                    doc.embedding_model,
                    json.dumps(doc.metadata, ensure_ascii=False),
                )
                assert row is not None
                doc_id = int(row["id"])
                await conn.execute(
                    "DELETE FROM mcp_rag_chunks WHERE document_id = $1 AND user_id = $2",
                    doc_id,
                    user_id,
                )
                if chunks:
                    records = [
                        (
                            doc_id,
                            user_id,
                            chunk.chunk_index,
                            chunk.page_label,
                            chunk.content,
                            self._format_pgvector(chunk.embedding),
                            chunk.embedding_model,
                            json.dumps(chunk.metadata, ensure_ascii=False),
                        )
                        for chunk in chunks
                    ]
                    await conn.executemany(
                        """
                        INSERT INTO mcp_rag_chunks (
                            document_id, user_id, chunk_index, page_label, content,
                            embedding, embedding_model, metadata
                        )
                        VALUES ($1, $2, $3, $4, $5, $6::vector, $7, $8::jsonb)
                        """,
                        records,
                    )
                return self._row_to_rag_summary(row)

    async def list_rag_documents(
        self,
        user_id: int,
        *,
        kelas_id: int | None = None,
        source_kind: str | None = None,
        limit: int = 50,
    ) -> dict[str, Any]:
        pool = await self._ensure_ready()
        where = ["user_id = $1"]
        params: list[Any] = [user_id]
        if kelas_id is not None:
            params.append(kelas_id)
            where.append(f"kelas_id = ${len(params)}")
        if source_kind:
            params.append(source_kind)
            where.append(f"source_kind = ${len(params)}")
        params.append(limit)
        limit_param = f"${len(params)}"
        sql = f"""
            SELECT id, source_key, kelas_id, course_name, sesi_number, source_kind,
                   title, filename, source_url, content_sha256, char_count,
                   chunk_count, page_count, extraction_method, embedding_model, updated_at
            FROM mcp_rag_documents
            WHERE {' AND '.join(where)}
            ORDER BY updated_at DESC
            LIMIT {limit_param}
        """
        async with pool.acquire() as conn:
            rows = await conn.fetch(sql, *params)
            totals = await conn.fetchrow(
                """
                SELECT COUNT(*) AS docs, COALESCE(SUM(chunk_count), 0) AS chunks
                FROM mcp_rag_documents
                WHERE user_id = $1
                """,
                user_id,
            )
            return {
                "documents": [
                    self._row_to_rag_summary(r).model_dump(mode="json") for r in rows
                ],
                "total_documents": int(totals["docs"]) if totals else 0,
                "total_chunks": int(totals["chunks"]) if totals else 0,
            }

    async def search_rag_chunks(
        self,
        user_id: int,
        *,
        query: str,
        query_embedding: list[float] | None,
        embedding_model: str | None,
        kelas_id: int | None = None,
        source_kind: str | None = None,
        limit: int = 8,
        search_mode: SearchMode = "hybrid",
        include_neighbors: bool = True,
    ) -> list[RagSearchHit]:
        pool = await self._ensure_ready()
        candidate_limit = max(limit * 4, 24)
        base_filters = ["c.user_id = $1", "d.user_id = $1"]
        base_params: list[Any] = [user_id]
        if kelas_id is not None:
            base_params.append(kelas_id)
            base_filters.append(f"d.kelas_id = ${len(base_params)}")
        if source_kind:
            base_params.append(source_kind)
            base_filters.append(f"d.source_kind = ${len(base_params)}")
        base_where = " AND ".join(base_filters)

        vector_ranks: list[tuple[int, float]] = []
        vector_scores: dict[int, float] = {}
        keyword_ranks: list[tuple[int, float]] = []
        keyword_scores: dict[int, float] = {}

        vec_literal = self._format_pgvector(query_embedding)
        async with pool.acquire() as conn:
            if (
                search_mode != "keyword"
                and vec_literal is not None
                and embedding_model
            ):
                vec_params = [*base_params, vec_literal, embedding_model, candidate_limit]
                p_vec = f"${len(base_params) + 1}::vector"
                p_mod = f"${len(base_params) + 2}"
                p_lim = f"${len(base_params) + 3}"
                vec_rows = await conn.fetch(
                    f"""
                    SELECT c.id, (1.0 - (c.embedding <=> {p_vec}))::float AS sim
                    FROM mcp_rag_chunks c
                    JOIN mcp_rag_documents d ON d.id = c.document_id
                    WHERE {base_where}
                      AND c.embedding IS NOT NULL
                      AND c.embedding_model = {p_mod}
                    ORDER BY c.embedding <=> {p_vec} ASC
                    LIMIT {p_lim}
                    """,
                    *vec_params,
                )
                for row in vec_rows:
                    cid = int(row["id"])
                    sim = float(row["sim"])
                    vector_ranks.append((cid, sim))
                    vector_scores[cid] = sim

            if search_mode != "vector":
                terms = extract_query_terms(query)
                or_query = " OR ".join(terms) if terms else query.strip()
                kw_params = [*base_params, or_query, query.strip(), candidate_limit]
                p_or = f"${len(base_params) + 1}"
                p_raw = f"${len(base_params) + 2}"
                p_lim = f"${len(base_params) + 3}"
                fts_rows = await conn.fetch(
                    f"""
                    SELECT
                        c.id,
                        (
                            ts_rank_cd(c.ts_content, websearch_to_tsquery('indonesian', {p_or}))
                            + ts_rank_cd(c.ts_content, websearch_to_tsquery('simple', {p_or}))
                            + COALESCE(word_similarity({p_raw}, c.content), 0.0) * 0.25
                        )::float AS kw_score
                    FROM mcp_rag_chunks c
                    JOIN mcp_rag_documents d ON d.id = c.document_id
                    WHERE {base_where}
                      AND (
                          c.ts_content @@ websearch_to_tsquery('indonesian', {p_or})
                          OR c.ts_content @@ websearch_to_tsquery('simple', {p_or})
                          OR word_similarity({p_raw}, c.content) > 0.3
                      )
                    ORDER BY kw_score DESC
                    LIMIT {p_lim}
                    """,
                    *kw_params,
                )
                for row in fts_rows:
                    cid = int(row["id"])
                    score = float(row["kw_score"])
                    keyword_ranks.append((cid, score))
                    keyword_scores[cid] = score

            fused = reciprocal_rank_fusion(vector_ranks, keyword_ranks)
            if not fused:
                return []

            top_ids = [
                cid
                for cid, _ in sorted(fused.items(), key=lambda item: item[1], reverse=True)[:limit]
            ]
            rows = await conn.fetch(
                """
                SELECT
                    c.id AS chunk_row_id,
                    c.document_id,
                    c.chunk_index,
                    c.page_label,
                    c.content,
                    d.source_kind,
                    d.kelas_id,
                    d.course_name,
                    d.sesi_number,
                    d.title,
                    d.filename,
                    d.source_url
                FROM mcp_rag_chunks c
                JOIN mcp_rag_documents d ON d.id = c.document_id
                WHERE c.user_id = $1 AND c.id = ANY($2::bigint[])
                """,
                user_id,
                top_ids,
            )
            by_id = {int(row["chunk_row_id"]): row for row in rows}

            neighbor_map: dict[tuple[int, int], str] = {}
            if include_neighbors and rows:
                doc_ids = list({int(r["document_id"]) for r in rows})
                nb_rows = await conn.fetch(
                    """
                    SELECT document_id, chunk_index, content
                    FROM mcp_rag_chunks
                    WHERE user_id = $1 AND document_id = ANY($2::bigint[])
                    """,
                    user_id,
                    doc_ids,
                )
                for nb in nb_rows:
                    neighbor_map[(int(nb["document_id"]), int(nb["chunk_index"]))] = str(
                        nb["content"]
                    )

            hits: list[RagSearchHit] = []
            for cid in top_ids:
                row = by_id.get(cid)
                if row is None:
                    continue
                doc_id = int(row["document_id"])
                c_idx = int(row["chunk_index"])
                hits.append(
                    RagSearchHit(
                        document_id=doc_id,
                        chunk_index=c_idx,
                        page_label=row["page_label"],
                        source_kind=str(row["source_kind"]),
                        kelas_id=int(row["kelas_id"]) if row["kelas_id"] is not None else None,
                        course_name=row["course_name"],
                        sesi_number=int(row["sesi_number"]) if row["sesi_number"] is not None else None,
                        title=str(row["title"]),
                        filename=str(row["filename"]),
                        source_url=row["source_url"],
                        content=str(row["content"]),
                        previous_chunk=neighbor_map.get((doc_id, c_idx - 1))
                        if include_neighbors
                        else None,
                        next_chunk=neighbor_map.get((doc_id, c_idx + 1))
                        if include_neighbors
                        else None,
                        score=round(fused[cid], 6),
                        vector_score=round(vector_scores[cid], 6)
                        if cid in vector_scores
                        else None,
                        keyword_score=round(keyword_scores[cid], 6)
                        if cid in keyword_scores
                        else None,
                    )
                )
            return hits

    async def delete_rag_documents(
        self,
        user_id: int,
        *,
        document_id: int | None = None,
        kelas_id: int | None = None,
        clear_all: bool = False,
    ) -> int:
        pool = await self._ensure_ready()
        async with pool.acquire() as conn:
            if clear_all:
                rows = await conn.fetch(
                    "DELETE FROM mcp_rag_documents WHERE user_id = $1 RETURNING id",
                    user_id,
                )
            elif document_id is not None:
                rows = await conn.fetch(
                    "DELETE FROM mcp_rag_documents WHERE user_id = $1 AND id = $2 RETURNING id",
                    user_id,
                    document_id,
                )
            elif kelas_id is not None:
                rows = await conn.fetch(
                    "DELETE FROM mcp_rag_documents WHERE user_id = $1 AND kelas_id = $2 RETURNING id",
                    user_id,
                    kelas_id,
                )
            else:
                return 0
            return len(rows)

    async def get_or_create_owner_user(self) -> UserRecord:
        return await self.upsert_oauth_user(
            OWNER_OAUTH_EMAIL,
            display_name="Owner (Local / Static Bearer)",
        )

    async def load_app_settings(self) -> dict[str, str | None]:
        pool = await self._ensure_ready()
        async with pool.acquire() as conn:
            rows = await conn.fetch(
                "SELECT key, value_text, value_enc, is_secret FROM mcp_app_settings"
            )
        out: dict[str, str | None] = {}
        for row in rows:
            key = str(row["key"])
            enc = row["value_enc"]
            raw = row["value_text"]
            if enc:
                try:
                    out[key] = self._box.decrypt_text(str(enc), aad=_app_setting_aad(key))
                except ValueError:
                    out[key] = None
            elif raw is not None and str(raw).strip():
                out[key] = str(raw).strip()
            else:
                out[key] = None
        return out

    async def set_app_setting(
        self,
        key: str,
        value: str | None,
        *,
        is_secret: bool = False,
        description: str | None = None,
    ) -> None:
        clean_key = key.strip().lower()
        if not clean_key:
            raise ValueError("Setting key cannot be empty.")
        clean_val = value.strip() if value is not None and value.strip() else None
        if is_secret and clean_val is not None:
            value_text = None
            value_enc = self._box.encrypt_text(clean_val, aad=_app_setting_aad(clean_key))
        else:
            value_text = clean_val
            value_enc = None
        pool = await self._ensure_ready()
        async with pool.acquire() as conn:
            await conn.execute(
                """
                INSERT INTO mcp_app_settings (key, value_text, value_enc, is_secret, description, updated_at)
                VALUES ($1, $2, $3, $4, $5, now())
                ON CONFLICT (key) DO UPDATE
                SET value_text = EXCLUDED.value_text,
                    value_enc = EXCLUDED.value_enc,
                    is_secret = EXCLUDED.is_secret,
                    description = COALESCE(EXCLUDED.description, mcp_app_settings.description),
                    updated_at = now()
                """,
                clean_key,
                value_text,
                value_enc,
                is_secret,
                description,
            )

    async def save_lms_file_url(
        self,
        user_id: int,
        *,
        file_url: str,
        filename: str,
        kelas_id: int | None = None,
        sesi_number: int | None = None,
        source_kind: str | None = None,
        source_portal: str = "lms",
    ) -> LmsFileRecord:
        pool = await self._ensure_ready()
        async with pool.acquire() as conn:
            row = await conn.fetchrow(
                """
                INSERT INTO mcp_lms_files (
                    user_id, kelas_id, sesi_number, source_kind, source_portal, filename, file_url
                )
                VALUES ($1, $2, $3, $4, $5, $6, $7)
                ON CONFLICT (user_id, file_url) DO UPDATE
                SET kelas_id = COALESCE(EXCLUDED.kelas_id, mcp_lms_files.kelas_id),
                    sesi_number = COALESCE(EXCLUDED.sesi_number, mcp_lms_files.sesi_number),
                    source_kind = COALESCE(EXCLUDED.source_kind, mcp_lms_files.source_kind),
                    source_portal = EXCLUDED.source_portal,
                    filename = EXCLUDED.filename,
                    updated_at = now()
                RETURNING id, user_id, kelas_id, sesi_number, source_kind, source_portal, filename, file_url
                """,
                user_id,
                kelas_id,
                sesi_number,
                source_kind,
                source_portal,
                filename,
                file_url,
            )
        return LmsFileRecord(**dict(row))


class InMemoryDatabase:
    """In-memory AppDatabase implementation with real SecretBox encryption for unit tests."""

    def __init__(self, secret: str = "test-secret-key-with-at-least-32-chars") -> None:
        self._box = SecretBox(secret)
        self._lock = asyncio.Lock()
        self._next_id = 1
        self._users: dict[int, dict[str, Any]] = {}
        self._sessions: dict[tuple[int, str], tuple[str, str | None, str]] = {}
        self._jtis: dict[tuple[str, str], int] = {}
        self._next_rag_doc_id = 1
        self._rag_docs: dict[int, dict[str, Any]] = {}
        self._rag_chunks: dict[int, list[dict[str, Any]]] = {}
        self._app_settings: dict[str, tuple[str | None, str | None, bool]] = {}
        self._next_lms_file_id = 1
        self._lms_files: dict[tuple[int, str], LmsFileRecord] = {}

    async def ensure_schema(self) -> None:
        return None

    async def close(self) -> None:
        return None

    async def ping(self) -> bool:
        return True

    @staticmethod
    def _to_record(row: dict[str, Any]) -> UserRecord:
        return UserRecord(
            id=row["id"],
            oauth_email=row["oauth_email"],
            google_sub=row["google_sub"],
            display_name=row["display_name"],
            lms_email=row["lms_email"],
            has_lms_password=bool(row["lms_password_enc"]),
            credentials_verified_at=row["credentials_verified_at"],
        )

    async def upsert_oauth_user(
        self,
        oauth_email: str,
        *,
        google_sub: str | None = None,
        display_name: str | None = None,
    ) -> UserRecord:
        clean_email = oauth_email.strip().lower()
        clean_sub = (google_sub or "").strip() or None
        clean_name = (display_name or "").strip() or None
        async with self._lock:
            found: dict[str, Any] | None = None
            if clean_sub:
                for row in self._users.values():
                    if row["google_sub"] == clean_sub:
                        found = row
                        break
            if found is None:
                for row in self._users.values():
                    if row["oauth_email"].lower() == clean_email:
                        found = row
                        break
            if found is None:
                uid = self._next_id
                self._next_id += 1
                found = {
                    "id": uid,
                    "oauth_email": clean_email,
                    "google_sub": clean_sub,
                    "display_name": clean_name,
                    "lms_email": clean_email,
                    "lms_password_enc": None,
                    "credentials_verified_at": None,
                }
                self._users[uid] = found
            else:
                found["oauth_email"] = clean_email
                if clean_sub and not found["google_sub"]:
                    found["google_sub"] = clean_sub
                if clean_name:
                    found["display_name"] = clean_name
                if not found["lms_email"]:
                    found["lms_email"] = clean_email
            return self._to_record(found)

    async def get_user_by_id(self, user_id: int) -> UserRecord | None:
        async with self._lock:
            row = self._users.get(user_id)
            return self._to_record(row) if row is not None else None

    async def get_user_by_oauth_email(self, oauth_email: str) -> UserRecord | None:
        clean_email = oauth_email.strip().lower()
        async with self._lock:
            for row in self._users.values():
                if row["oauth_email"].lower() == clean_email:
                    return self._to_record(row)
            return None

    async def set_user_lms_credentials(
        self, user_id: int, lms_email: str, lms_password: str
    ) -> UserRecord:
        clean_lms_email = lms_email.strip().lower()
        if not clean_lms_email or not lms_password:
            raise ValueError("lms_email and lms_password are required.")
        async with self._lock:
            row = self._users.get(user_id)
            if row is None:
                raise KeyError(f"User {user_id} not found.")
            row["lms_email"] = clean_lms_email
            row["lms_password_enc"] = self._box.encrypt_text(
                lms_password, aad=_password_aad(user_id)
            )
            row["credentials_verified_at"] = datetime.now(timezone.utc)
            return self._to_record(row)

    async def get_user_lms_credentials(
        self, user_id: int
    ) -> tuple[str | None, str | None]:
        async with self._lock:
            row = self._users.get(user_id)
            if row is None:
                return None, None
            effective_email = row["lms_email"] or row["oauth_email"]
            enc_pw = row["lms_password_enc"]
            if not enc_pw:
                return effective_email, None
            try:
                return effective_email, self._box.decrypt_text(
                    enc_pw, aad=_password_aad(user_id)
                )
            except ValueError:
                return effective_email, None

    async def clear_user_lms_credentials(self, user_id: int) -> None:
        async with self._lock:
            row = self._users.get(user_id)
            if row is not None:
                row["lms_password_enc"] = None
                row["credentials_verified_at"] = None

    async def load_user_session(self, user_id: int) -> SessionData:
        async with self._lock:
            primary_cookies: dict[str, str] = {}
            primary_version: str | None = None
            origins: dict[str, OriginSession] = {}
            latest_updated = ""
            for (uid, db_origin), (cookies_enc, version, updated_at) in self._sessions.items():
                if uid != user_id:
                    continue
                if updated_at > latest_updated:
                    latest_updated = updated_at
                try:
                    decoded = self._box.decrypt_json(
                        cookies_enc, aad=_session_aad(user_id, db_origin)
                    )
                    cookies = {str(k): str(v) for k, v in decoded.items()}
                except ValueError:
                    continue
                if db_origin == _PRIMARY_ORIGIN_KEY:
                    primary_cookies = cookies
                    primary_version = version
                else:
                    origins[db_origin] = OriginSession(
                        cookies=cookies, inertia_version=version
                    )
            return SessionData(
                cookies=primary_cookies,
                inertia_version=primary_version,
                origins=origins,
                updated_at=latest_updated,
            )

    async def update_user_origin_session(
        self,
        user_id: int,
        origin_key: str | None,
        *,
        cookies: dict[str, str],
        inertia_version: str | None,
    ) -> SessionData:
        db_origin = _db_origin_key(origin_key)
        async with self._lock:
            if not cookies and inertia_version is None:
                self._sessions.pop((user_id, db_origin), None)
            else:
                cookies_enc = self._box.encrypt_json(
                    dict(cookies), aad=_session_aad(user_id, db_origin)
                )
                self._sessions[(user_id, db_origin)] = (
                    cookies_enc,
                    inertia_version,
                    datetime.now(timezone.utc).isoformat(),
                )
        return await self.load_user_session(user_id)

    async def clear_user_sessions(
        self, user_id: int, origin_key: str | None = None
    ) -> None:
        async with self._lock:
            keys = [
                key
                for key in self._sessions
                if key[0] == user_id and (origin_key is None or key[1] == origin_key)
            ]
            for key in keys:
                self._sessions.pop(key, None)

    async def consume_jti(
        self, kind: JtiKind, jti: str, expires_at_epoch: int
    ) -> bool:
        if not jti:
            return False
        now = int(datetime.now(timezone.utc).timestamp())
        async with self._lock:
            expired = [k for k, exp in self._jtis.items() if exp <= now]
            for k in expired:
                self._jtis.pop(k, None)
            key = (kind, jti)
            if key in self._jtis:
                return False
            self._jtis[key] = expires_at_epoch
            return True

    async def is_jti_consumed(self, kind: JtiKind, jti: str) -> bool:
        if not jti:
            return True
        now = int(datetime.now(timezone.utc).timestamp())
        async with self._lock:
            exp = self._jtis.get((kind, jti))
            return exp is not None and exp > now

    @staticmethod
    def _doc_summary_from_dict(row: dict[str, Any]) -> RagDocumentSummary:
        return RagDocumentSummary(
            id=int(row["id"]),
            source_key=str(row["source_key"]),
            kelas_id=row["kelas_id"],
            course_name=row["course_name"],
            sesi_number=row["sesi_number"],
            source_kind=row["source_kind"],
            title=row["title"],
            filename=row["filename"],
            source_url=row["source_url"],
            content_sha256=row["content_sha256"],
            char_count=row["char_count"],
            chunk_count=row["chunk_count"],
            page_count=row["page_count"],
            extraction_method=row["extraction_method"],
            embedding_model=row["embedding_model"],
            updated_at=row["updated_at"],
        )

    async def get_rag_document_by_source_key(
        self, user_id: int, source_key: str
    ) -> RagDocumentSummary | None:
        async with self._lock:
            for row in self._rag_docs.values():
                if row["user_id"] == user_id and row["source_key"] == source_key:
                    return self._doc_summary_from_dict(row)
            return None

    async def replace_rag_document(
        self,
        user_id: int,
        doc: RagDocumentInput,
        chunks: Sequence[RagChunkInput],
        *,
        max_docs: int,
        max_chunks: int,
    ) -> RagDocumentSummary:
        async with self._lock:
            existing_id: int | None = None
            other_docs = 0
            other_chunks = 0
            for doc_id, row in self._rag_docs.items():
                if row["user_id"] != user_id:
                    continue
                if row["source_key"] == doc.source_key:
                    existing_id = doc_id
                else:
                    other_docs += 1
                    other_chunks += len(self._rag_chunks.get(doc_id, []))

            if other_docs + 1 > max_docs:
                raise RagQuotaExceededError(
                    f"Kuota maksimum {max_docs} dokumen tercapai; hapus dokumen lama via lms_delete_indexed_materials."
                )
            if other_chunks + len(chunks) > max_chunks:
                raise RagQuotaExceededError(
                    f"Kuota maksimum {max_chunks} chunk tercapai; hapus dokumen lama via lms_delete_indexed_materials."
                )

            if existing_id is None:
                doc_id = self._next_rag_doc_id
                self._next_rag_doc_id += 1
            else:
                doc_id = existing_id

            now = datetime.now(timezone.utc)
            saved = {
                "id": doc_id,
                "user_id": user_id,
                "source_key": doc.source_key,
                "kelas_id": doc.kelas_id,
                "course_name": doc.course_name,
                "sesi_number": doc.sesi_number,
                "source_kind": doc.source_kind,
                "title": doc.title,
                "filename": doc.filename,
                "source_url": doc.source_url,
                "content_sha256": doc.content_sha256,
                "mime_type": doc.mime_type,
                "char_count": doc.char_count,
                "chunk_count": len(chunks),
                "page_count": doc.page_count,
                "extraction_method": doc.extraction_method,
                "embedding_model": doc.embedding_model,
                "metadata": dict(doc.metadata),
                "updated_at": now,
            }
            self._rag_docs[doc_id] = saved
            self._rag_chunks[doc_id] = [
                {
                    "row_id": (doc_id * 100_000) + chunk.chunk_index,
                    "document_id": doc_id,
                    "chunk_index": chunk.chunk_index,
                    "page_label": chunk.page_label,
                    "content": chunk.content,
                    "embedding": list(chunk.embedding) if chunk.embedding is not None else None,
                    "embedding_model": chunk.embedding_model,
                }
                for chunk in chunks
            ]
            return self._doc_summary_from_dict(saved)

    async def list_rag_documents(
        self,
        user_id: int,
        *,
        kelas_id: int | None = None,
        source_kind: str | None = None,
        limit: int = 50,
    ) -> dict[str, Any]:
        async with self._lock:
            user_docs = [row for row in self._rag_docs.values() if row["user_id"] == user_id]
            filtered = [
                row
                for row in user_docs
                if (kelas_id is None or row["kelas_id"] == kelas_id)
                and (not source_kind or row["source_kind"] == source_kind)
            ]
            filtered.sort(key=lambda r: r["updated_at"], reverse=True)
            total_chunks = sum(int(r["chunk_count"]) for r in user_docs)
            return {
                "documents": [
                    self._doc_summary_from_dict(r).model_dump(mode="json")
                    for r in filtered[:limit]
                ],
                "total_documents": len(user_docs),
                "total_chunks": total_chunks,
            }

    async def search_rag_chunks(
        self,
        user_id: int,
        *,
        query: str,
        query_embedding: list[float] | None,
        embedding_model: str | None,
        kelas_id: int | None = None,
        source_kind: str | None = None,
        limit: int = 8,
        search_mode: SearchMode = "hybrid",
        include_neighbors: bool = True,
    ) -> list[RagSearchHit]:
        async with self._lock:
            terms = extract_query_terms(query)
            raw_lower = query.strip().lower()
            candidates: list[tuple[dict[str, Any], dict[str, Any]]] = []
            for doc in self._rag_docs.values():
                if doc["user_id"] != user_id:
                    continue
                if kelas_id is not None and doc["kelas_id"] != kelas_id:
                    continue
                if source_kind and doc["source_kind"] != source_kind:
                    continue
                for chunk in self._rag_chunks.get(doc["id"], []):
                    candidates.append((doc, chunk))

            vector_scores: dict[int, float] = {}
            keyword_scores: dict[int, float] = {}
            by_row: dict[int, tuple[dict[str, Any], dict[str, Any]]] = {}

            for doc, chunk in candidates:
                rid = int(chunk["row_id"])
                by_row[rid] = (doc, chunk)
                if (
                    search_mode != "keyword"
                    and query_embedding is not None
                    and embedding_model
                    and chunk["embedding"] is not None
                    and chunk["embedding_model"] == embedding_model
                ):
                    vector_scores[rid] = cosine_dot(query_embedding, chunk["embedding"])

                if search_mode != "vector":
                    text_lower = str(chunk["content"]).lower()
                    if terms:
                        matched = sum(1 for tok in terms if tok in text_lower)
                        if matched > 0:
                            freq = sum(text_lower.count(tok) for tok in terms)
                            keyword_scores[rid] = matched + min(0.9, freq * 0.05)
                    elif raw_lower and raw_lower in text_lower:
                        keyword_scores[rid] = 1.0

            vector_ranks = sorted(vector_scores.items(), key=lambda kv: kv[1], reverse=True)
            keyword_ranks = sorted(keyword_scores.items(), key=lambda kv: kv[1], reverse=True)
            fused = reciprocal_rank_fusion(vector_ranks, keyword_ranks)
            if not fused:
                return []

            top_ids = [
                rid
                for rid, _ in sorted(fused.items(), key=lambda kv: kv[1], reverse=True)[:limit]
            ]
            hits: list[RagSearchHit] = []
            for rid in top_ids:
                doc, chunk = by_row[rid]
                doc_id = int(doc["id"])
                c_idx = int(chunk["chunk_index"])
                prev_txt: str | None = None
                next_txt: str | None = None
                if include_neighbors:
                    for nb in self._rag_chunks.get(doc_id, []):
                        if int(nb["chunk_index"]) == c_idx - 1:
                            prev_txt = str(nb["content"])
                        elif int(nb["chunk_index"]) == c_idx + 1:
                            next_txt = str(nb["content"])

                hits.append(
                    RagSearchHit(
                        document_id=doc_id,
                        chunk_index=c_idx,
                        page_label=chunk["page_label"],
                        source_kind=str(doc["source_kind"]),
                        kelas_id=doc["kelas_id"],
                        course_name=doc["course_name"],
                        sesi_number=doc["sesi_number"],
                        title=str(doc["title"]),
                        filename=str(doc["filename"]),
                        source_url=doc["source_url"],
                        content=str(chunk["content"]),
                        previous_chunk=prev_txt,
                        next_chunk=next_txt,
                        score=round(fused[rid], 6),
                        vector_score=round(vector_scores[rid], 6)
                        if rid in vector_scores
                        else None,
                        keyword_score=round(keyword_scores[rid], 6)
                        if rid in keyword_scores
                        else None,
                    )
                )
            return hits

    async def delete_rag_documents(
        self,
        user_id: int,
        *,
        document_id: int | None = None,
        kelas_id: int | None = None,
        clear_all: bool = False,
    ) -> int:
        async with self._lock:
            to_delete: list[int] = []
            for doc_id, row in self._rag_docs.items():
                if row["user_id"] != user_id:
                    continue
                if clear_all:
                    to_delete.append(doc_id)
                elif document_id is not None and doc_id == document_id:
                    to_delete.append(doc_id)
                elif kelas_id is not None and row["kelas_id"] == kelas_id:
                    to_delete.append(doc_id)
            for doc_id in to_delete:
                self._rag_docs.pop(doc_id, None)
                self._rag_chunks.pop(doc_id, None)
            return len(to_delete)

    async def get_or_create_owner_user(self) -> UserRecord:
        return await self.upsert_oauth_user(
            OWNER_OAUTH_EMAIL,
            display_name="Owner (Local / Static Bearer)",
        )

    async def load_app_settings(self) -> dict[str, str | None]:
        async with self._lock:
            out: dict[str, str | None] = {}
            for key, (val_text, val_enc, _is_secret) in self._app_settings.items():
                if val_enc:
                    try:
                        out[key] = self._box.decrypt_text(val_enc, aad=_app_setting_aad(key))
                    except ValueError:
                        out[key] = None
                elif val_text is not None and val_text.strip():
                    out[key] = val_text.strip()
                else:
                    out[key] = None
            return out

    async def set_app_setting(
        self,
        key: str,
        value: str | None,
        *,
        is_secret: bool = False,
        description: str | None = None,
    ) -> None:
        clean_key = key.strip().lower()
        if not clean_key:
            raise ValueError("Setting key cannot be empty.")
        clean_val = value.strip() if value is not None and value.strip() else None
        async with self._lock:
            if is_secret and clean_val is not None:
                val_enc = self._box.encrypt_text(clean_val, aad=_app_setting_aad(clean_key))
                self._app_settings[clean_key] = (None, val_enc, True)
            else:
                self._app_settings[clean_key] = (clean_val, None, is_secret)

    async def save_lms_file_url(
        self,
        user_id: int,
        *,
        file_url: str,
        filename: str,
        kelas_id: int | None = None,
        sesi_number: int | None = None,
        source_kind: str | None = None,
        source_portal: str = "lms",
    ) -> LmsFileRecord:
        async with self._lock:
            key = (user_id, file_url)
            existing = self._lms_files.get(key)
            if existing is not None:
                updated = existing.model_copy(
                    update={
                        "kelas_id": kelas_id if kelas_id is not None else existing.kelas_id,
                        "sesi_number": sesi_number if sesi_number is not None else existing.sesi_number,
                        "source_kind": source_kind if source_kind is not None else existing.source_kind,
                        "source_portal": source_portal,
                        "filename": filename,
                    }
                )
                self._lms_files[key] = updated
                return updated
            record = LmsFileRecord(
                id=self._next_lms_file_id,
                user_id=user_id,
                kelas_id=kelas_id,
                sesi_number=sesi_number,
                source_kind=source_kind,
                source_portal=source_portal,
                filename=filename,
                file_url=file_url,
            )
            self._next_lms_file_id += 1
            self._lms_files[key] = record
            return record


class PostgresAsyncSessionStore(AsyncSessionStore):
    """Per-user AsyncSessionStore backed by AppDatabase."""

    def __init__(self, db: AppDatabase, user_id: int) -> None:
        self._db = db
        self._user_id = user_id

    async def load(self) -> SessionData:
        return await self._db.load_user_session(self._user_id)

    async def update_origin(
        self,
        origin_key: str | None,
        *,
        cookies: dict[str, str],
        inertia_version: str | None,
    ) -> SessionData:
        return await self._db.update_user_origin_session(
            self._user_id,
            origin_key,
            cookies=cookies,
            inertia_version=inertia_version,
        )

    async def clear(self) -> None:
        await self._db.clear_user_sessions(self._user_id)


class PostgresCredentialProvider(CredentialProvider):
    """Per-user encrypted LMS/SIAKAD CredentialProvider backed by AppDatabase."""

    def __init__(
        self,
        db: AppDatabase,
        user_id: int,
        *,
        fallback_email: str | None = None,
    ) -> None:
        self._db = db
        self._user_id = user_id
        self._fallback_email = fallback_email

    async def default_email(self) -> str | None:
        email, _ = await self._db.get_user_lms_credentials(self._user_id)
        return email or self._fallback_email

    async def has_credentials(self) -> bool:
        email, password = await self._db.get_user_lms_credentials(self._user_id)
        return bool(email and password)

    async def get_credentials(self) -> tuple[str | None, str | None]:
        return await self._db.get_user_lms_credentials(self._user_id)

    async def save_credentials(self, email: str, password: str) -> None:
        await self._db.set_user_lms_credentials(self._user_id, email, password)

    async def clear_credentials(self) -> None:
        await self._db.clear_user_lms_credentials(self._user_id)


class DatabaseRagStoreAdapter:
    """Per-user RagStore backed by PostgreSQL or InMemoryDatabase."""

    def __init__(self, db: AppDatabase, user_id: int) -> None:
        self._db = db
        self._user_id = user_id

    async def get_document_by_source_key(self, source_key: str) -> RagDocumentSummary | None:
        return await self._db.get_rag_document_by_source_key(self._user_id, source_key)

    async def replace_document(
        self,
        doc: RagDocumentInput,
        chunks: Sequence[RagChunkInput],
        *,
        max_docs: int,
        max_chunks: int,
    ) -> RagDocumentSummary:
        return await self._db.replace_rag_document(
            self._user_id,
            doc,
            chunks,
            max_docs=max_docs,
            max_chunks=max_chunks,
        )

    async def list_documents(
        self,
        *,
        kelas_id: int | None = None,
        source_kind: str | None = None,
        limit: int = 50,
    ) -> dict[str, Any]:
        return await self._db.list_rag_documents(
            self._user_id,
            kelas_id=kelas_id,
            source_kind=source_kind,
            limit=limit,
        )

    async def search_chunks(
        self,
        *,
        query: str,
        query_embedding: list[float] | None,
        embedding_model: str | None,
        kelas_id: int | None = None,
        source_kind: str | None = None,
        limit: int = 8,
        search_mode: SearchMode = "hybrid",
        include_neighbors: bool = True,
    ) -> list[RagSearchHit]:
        return await self._db.search_rag_chunks(
            self._user_id,
            query=query,
            query_embedding=query_embedding,
            embedding_model=embedding_model,
            kelas_id=kelas_id,
            source_kind=source_kind,
            limit=limit,
            search_mode=search_mode,
            include_neighbors=include_neighbors,
        )

    async def delete_documents(
        self,
        *,
        document_id: int | None = None,
        kelas_id: int | None = None,
        clear_all: bool = False,
    ) -> int:
        return await self._db.delete_rag_documents(
            self._user_id,
            document_id=document_id,
            kelas_id=kelas_id,
            clear_all=clear_all,
        )


class DatabaseLmsFileStoreAdapter:
    """Per-user LmsFileStore backed by PostgreSQL or InMemoryDatabase."""

    def __init__(self, db: AppDatabase, user_id: int) -> None:
        self._db = db
        self._user_id = user_id

    async def save_file_url(
        self,
        *,
        file_url: str,
        filename: str,
        kelas_id: int | None = None,
        sesi_number: int | None = None,
        source_kind: str | None = None,
        source_portal: str = "lms",
    ) -> LmsFileRecord:
        return await self._db.save_lms_file_url(
            self._user_id,
            file_url=file_url,
            filename=filename,
            kelas_id=kelas_id,
            sesi_number=sesi_number,
            source_kind=source_kind,
            source_portal=source_portal,
        )


class SqliteLmsFileStore:
    """Local SQLite fallback for mcp_lms_files when DATABASE_URL is not configured."""

    def __init__(self, db_path: Path, *, user_id: int = 0) -> None:
        self._db_path = db_path
        self._user_id = user_id
        self._initialized = False

    def _connect(self) -> sqlite3.Connection:
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(self._db_path)
        conn.row_factory = sqlite3.Row
        if not self._initialized:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS mcp_lms_files (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER NOT NULL,
                    kelas_id INTEGER,
                    sesi_number INTEGER,
                    source_kind TEXT,
                    source_portal TEXT NOT NULL DEFAULT 'lms',
                    filename TEXT NOT NULL,
                    file_url TEXT NOT NULL,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    UNIQUE (user_id, file_url)
                )
                """
            )
            conn.commit()
            self._initialized = True
        return conn

    def _save_sync(
        self,
        *,
        file_url: str,
        filename: str,
        kelas_id: int | None,
        sesi_number: int | None,
        source_kind: str | None,
        source_portal: str,
    ) -> LmsFileRecord:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO mcp_lms_files (
                    user_id, kelas_id, sesi_number, source_kind, source_portal, filename, file_url
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT (user_id, file_url) DO UPDATE
                SET kelas_id = COALESCE(excluded.kelas_id, mcp_lms_files.kelas_id),
                    sesi_number = COALESCE(excluded.sesi_number, mcp_lms_files.sesi_number),
                    source_kind = COALESCE(excluded.source_kind, mcp_lms_files.source_kind),
                    source_portal = excluded.source_portal,
                    filename = excluded.filename,
                    updated_at = CURRENT_TIMESTAMP
                """,
                (
                    self._user_id,
                    kelas_id,
                    sesi_number,
                    source_kind,
                    source_portal,
                    filename,
                    file_url,
                ),
            )
            conn.commit()
            row = conn.execute(
                """
                SELECT id, user_id, kelas_id, sesi_number, source_kind, source_portal, filename, file_url
                FROM mcp_lms_files
                WHERE user_id = ? AND file_url = ?
                """,
                (self._user_id, file_url),
            ).fetchone()
        assert row is not None
        return LmsFileRecord(**dict(row))

    async def save_file_url(
        self,
        *,
        file_url: str,
        filename: str,
        kelas_id: int | None = None,
        sesi_number: int | None = None,
        source_kind: str | None = None,
        source_portal: str = "lms",
    ) -> LmsFileRecord:
        return await asyncio.to_thread(
            self._save_sync,
            file_url=file_url,
            filename=filename,
            kelas_id=kelas_id,
            sesi_number=sesi_number,
            source_kind=source_kind,
            source_portal=source_portal,
        )
