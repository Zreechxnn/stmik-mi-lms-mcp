-- Consolidated Supabase PostgreSQL schema for STMIK-MI LMS & SIAKAD MCP Server.
-- Safe to copy-paste and re-run idempotently inside the Supabase SQL Editor.

-- 1. Extensions for Hybrid Vector + Indonesian Full-Text Search
CREATE EXTENSION IF NOT EXISTS vector;
CREATE EXTENSION IF NOT EXISTS pg_trgm;

-- 2. Public OAuth Users & Encrypted Per-User LMS/SIAKAD Credentials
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

-- 3. Encrypted Per-Origin Portal Cookies (LMS & SIAKAD)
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

-- 4. Persistent OAuth 2.1 Replay & Token Revocation JTIs
CREATE TABLE IF NOT EXISTS mcp_oauth_jti_events (
    kind TEXT NOT NULL CHECK (kind IN ('state', 'link', 'code', 'revoked')),
    jti TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (kind, jti)
);

CREATE INDEX IF NOT EXISTS mcp_oauth_jti_events_expires_idx
    ON mcp_oauth_jti_events (expires_at);

-- 5. Per-User RAG Documents & Chunks (pgvector HNSW + Indonesian FTS + pg_trgm)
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

-- 6. Application Configuration & Encrypted AI API Keys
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

-- 7. Per-User LMS File URLs (direct URL storage without Google Drive)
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

-- 8. Supabase PostgREST Row-Level Security Hardening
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
