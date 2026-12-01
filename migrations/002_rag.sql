-- Multi-tenant RAG schema with pgvector HNSW, Indonesian FTS, and pg_trgm fallback.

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
