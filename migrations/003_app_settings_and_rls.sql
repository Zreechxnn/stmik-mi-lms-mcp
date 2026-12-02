-- Runtime application configuration table and Supabase Row-Level Security hardening.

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

-- Lock down Supabase PostgREST Data API (anon / authenticated roles) while backend postgres role retains BYPASSRLS access.
ALTER TABLE mcp_users ENABLE ROW LEVEL SECURITY;
ALTER TABLE mcp_portal_sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE mcp_oauth_jti_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE mcp_rag_documents ENABLE ROW LEVEL SECURITY;
ALTER TABLE mcp_rag_chunks ENABLE ROW LEVEL SECURITY;
ALTER TABLE mcp_app_settings ENABLE ROW LEVEL SECURITY;

DO $$
BEGIN
    REVOKE ALL ON TABLE
        mcp_users,
        mcp_portal_sessions,
        mcp_oauth_jti_events,
        mcp_rag_documents,
        mcp_rag_chunks,
        mcp_app_settings
    FROM PUBLIC;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
        REVOKE ALL ON TABLE
            mcp_users,
            mcp_portal_sessions,
            mcp_oauth_jti_events,
            mcp_rag_documents,
            mcp_rag_chunks,
            mcp_app_settings
        FROM anon;
    END IF;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
        REVOKE ALL ON TABLE
            mcp_users,
            mcp_portal_sessions,
            mcp_oauth_jti_events,
            mcp_rag_documents,
            mcp_rag_chunks,
            mcp_app_settings
        FROM authenticated;
    END IF;
END
$$;
