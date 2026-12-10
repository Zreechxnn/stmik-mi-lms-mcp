-- Per-user LMS file URL storage (LMS documents are directly accessible without Google Drive upload).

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

ALTER TABLE mcp_lms_files ENABLE ROW LEVEL SECURITY;

DO $$
BEGIN
    REVOKE ALL ON TABLE mcp_lms_files FROM PUBLIC;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
        REVOKE ALL ON TABLE mcp_lms_files FROM anon;
    END IF;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
        REVOKE ALL ON TABLE mcp_lms_files FROM authenticated;
    END IF;
END
$$;
