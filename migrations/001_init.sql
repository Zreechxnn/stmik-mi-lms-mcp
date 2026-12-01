-- Initial PostgreSQL schema for public multi-tenant STMIK-MI LMS & SIAKAD MCP server.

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
