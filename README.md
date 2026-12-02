# STMIK-MI LMS & SIAKAD MCP Server

Public, multi-tenant Model Context Protocol (MCP) server connecting Antigravity, Gemini, and ChatGPT to STMIK Mardira Indonesia's **LMS** (`https://lms.stmik-mi.ac.id/gate`) and **SIAKAD** (`https://siakadmi.stmik-mi.ac.id`) portals, backed by **PostgreSQL (Supabase)**.

## Features

- **Dual Transport & Persistent Hosting**:
  - Local **`stdio`** transport (compatible with `lms-stmik-mcp-local/` features).
  - Remote **`streamable-http`** (`/mcp`) and **`sse`** (`/sse`) transports for **Docker / Docker Compose** or **Vercel Python ASGI** (`app.py`).
- **PostgreSQL Multi-Tenant Persistence (Supabase Compatible)**:
  - Stores per-user OAuth profiles (`mcp_users`), AES-256-GCM encrypted LMS/SIAKAD credentials and per-origin session cookies (`mcp_portal_sessions`), and OAuth replay/revocation JTIs (`mcp_oauth_jti_events`) across containers and serverless instances.
  - Compatible with both Supabase Supavisor Session Pooler (`:5432`) and Transaction Pooler (`:6543`) via `asyncpg` (`statement_cache_size=0`, TLS `sslmode=require`).
- **Public Google OAuth 2.1 + Per-User LMS Linking**:
  - Accepts **any verified Google account** (`MCP_OAUTH_PUBLIC_ACCESS=true`, `email_verified=true`).
  - After Google Sign-In, new users are guided once to `/oauth/lms-link` (with their OAuth email pre-filled and editable if their LMS email differs, plus a *"Skip & log in via chat tool"* option).
  - Subsequent OAuth logins skip `/oauth/lms-link` automatically once verified credentials are saved.
  - In-chat `lms_login_credentials` defaults `email` to the user's OAuth/linked LMS email (never global `.env` credentials) and saves encrypted credentials per user.
  - Static Bearer token (`MCP_AUTH_TOKEN`) remains supported alongside OAuth 2.1 for owner CLI usage.
- **Full 52-Tool LMS + SIAKAD + Document RAG Parity**:
  - **23 LMS Tools**: `lms_auth_status`, `lms_login_google` (local `stdio` Mozilla Firefox SSO supporting `lms` / `siakad` / `both`), `lms_login_credentials`, `lms_logout` (with optional `forget_credentials=True`), `lms_get_dashboard`, `lms_get_weekly_schedule`, `lms_list_classes`, `lms_get_class_detail`, `lms_get_exam_detail`, `lms_get_exam_submission`, `lms_submit_exam_upload`, `lms_enter_exam_room`, `lms_save_exam_option`, `lms_save_exam_options`, `lms_submit_exam_room`, `lms_get_krs_history`, `lms_get_profile`, `lms_download_file`, `lms_submit_assignment`, `lms_submit_quiz`, `lms_post_forum`, `lms_record_attendance`, `lms_submit_exam_permit`.
  - **23 SIAKAD Tools**: `siakad_get_dashboard`, `siakad_get_grades`, `siakad_get_krs_history`, `siakad_get_krs_plan`, `siakad_get_schedule`, `siakad_get_bills`, `siakad_get_bill_detail`, `siakad_get_payment_history`, `siakad_get_exam_card_options`, `siakad_get_profile`, `siakad_get_research`, `siakad_update_profile` (all 9 biodata tabs), `siakad_upload_profile_photo`, `siakad_get_edom`, `siakad_submit_edom`, `siakad_submit_krs`, `siakad_get_research_form`, `siakad_submit_research`, `siakad_get_exam_card`, `siakad_download_dhs`, `siakad_get_payment_form`, `siakad_submit_payment`, `siakad_cancel_payment`.
  - **6 Lecturer Document Reader & Hybrid RAG Tools**: `lms_list_class_files`, `lms_read_document` (extracts `.pdf`, `.docx`, `.pptx`, `.xlsx`, `.txt`/`.csv`/`.html` + optional Gemini/OpenAI Vision OCR for images/scanned PDFs), `lms_index_class_materials`, `lms_search_materials` (hybrid `pgvector` HNSW + PostgreSQL Indonesian FTS/`pg_trgm` with RRF, or SQLite FTS5 locally), `lms_list_indexed_materials`, `lms_delete_indexed_materials`.
- **Remote File Security & Google Drive Persistence**:
  - In remote HTTP mode, `lms_download_file` and `siakad_download_dhs` fetch files in memory (`0` disk writes inside the container) and upload/overwrite them inside an isolated per-user subfolder within `GoogleDrive__FolderId` using `GoogleDrive__TokenJson` (automatic OAuth2 token refresh), returning shareable `drive_url` / `drive_download_url` links so files persist across Docker/PaaS redeploys.
  - Arbitrary server filesystem `file_path` uploads are blocked in remote HTTP mode; all 6 upload tools accept `file_base64` + `file_name` for web clients (`stdio` continues to save downloads locally in `LMS_DOWNLOAD_DIR` and support local `file_path`).

## Setup

### 1. Prepare `.env`

Copy `.env.example` to `.env` and configure:

- **Database (Required for persistence, credentials, and app settings)**:
  - `DATABASE_URL`: PostgreSQL connection string (e.g. Supabase pooler `postgresql://postgres.<ref>:<password>@aws-0-ap-northeast-1.pooler.supabase.com:5432/postgres`)
  - `DATABASE_SSL_MODE=require`
  - `CREDENTIAL_ENCRYPTION_KEY`: optional >=32-char secret (falls back to HKDF-derived key from `MCP_OAUTH_SIGNING_SECRET`)
- **Application Settings & LMS Credentials (Stored in PostgreSQL, NOT `.env`)**:
  - Portal URLs (`lms_base_url`, `siakad_base_url`, `lms_allowed_domains`), RAG/OCR parameters, and optional encrypted AI keys (`gemini_api_key`, `openai_api_key`) are stored in `mcp_app_settings` and loaded dynamically at runtime.
  - LMS/SIAKAD emails & passwords and session cookies live encrypted in `mcp_users` (`owner@local.mcp` for `stdio` / `static-bearer` when `DATABASE_URL` is configured, or per-Google-user in OAuth mode).
  - Manage schema and settings via CLI:
    - `uv run stmik-mi-lms-mcp db-sync-schema`
    - `uv run stmik-mi-lms-mcp db-list-settings`
    - `uv run stmik-mi-lms-mcp db-set-setting gemini_api_key --secret`
- **Google OAuth 2.1 Proxy**:
  - `MCP_PUBLIC_URL`: `https://<your-public-domain>` (origin only, no trailing slash; on Render, `RENDER_EXTERNAL_URL` is auto-detected if `MCP_PUBLIC_URL` is unset — do not leave an old `.vercel.app` URL here when deploying to Render)
  - `GOOGLE_CLIENT_ID` & `GOOGLE_CLIENT_SECRET` (Authorized redirect URI: `https://<your-public-domain>/oauth/google/callback`)
  - `MCP_OAUTH_PUBLIC_ACCESS=true`
  - `MCP_OAUTH_SIGNING_SECRET`: >=32-char random secret
  - Optional static OAuth credentials (`MCP_OAUTH_CLIENT_ID`, `MCP_OAUTH_CLIENT_SECRET`) and/or `MCP_AUTH_TOKEN`
- **Google Drive Download Storage (Required for Remote HTTP Downloads)**:
  - `GoogleDrive__TokenJson`: authorized Google Drive OAuth2 token JSON (`token`, `refresh_token`, `token_uri`, `client_id`, `client_secret`)
  - `GoogleDrive__FolderId`: target Google Drive root folder ID (per-user subfolders are created inside automatically, overwriting same-named files and sharing each file as `anyone` reader)
  - `GOOGLE_DRIVE_MAX_UPLOAD_BYTES`: optional max in-memory upload size in bytes (default `52428800` / 50 MiB)

### 2. Database Schema & Supabase Setup

For Supabase SQL Editor, copy and run the single consolidated file [migrations/supabase_schema.sql](migrations/supabase_schema.sql), which creates all tables idempotently (`mcp_users`, `mcp_portal_sessions`, `mcp_oauth_jti_events`, `mcp_rag_documents`, `mcp_rag_chunks`, `mcp_app_settings`), seeds default runtime settings, enables Row Level Security (`RLS`), and revokes direct PostgREST `anon` / `authenticated` access.

Modular migrations in [migrations/001_init.sql](migrations/001_init.sql), [migrations/002_rag.sql](migrations/002_rag.sql), and [migrations/003_app_settings_and_rls.sql](migrations/003_app_settings_and_rls.sql) are also applied idempotently at HTTP startup (protected by a PostgreSQL advisory lock) or via `uv run stmik-mi-lms-mcp db-sync-schema`.

### 3. Local Installation & Development

```powershell
Copy-Item .env.example .env
uv sync --extra dev --extra browser
uv run playwright install firefox
uv run pytest -v
```

### 4. Docker Deployment

```bash
docker compose up -d --build
curl http://127.0.0.1:8000/health
```

## Security Notes

- Never commit `.env`, `data/`, `session.json`, or `client_secret*.json`.
- HTTP OAuth mode fails closed if `DATABASE_URL`, `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `MCP_PUBLIC_URL`, or `MCP_OAUTH_SIGNING_SECRET` is missing.
- Stored LMS passwords, session cookies, and secret app settings (`gemini_api_key`, `openai_api_key`) are encrypted at rest with AES-256-GCM bound via per-record Associated Authenticated Data (`AAD`).
- All `mcp_*` tables enable PostgreSQL Row Level Security with no permissive client policies and revoke privileges from `PUBLIC`, `anon`, and `authenticated` so Supabase PostgREST Data API cannot expose credentials or session tokens.
- Remote file uploads block arbitrary server filesystem access (`file_path` outside user workspace) and validate extensions, sizes, and base64 bounds before sending multipart requests.
