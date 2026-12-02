# STMIK-MI LMS & SIAKAD MCP Server

Public, multi-tenant **Model Context Protocol (MCP)** server connecting **Antigravity**, **Gemini** (Web, Enterprise, and CLI), **ChatGPT Web**, and compatible MCP clients to STMIK Mardira Indonesia's **LMS** (`https://lms.stmik-mi.ac.id`) and **SIAKAD** (`https://siakadmi.stmik-mi.ac.id`) portals.

Built with Python 3.12, the official `mcp` SDK (`MCPServer`), `httpx`, and **PostgreSQL (Supabase)** with local JSON/SQLite fallback for single-user `stdio` workflows.

---

## Table of Contents

- [Architecture & Key Capabilities](#architecture--key-capabilities)
- [MCP Tool Catalog (52 Tools)](#mcp-tool-catalog-52-tools)
  - [LMS Tools (23)](#lms-tools-23)
  - [SIAKAD Tools (23)](#siakad-tools-23)
  - [Lecturer Document Reader & Hybrid RAG Tools (6)](#lecturer-document-reader--hybrid-rag-tools-6)
- [Database Setup & Runtime App Settings](#database-setup--runtime-app-settings)
  - [Supabase / PostgreSQL Schema](#supabase--postgresql-schema)
  - [Runtime Settings (`mcp_app_settings`) & CLI](#runtime-settings-mcp_app_settings--cli)
- [Environment Variables Reference](#environment-variables-reference)
- [Setup & Deployment](#setup--deployment)
  - [1. Local Installation (`stdio` & Development)](#1-local-installation-stdio--development)
  - [2. Docker & Docker Compose (Recommended Remote Host)](#2-docker--docker-compose-recommended-remote-host)
  - [3. Container PaaS (Render / Railway / Fly.io) & Reverse Proxy](#3-container-paas-render--railway--flyio--reverse-proxy)
  - [4. Vercel Python ASGI (`app.py`)](#4-vercel-python-asgi-apppy)
- [Connecting Remote & Local Clients](#connecting-remote--local-clients)
- [HTTP & OAuth 2.1 Endpoints Reference](#http--oauth-21-endpoints-reference)
- [Security & Privacy Architecture](#security--privacy-architecture)
- [Testing](#testing)

---

## Architecture & Key Capabilities

```mermaid
flowchart LR
    Client["MCP Client (ChatGPT / Gemini / Antigravity)"]
    Proxy["OAuth 2.1 + PKCE & Bearer Auth"]
    Manager["ToolkitManager (Per-User Isolation)"]
    Portals["STMIK-MI LMS & SIAKAD (Sanctum + Inertia)"]
    PG["PostgreSQL / Supabase (Users, Cookies, Settings, pgvector RAG)"]
    Drive["Google Drive API v3 (Per-User Download Subfolder)"]

    Client -->|"stdio or HTTPS (/mcp, /sse)"| Proxy
    Proxy --> Manager
    Manager -->|"AES-256-GCM sessions & RAG"| PG
    Manager -->|"Async HTTP + reauth lock"| Portals
    Manager -->|"Remote downloads (HTTP mode)"| Drive
```

- **Dual Transport Modes**:
  - **Local `stdio`**: Single-user desktop transport supporting interactive Mozilla Firefox Google SSO (`lms_login_google`), local filesystem downloads in `LMS_DOWNLOAD_DIR`, and optional PostgreSQL (`owner@local.mcp`) or local JSON/SQLite storage.
  - **Remote HTTP (`streamable-http` on `/mcp` and `sse` on `/sse`)**: Designed for **Docker / Docker Compose**, **Render / Container PaaS**, or **Vercel Python ASGI** (`app.py`), with configurable `MCP_STATELESS_HTTP` and CORS support.
- **Public Google OAuth 2.1 + PKCE Proxy & Dual Auth**:
  - Accepts any verified Google account (`MCP_OAUTH_PUBLIC_ACCESS=true`, requires `email_verified=true`).
  - Supports **Dynamic Client Registration (`POST /register`)**—including PKCE clients with `token_endpoint_auth_method="none"`—and optional **static OAuth credentials** (`MCP_OAUTH_CLIENT_ID` / `MCP_OAUTH_CLIENT_SECRET`) simultaneously.
  - **One-Time Credential Linking (`/oauth/lms-link`)**: After Google Sign-In, new users are guided once to `/oauth/lms-link` (pre-filled and editable LMS email, plus a *"Lewati dulu / Skip"* option to authenticate via chat later). Subsequent OAuth logins bypass `/oauth/lms-link` once verified credentials exist.
  - **Static Bearer Token (`MCP_AUTH_TOKEN`)**: Can run standalone or alongside OAuth 2.1 (`DualTokenVerifier`) for Antigravity, Gemini CLI, and automation scripts (`owner@local.mcp` in PostgreSQL when `DATABASE_URL` is configured).
- **Per-User Multi-Tenant Isolation**:
  - Every authenticated OAuth user (`uid`) receives an isolated `LmsToolkit` instance, isolated portal cookies (`mcp_portal_sessions` keyed by `user_id` + `origin_key`), encrypted credentials (`mcp_users`), isolated RAG documents/chunks (`mcp_rag_documents` / `mcp_rag_chunks`), scoped upload directory (`u_<sha256>`), and isolated Google Drive subfolder (`u{user_id}_{sanitized_email}`).
- **Resilient Portal Client (`LmsClient` & `SiakadClient`)**:
  - Per-origin `asyncio.Lock` prevents concurrent login/re-auth races (`_reauth_lock`).
  - Handles Laravel Sanctum CSRF tokens, X-Inertia asset version conflicts (`409` auto-refresh), `429` rate-limit backoff with multipart rewind, `204` empty responses, and automatic session re-authentication.
- **Google Drive Remote Download Persistence**:
  - In remote HTTP mode, `lms_download_file` and `siakad_download_dhs` stream downloads **in memory** (`0` container disk writes) and upload/overwrite them into the user's isolated subfolder inside `GoogleDrive__FolderId` via `GoogleDrive__TokenJson` (with automatic OAuth2 token refresh), returning shareable `drive_url` and `drive_download_url` links (`anyone` reader permission) that survive container redeploys.
- **Lecturer Document Reader & Hybrid RAG**:
  - Extracts structured text from `.pdf`, `.docx`, `.pptx`, `.xlsx`/`.xlsm`, `.txt`/`.md`/`.csv`/`.tsv`/`.json`/`.html`/`.xml`/code files, plus optional **Vision OCR** (Gemini Vision for images & scanned PDFs; OpenAI Vision for images).
  - Indexes chunks (`900` chars, `160` overlap) into **PostgreSQL `pgvector` HNSW (`vector(768)`) + Indonesian/simple `tsvector` GIN + `pg_trgm`** fused via **Reciprocal Rank Fusion (RRF)** (`k=60`, `vector_weight=0.6`), or **SQLite FTS5** locally. Gracefully falls back to full-text search when no embedding API key is configured.

---

## MCP Tool Catalog (52 Tools)

All tools are exposed with MCP `ToolAnnotations` (`read_only_hint`, `idempotent_hint`, `destructive_hint`). In remote HTTP mode, arbitrary server filesystem `file_path` uploads outside the user's workspace are blocked; web/remote clients should pass `file_base64` + `file_name` instead.

### LMS Tools (23)

#### Authentication & Session (4)

| Tool | Mode | Description & Notes |
| --- | --- | --- |
| `lms_auth_status` | Read-only | Check LMS and SIAKAD login state, `has_saved_credentials`, `oauth_user`, student identity, and KRS perwalian status. |
| `lms_login_google` | Write | Open interactive **Mozilla Firefox** Google SSO (`auto_google=True`, `timeout_seconds=180` `[30..600]`, `service="lms" \| "siakad" \| "both"`). **Local `stdio` mode only** (requires desktop display and `--extra browser`). |
| `lms_login_credentials` | Idempotent write | Log in via Laravel Sanctum CSRF + Inertia (`email`, `password`, `target="lms" \| "siakad" \| "both"`, `save_credentials=True`). Defaults `email` to the user's linked DB email (never global `.env`). |
| `lms_logout` | Idempotent write | Log out of `lms`, `siakad`, or `both` and clear persisted cookies. Set `forget_credentials=True` to also erase stored encrypted LMS credentials. |

#### Academic Overview & Profile (6)

| Tool | Mode | Description & Notes |
| --- | --- | --- |
| `lms_get_dashboard` | Read-only | Student dashboard summary: KRS status, active assignments, active forums, and announcements. |
| `lms_get_weekly_schedule` | Read-only | Current week's lecture schedule, rooms, class status, and attendance status. |
| `lms_list_classes` | Read-only | List all enrolled courses for the active semester with progress and `kelas_id`. |
| `lms_get_class_detail` | Read-only | Full class details: attendance recap, RPS, session materials/assignments/quizzes/forums, and announcements (`kelas_id`, optional `sesi_number` `1..32`). |
| `lms_get_krs_history` | Read-only | Multi-semester KRS history via SIAKAD (optional `periode_id`), automatically falling back to the active semester on LMS if SIAKAD is unavailable. |
| `lms_get_profile` | Read-only | Student profile details, perwalian summary, and existing `Surat Izin Ujian` records. |

#### Exams & CBT Virtual Room (7)

| Tool | Mode | Description & Notes |
| --- | --- | --- |
| `lms_get_exam_detail` | Read-only | Fetch UTS/UAS metadata (`media_ujian`, `kode_soal`, `nomor_ujian`, question links, or presentation prompt) for `sesi_id` and `jenis_pertemuan` (`uts` / `uas`). |
| `lms_get_exam_submission` | Read-only | Check existing uploaded file, link, and score for an upload/link UTS/UAS exam (`kelas_id`, `nomor_ujian`). |
| `lms_submit_exam_upload` | Idempotent write | Submit/update an upload or link exam answer (`/ujian/upload_jawaban_ujian`). Upload accepts **`.pdf` only, max 5 MB** (`file_path` or `file_base64`+`file_name`), plus optional `jawaban_link`. |
| `lms_enter_exam_room` | Read-only | Enter CBT Virtual Room (`/room/{nomor_ujian}/{kelas_id}/room`) to inspect questions, options, saved answers, and remaining timer. |
| `lms_save_exam_option` | Idempotent write | Save a single reversible draft multiple-choice answer (`id_soal`, `id_option`, optional `saved_id`). For 2+ answers, prefer `lms_save_exam_options`. |
| `lms_save_exam_options` | Idempotent write | Batch-save **1–200** reversible draft CBT answers sequentially (`continue_on_error=True`). On serverless hosts (Vercel), send sequential chunks of 5 answers per call; on Docker/stdio, all answers can be sent in one call. |
| `lms_submit_exam_room` | **Destructive** | Permanently finalize CBT Virtual Room answers (`/room/submit`). Defaults to `confirm_permanent_submit=False` (dry-run count of answered vs unanswered questions); requires **`confirm_permanent_submit=True`** to lock submission. |

#### Submissions, Attendance, Permits & Downloads (6)

| Tool | Mode | Description & Notes |
| --- | --- | --- |
| `lms_download_file` | Write | Download an LMS/SIAKAD file by `url_or_path` **or** auto-resolve by `kelas_id` (+ optional `sesi_number` `1..32`, `kind="auto" \| "materi" \| "rps" \| "tugas" \| "pengumuman"`), optional `source` (`auto`, `lms`, `siakad`) and `filename`. Saves to Google Drive in HTTP mode (max `GOOGLE_DRIVE_MAX_UPLOAD_BYTES`) or `LMS_DOWNLOAD_DIR` in `stdio`. |
| `lms_submit_assignment` | Idempotent write | Submit an assignment (`tugas_id`, `kelas_id`, `sesi_id`, `jenis_tugas="upload" \| "link"`). Upload supports **`.pdf, .doc, .docx, .xls, .xlsx, .ppt, .pptx` up to 3 MB**. |
| `lms_submit_quiz` | Idempotent write | Submit a quiz (`kuis_id`, `kelas_id`, `sesi_id`) via `submitted_link` or file upload (**max 10 MB**). |
| `lms_post_forum` | Write | Post a reply (`comment`) to a class session forum (`forum_id`, `kelas_id`, `sesi_id`). |
| `lms_record_attendance` | Idempotent write | Record self-attendance or QR attendance (`kelas_id`, `sesi_id`, optional `qrcode`). |
| `lms_submit_exam_permit` | Write | Submit a `Surat Izin Ujian` request (`/post/surat_izin_ujian`) with `kelas_id`, `keterangan`, `signature_png_base64` (raw base64 or data URI), and optional `nim` / `nama_mahasiswa`. |

---

### SIAKAD Tools (23)

#### Academic, Schedule & Profile Read (7)

| Tool | Mode | Description & Notes |
| --- | --- | --- |
| `siakad_get_dashboard` | Read-only | SIAKAD student dashboard: IPK, IPS per-semester history, Pembimbing Akademik, bills summary, and announcements. |
| `siakad_get_grades` | Read-only | Course grades (UTS, UAS, final score, letter grade), KHS per-semester summary, and EDOM status (`kontrak_kuliah`). |
| `siakad_get_krs_history` | Read-only | Multi-semester KRS history and `periode_akademik` options (optional `periode_id`). |
| `siakad_get_krs_plan` | Read-only | Current-semester KRS registration / Perwalian status, max SKS limit, and available courses. |
| `siakad_get_schedule` | Read-only | Enrolled semester class schedule cards (course, class, day, time, room). |
| `siakad_get_profile` | Read-only | Full student biodata profile from SIAKAD (`/profile/profile_mahasiswa`). |
| `siakad_get_research` | Read-only | Student research / thesis records from SIAKAD (`/akademik/penelitian`). |

#### Finance, Bills & Payments (6)

| Tool | Mode | Description & Notes |
| --- | --- | --- |
| `siakad_get_bills` | Read-only | Paginated tuition bills and unpaid balances (`page >= 1`, `per_page` `1..100`, optional `keyword`). |
| `siakad_get_bill_detail` | Read-only | Detailed tuition invoice metadata and linked payments (`tagihan_id`). |
| `siakad_get_payment_history` | Read-only | Paginated payment history (`page`, `per_page`, `keyword`) or full receipt details when `payment_id` is specified. |
| `siakad_get_payment_form` | Read-only | Fetch banks, payment methods, open invoices, and deposit balance for `tagihan_id`. |
| `siakad_submit_payment` | Write | Validate or submit tuition payment confirmation (`tagihan_payments`, `metode_pembayaran_id`, `tanggal_bayar` `YYYY-MM-DD`, proof **`.jpg/.jpeg/.png/.pdf` max 5 MB**, optional `total_bayar`, `deposit_amount`, `bank_id`, `no_ref`). Dry-run by default; requires **`confirm_submit=True`**. |
| `siakad_cancel_payment` | **Destructive** | Inspect or delete an unconfirmed payment (`payment_id`). Dry-run by default; requires **`confirm_cancel=True`**. |

#### Profile Updates, EDOM, KRS, Research & Reports (10)

| Tool | Mode | Description & Notes |
| --- | --- | --- |
| `siakad_update_profile` | Idempotent write | Partial-merge update for all 9 biodata tabs (`section`: `informasi_umum`, `administrasi`, `kontak`, `pekerjaan`, `domisili`, `domisili_ktp`, `ayah_kandung`, `ibu_kandung`, `sekolah_asal`; `updates` dict). Preserves unedited fields automatically. |
| `siakad_upload_profile_photo` | Idempotent write | Upload a student profile photo (**`.jpg, .jpeg, .png, .webp`, max 2 MB** via `file_path` or `file_base64`+`file_name`). |
| `siakad_get_edom` | Read-only | Fetch EDOM (Evaluasi Dosen oleh Mahasiswa) questions, rating scales (`skala_id`), and `pertanyaan_khusus` for `kelas_id`. |
| `siakad_submit_edom` | Idempotent write | Submit EDOM ratings (`kelas_id`, `answers`, required `saran`, optional `special_answers`). |
| `siakad_submit_krs` | Write | Validate or submit a KRS course contract (`mata_kuliah`, optional `keterangan`). Dry-run SKS check by default; requires **`confirm_submit=True`**. |
| `siakad_get_research_form` | Read-only | Check whether research proposal submission is open and list available categories. |
| `siakad_submit_research` | Write | Submit a research/thesis proposal (**`.pdf` only, max 5 MB**) with `judul_penelitian` and `kategori`. |
| `siakad_get_exam_card_options` | Read-only | Check UTS/UAS exam card printing eligibility and available academic periods. |
| `siakad_get_exam_card` | Read-only | Generate UTS/UAS exam card preview data (`periode_akademik_id`, `jenis_kartu="UTS" \| "UAS"`). |
| `siakad_download_dhs` | Write | Download Daftar Hasil Studi (DHS) report (optional `semesters` list and `filename`). Saves to Google Drive in HTTP mode or `LMS_DOWNLOAD_DIR` in `stdio`. |

---

### Lecturer Document Reader & Hybrid RAG Tools (6)

| Tool | Mode | Description & Notes |
| --- | --- | --- |
| `lms_list_class_files` | Read-only | Discover and normalize class attachments (`materi`, `rps`, `tugas`, `kuis`, `ujian`, `pengumuman`), inline prompts, and external links (`kelas_id`, optional `sesi_number`, `include_inline_prompts=True`, `include_announcements=True`). |
| `lms_read_document` | Read-only | Fetch and extract text from `url_or_path`, `file_path`, or `file_base64`+`file_name` (up to `rag_max_file_bytes`, default 15 MB). Supports 21 formats: `.pdf`, `.docx`, `.pptx`, `.xlsx`, `.xlsm`, `.txt`, `.md`, `.csv`, `.tsv`, `.json`, `.html`, `.htm`, `.xml`, `.sql`, `.py`, `.java`, `.js`, `.ts`, `.jpg`, `.jpeg`, `.png`, `.webp`. Paginated via `offset_chars` & `max_chars` (`500..100000`, default `24000`). Supports `ocr_mode="auto" \| "always" \| "never"` and automatic RAG indexing (`index_for_rag=True`). |
| `lms_index_class_materials` | Idempotent write | Batch-discover, extract, chunk (`900` chars / `160` overlap), embed, and index a class's attachments and inline prompts (`max_files=25` `[0..100]`, `force_reindex=False`, `ocr_mode="auto"`). Skips unchanged files by SHA-256 hash. |
| `lms_search_materials` | Read-only | Search indexed materials with `search_mode="hybrid" \| "vector" \| "keyword"` (`limit=8` `[1..20]`, optional `kelas_id` & `source_kind` filters, `include_neighbors=True`). Uses hybrid RRF (`pgvector` HNSW + Indonesian/simple FTS + `pg_trgm`) or SQLite FTS5 locally, falling back gracefully to FTS when embeddings are not configured. |
| `lms_list_indexed_materials` | Read-only | List indexed documents in the user's isolated RAG store alongside `documents_limit` (`200`), `chunks_limit` (`10000`), and active embedding config. |
| `lms_delete_indexed_materials` | **Destructive** | Delete indexed RAG documents by `document_id`, `kelas_id` (requires `confirm_delete=True`), or `clear_all=True` (requires `confirm_delete=True`). |

---

## Database Setup & Runtime App Settings

### Supabase / PostgreSQL Schema

All multi-tenant state is stored in PostgreSQL (compatible with both **Supabase Supavisor Session Pooler `:5432`** and **Transaction Pooler `:6543`**, using `asyncpg` with `statement_cache_size=0` and TLS `sslmode=require`):

| Table | Purpose |
| --- | --- |
| `mcp_users` | OAuth user identities (`oauth_email`, `google_sub`, `display_name`), linked `lms_email`, AES-256-GCM encrypted `lms_password_enc`, and `credentials_verified_at`. Also hosts `owner@local.mcp` for `stdio` / static Bearer when `DATABASE_URL` is configured. |
| `mcp_portal_sessions` | AES-256-GCM encrypted cookie jars and Inertia asset versions per `(user_id, origin_key)` (`lms` and SIAKAD origin). |
| `mcp_oauth_jti_events` | Single-use replay and revocation tracking (`state`, `link`, `code`, `revoked`) with expiry timestamps. |
| `mcp_rag_documents` | Per-user indexed lecturer/student document metadata, SHA-256 deduplication (`source_key`), and extraction provenance. |
| `mcp_rag_chunks` | Chunk text, `vector(768)` embeddings with HNSW cosine index, generated Indonesian + simple `tsvector` GIN index, and `pg_trgm` GIN index. |
| `mcp_app_settings` | Runtime portal URLs, allowed domains, timeouts, RAG/OCR settings, and encrypted `gemini_api_key` / `openai_api_key`. |

Two equivalent ways to initialize the schema:

1. **Supabase SQL Editor (Manual / One-Shot)**: Copy and run [migrations/supabase_schema.sql](migrations/supabase_schema.sql), which idempotently creates extensions (`vector`, `pg_trgm`), all 6 tables, indexes, default `mcp_app_settings` rows, enables **Row Level Security (RLS)** on every `mcp_*` table, and revokes table privileges from `PUBLIC`, `anon`, and `authenticated`.
2. **Automatic / CLI Migrations**: Modular migrations ([migrations/001_init.sql](migrations/001_init.sql), [migrations/002_rag.sql](migrations/002_rag.sql), [migrations/003_app_settings_and_rls.sql](migrations/003_app_settings_and_rls.sql)) run automatically and idempotently on HTTP startup (guarded by a PostgreSQL advisory transaction lock) or via CLI:
   ```powershell
   uv run stmik-mi-lms-mcp db-sync-schema
   ```

### Runtime Settings (`mcp_app_settings`) & CLI

Application-level portal and RAG settings live in PostgreSQL (`mcp_app_settings`) rather than `.env`, and are refreshed dynamically every 60 seconds at runtime:

- `lms_base_url` (`https://lms.stmik-mi.ac.id`)
- `siakad_base_url` (`https://siakadmi.stmik-mi.ac.id`)
- `lms_allowed_domains` (`stmik-mi.ac.id`)
- `request_timeout_seconds` (`30`)
- `rag_embedding_provider` (`auto`, `gemini`, `openai`, or `none`)
- `gemini_api_key` *(secret, AES-256-GCM encrypted)*
- `openai_api_key` *(secret, AES-256-GCM encrypted)*
- `rag_gemini_embedding_model` (`gemini-embedding-001`)
- `rag_openai_embedding_model` (`text-embedding-3-small`)
- `rag_embedding_dimensions` (`768` — must match `vector(768)` in PostgreSQL)
- `rag_ocr_enabled` (`true`)
- `rag_gemini_ocr_model` (`gemini-2.5-flash`)
- `rag_openai_ocr_model` (`gpt-4o-mini`)
- `rag_max_file_bytes` (`15728640`, i.e., 15 MB)
- `rag_max_docs_per_user` (`200`)
- `rag_max_chunks_per_user` (`10000`)

Manage database schema and settings directly from the CLI (requires `DATABASE_URL` and `CREDENTIAL_ENCRYPTION_KEY` or `MCP_OAUTH_SIGNING_SECRET` in `.env`):

```powershell
# Synchronize database schema & RLS policies
uv run stmik-mi-lms-mcp db-sync-schema

# Inspect current mcp_app_settings (secret keys are masked as <set>)
uv run stmik-mi-lms-mcp db-list-settings

# Configure encrypted AI keys or runtime parameters
uv run stmik-mi-lms-mcp db-set-setting gemini_api_key --value "AIza..." --secret
uv run stmik-mi-lms-mcp db-set-setting openai_api_key --value "sk-..." --secret
uv run stmik-mi-lms-mcp db-set-setting rag_embedding_provider --value "gemini"
```

---

## Environment Variables Reference

Copy [`.env.example`](.env.example) to `.env`. Below is the complete list of environment variables read by `Settings` in [`src/stmik_mi_lms_mcp/config.py`](src/stmik_mi_lms_mcp/config.py):

| Variable | Default / Example | Description |
| --- | --- | --- |
| `DATABASE_URL` | `postgresql://postgres.<ref>:<pw>@...pooler.supabase.com:5432/postgres` | PostgreSQL connection string. Required for OAuth mode and multi-tenant persistence. |
| `DATABASE_SSL_MODE` | `require` (`prefer` on loopback) | SSL mode for `asyncpg`: `disable`, `prefer`, or `require`. |
| `DATABASE_POOL_MIN_SIZE` | `1` (`1..20`) | Minimum `asyncpg` pool connections. |
| `DATABASE_POOL_MAX_SIZE` | `10` (`2` on Vercel, `1..50`) | Maximum `asyncpg` pool connections. |
| `CREDENTIAL_ENCRYPTION_KEY` | *(optional >=32 chars)* | Dedicated AES-256-GCM encryption secret for LMS passwords, cookies, and secret settings. Falls back to `MCP_OAUTH_SIGNING_SECRET`. |
| `MCP_TRANSPORT` | `stdio` (`streamable-http` on Vercel) | Transport mode: `stdio`, `streamable-http`, or `sse`. |
| `MCP_HOST` | `127.0.0.1` (`0.0.0.0` on Vercel/Docker) | HTTP bind host. |
| `MCP_BIND_IP` | `127.0.0.1` | Host interface binding in `docker-compose.yml`. |
| `MCP_PORT` | `8000` (falls back to `PORT`) | HTTP port (`1..65535`). Automatically honors platform-injected `PORT` (e.g., Render). |
| `MCP_PATH` | `/mcp` | HTTP MCP endpoint path (cannot collide with `/`, `/health`, `/authorize`, `/token`, `/register`, `/revoke`, `/oauth/*`, or `/.well-known/*`). |
| `MCP_STATELESS_HTTP` | `false` (`true` on Vercel) | Enable stateless Streamable HTTP mode for multi-replica, serverless, or restart-resilient deployments. |
| `MCP_AUTH_TOKEN` | *(unset)* | Optional static Bearer token for Antigravity / Gemini CLI (works standalone or alongside OAuth 2.1). |
| `MCP_ALLOW_UNAUTHENTICATED` | `false` | Allow unauthenticated HTTP access (use only behind a trusted private proxy; server otherwise fails closed). |
| `MCP_ALLOWED_HOSTS` | *(unset)* | Comma-separated Host header allowlist enabling DNS rebinding protection. |
| `MCP_ALLOWED_ORIGINS` | *(unset)* | Comma-separated CORS / Origin allowlist (defaults CORS origins to `["*"]` when unset). |
| `MCP_PUBLIC_URL` | *(auto-detects `RENDER_EXTERNAL_URL` or Vercel prod URL)* | Public HTTPS origin without trailing slash (e.g., `https://stmik-mi-lms-mcp.onrender.com`). HTTP is allowed only for loopback hosts. |
| `GOOGLE_CLIENT_ID` | *(unset)* | Google OAuth 2.0 Client ID. Authorized redirect URI: `<MCP_PUBLIC_URL>/oauth/google/callback`. |
| `GOOGLE_CLIENT_SECRET` | *(unset)* | Google OAuth 2.0 Client Secret. |
| `MCP_OAUTH_PUBLIC_ACCESS` | `true` | Must be `true` when Google OAuth is enabled; permits any Google-verified account (`email_verified=true`). |
| `MCP_OAUTH_SIGNING_SECRET` | *(required >=32 chars for OAuth)* | Secret used for HMAC-SHA256 / Encrypt-then-MAC OAuth tokens and fallback credential encryption key. Generate with `python -c "import secrets; print(secrets.token_urlsafe(32))"`. |
| `MCP_OAUTH_CLIENT_ID` | *(unset)* | Optional static OAuth Client ID for connectors that do not use DCR (must be paired with `MCP_OAUTH_CLIENT_SECRET`). |
| `MCP_OAUTH_CLIENT_SECRET` | *(unset)* | Optional static OAuth Client Secret. |
| `MCP_OAUTH_CLIENT_REDIRECT_URIS` | *(unset)* | Optional comma-separated exact redirect URI allowlist for the static OAuth client (defaults to trusted AI connector hosts). |
| `MCP_OAUTH_DCR_ENABLED` | `true` | Enable stateless RFC 7591 Dynamic Client Registration (`POST /register`). |
| `MCP_OAUTH_ACCESS_TTL_SECONDS` | `3600` (`60..86400`) | Issued MCP access token lifetime in seconds. |
| `MCP_OAUTH_REFRESH_TTL_SECONDS` | `2592000` (`300..31536000`) | Issued MCP refresh token lifetime in seconds (default 30 days, rotated on use). |
| `GoogleDrive__TokenJson` | *(unset)* | Authorized Google Drive OAuth2 token JSON (`token`, `refresh_token`, `client_id`, `client_secret`, `token_uri`, `expiry`). Required together with `GoogleDrive__FolderId` for HTTP downloads. |
| `GoogleDrive__FolderId` | *(unset)* | Target Google Drive root folder ID where per-user subfolders (`u{user_id}_{email}`) are created automatically. |
| `GOOGLE_DRIVE_MAX_UPLOAD_BYTES` | `52428800` (50 MiB, `1 MiB..250 MiB`) | Maximum in-memory file size uploaded to Google Drive in remote HTTP mode. |
| `LMS_DOWNLOAD_DIR` | `downloads` (`/data/downloads` in Docker, `/tmp/stmik-mi-lms/downloads` on Vercel) | Local download directory for `stdio` mode. |
| `LMS_SESSION_PATH` | `$LOCALAPPDATA/stmik-mi-lms/session.json` or `~/stmik-mi-lms/session.json` (`/data/session.json` in Docker) | Local session JSON path when `DATABASE_URL` is not configured. |
| `RAG_DB_PATH` | `<session_dir>/rag_index.sqlite3` | Local SQLite FTS5 RAG database path when `DATABASE_URL` is not configured. |

*(Optional local-only overrides `LMS_BASE_URL`, `SIAKAD_BASE_URL`, `LMS_ALLOWED_DOMAINS`, `GEMINI_API_KEY`, `OPENAI_API_KEY`, and `RAG_*` variables are also read if `DATABASE_URL` is not set; when `DATABASE_URL` is set, `mcp_app_settings` acts as the runtime source of truth.)*

---

## Setup & Deployment

### 1. Local Installation (`stdio` & Development)

```powershell
Copy-Item .env.example .env
uv sync --extra dev --extra browser
uv run playwright install firefox
uv run pytest -v
```

Register in Antigravity (`~/.gemini/config/mcp_config.json`) or another desktop MCP host:

```json
{
  "mcpServers": {
    "stmik-mi-lms": {
      "command": "uv",
      "args": ["--directory", "D:/mcp/stmik-mi-lms-mcp", "run", "stmik-mi-lms-mcp"]
    }
  }
}
```

CLI transport flags are also available for manual testing:

```powershell
uv run stmik-mi-lms-mcp --transport streamable-http --host 127.0.0.1 --port 8000 --path /mcp
```

### 2. Docker & Docker Compose (Recommended Remote Host)

The [`Dockerfile`](Dockerfile) builds a multi-stage `python:3.12-slim` + `uv` image without Playwright/Firefox binaries, runs as non-root `appuser`, drops all Linux capabilities (`cap_drop: ALL`, `no-new-privileges:true` in [`docker-compose.yml`](docker-compose.yml)), mounts `./data:/data`, and probes `/health`.

1. Configure `.env` with `DATABASE_URL`, `MCP_OAUTH_SIGNING_SECRET`, Google OAuth credentials (`MCP_PUBLIC_URL`, `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`), optional `MCP_AUTH_TOKEN`, and Google Drive storage (`GoogleDrive__TokenJson`, `GoogleDrive__FolderId`).
2. Start the container:
   ```bash
   docker compose up -d --build
   docker compose ps
   curl http://127.0.0.1:8000/health
   ```
   Or build and run directly:
   ```bash
   docker build -t stmik-mi-lms-mcp .
   docker run -d --name stmik-mi-lms-mcp \
     -p 127.0.0.1:8000:8000 \
     -v "$(pwd)/data:/data" \
     --env-file .env \
     stmik-mi-lms-mcp
   ```

### 3. Container PaaS (Render / Railway / Fly.io) & Reverse Proxy

- Leave `MCP_PORT` unset on PaaS providers like Render; the server automatically binds to the injected `PORT` env var and responds `200 OK` on `/` and `/health`.
- On Render, if `MCP_PUBLIC_URL` is unset, `RENDER_EXTERNAL_URL` is auto-detected. Do **not** leave a stale `.vercel.app` URL in `MCP_PUBLIC_URL` when deploying elsewhere.
- Forward all HTTP paths without response buffering: `/mcp`, `/sse`, `/messages`, `/`, `/health`, `/authorize`, `/token`, `/register`, `/revoke`, `/oauth/google/callback`, `/oauth/lms-link`, and `/.well-known/*`.
- Set `MCP_ALLOWED_HOSTS` (and optionally `MCP_ALLOWED_ORIGINS`) in production to enable DNS rebinding protection.
- Set `MCP_STATELESS_HTTP=true` if deploying multiple replicas or if clients reconnect after container restarts without re-initializing `Mcp-Session-Id`.

### 4. Vercel Python ASGI (`app.py`)

[`app.py`](app.py) exposes `app: ASGIApp = create_vercel_app()` pre-configured for `streamable-http` with `mcp_stateless_http=True`. When `VERCEL` / `VERCEL_ENV` is present, `Settings` automatically enables `MCP_STATELESS_HTTP=true`, sets `MCP_HOST=0.0.0.0`, caps `DATABASE_POOL_MAX_SIZE=2`, and detects `VERCEL_PROJECT_PRODUCTION_URL` in production.

> **Serverless CBT Note**: When saving multiple-choice answers via `lms_save_exam_options` on Vercel/serverless hosts, send sequential chunks of **5 answers per call** to stay well within function execution timeouts. On persistent Docker/stdio deployments, all answers can be passed in a single call.

---

## Connecting Remote & Local Clients

### ChatGPT Web (`chatgpt.com` Custom MCP Connector)

1. Open **Settings > Apps & Connectors** (Developer Mode) and add a Custom MCP Server.
2. Set **MCP Server URL** to `https://<your-public-domain>/mcp`.
3. Choose **OAuth**:
   - Automatic DCR (`POST /register`) works out of the box when `MCP_OAUTH_DCR_ENABLED=true`.
   - If prompted for **Client ID** and **Client Secret**, supply `MCP_OAUTH_CLIENT_ID` and `MCP_OAUTH_CLIENT_SECRET`.
4. Sign in with any verified Google account, then link your STMIK-MI LMS/SIAKAD credentials once at `/oauth/lms-link` (or skip and call `lms_login_credentials` inside chat).

### Gemini Web (`gemini.google.com`) & Gemini Enterprise (Vertex AI)

- **Gemini Web**: Add `https://<your-public-domain>/mcp` and use OAuth (supports DCR with PKCE `token_endpoint_auth_method="none"`, discovery at `/.well-known/oauth-authorization-server/mcp` & `/.well-known/openid-configuration`, or static client credentials).
- **Gemini Enterprise (Vertex AI)**:
  - **MCP Server URL**: `https://<your-public-domain>/mcp`
  - **Authorization URL**: `https://<your-public-domain>/authorize`
  - **Token URL**: `https://<your-public-domain>/token`
  - Provide `MCP_OAUTH_CLIENT_ID` and `MCP_OAUTH_CLIENT_SECRET` (trusted redirect hosts including `oauth-redirect.googleusercontent.com`, `oauth-redirect-sandbox.googleusercontent.com`, `gemini.google.com`, `business.gemini.google`, `vertexaisearch.cloud.google.com`, `chatgpt.com`, `chat.openai.com`, and `claude.ai` are accepted automatically unless restricted via `MCP_OAUTH_CLIENT_REDIRECT_URIS`).

### Antigravity & Gemini CLI (Remote Bearer Auth)

- **Antigravity (`mcp_config.json`)**:
  ```json
  {
    "mcpServers": {
      "stmik-mi-lms": {
        "url": "https://<your-public-domain>/mcp",
        "headers": {
          "Authorization": "Bearer your-mcp-auth-token"
        }
      }
    }
  }
  ```
- **Gemini CLI (`settings.json`)**:
  ```json
  {
    "mcpServers": {
      "stmik-mi-lms": {
        "httpUrl": "https://<your-public-domain>/mcp",
        "headers": {
          "Authorization": "Bearer your-mcp-auth-token"
        }
      }
    }
  }
  ```

---

## HTTP & OAuth 2.1 Endpoints Reference

| Path | Method(s) | Purpose |
| --- | --- | --- |
| `/` and `/health` | `GET` | Lightweight health probe (`{"status": "ok", "service": "stmik-mi-lms-mcp"}`). |
| `/mcp` (or `MCP_PATH`) | `GET`, `POST`, `DELETE`, `OPTIONS` | Protected Streamable HTTP MCP transport endpoint (or SSE stream when `MCP_TRANSPORT=sse`, paired with `/messages`). |
| `/.well-known/oauth-protected-resource` (+ `<MCP_PATH>` variant) | `GET`, `OPTIONS` | RFC 9728 Protected Resource Metadata. |
| `/.well-known/oauth-authorization-server` (+ `<MCP_PATH>` variant) | `GET`, `OPTIONS` | RFC 8414 OAuth Authorization Server Metadata. |
| `/.well-known/openid-configuration` (+ `<MCP_PATH>` variant) | `GET`, `OPTIONS` | OpenID discovery alias for client compatibility (including Gemini). |
| `/register` | `POST`, `OPTIONS` | Stateless RFC 7591 Dynamic Client Registration. |
| `/authorize` | `GET`, `POST` | Starts OAuth 2.1 + PKCE flow and redirects to Google Sign-In. |
| `/oauth/google/callback` | `GET` | Verifies Google identity (`email_verified=true`), upserts user in `mcp_users`, and routes to `/oauth/lms-link` or issues MCP auth code. |
| `/oauth/lms-link` | `GET`, `POST` | CSRF-protected first-time LMS/SIAKAD credential verification form (max 5 attempts) or skip action. |
| `/token` | `POST` | Exchanges authorization codes (PKCE) or rotates refresh tokens (supports `Basic`, `client_secret_post`, and PKCE `none`). |
| `/revoke` | `POST` | Revokes access or refresh tokens via JTI persistence in `mcp_oauth_jti_events`. |

---

## Security & Privacy Architecture

- **Fail-Closed HTTP Startup**: Server refuses to start over HTTP if OAuth mode is missing `DATABASE_URL`, `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `MCP_PUBLIC_URL`, or `MCP_OAUTH_SIGNING_SECRET` (`>= 32` chars), or if non-OAuth HTTP mode lacks both `MCP_AUTH_TOKEN` and explicit `MCP_ALLOW_UNAUTHENTICATED=true`.
- **Authenticated Encryption at Rest (`SecretBox`)**: LMS passwords, portal session cookies, and secret settings (`gemini_api_key`, `openai_api_key`) are encrypted with **AES-256-GCM** using HKDF-SHA256 derived keys and per-record Associated Authenticated Data (`AAD`: `user:{id}:lms_password`, `user:{id}:origin:{origin}`, `app_setting:{key}`).
- **Row-Level Security (RLS)**: All `mcp_*` PostgreSQL tables enable RLS without permissive client policies and revoke all privileges from `PUBLIC`, `anon`, and `authenticated`, blocking exposure via Supabase PostgREST Data APIs.
- **CSRF & Clickjacking Defense on `/oauth/lms-link`**: Uses a double-submit `HttpOnly` + `SameSite=Lax` + `Secure` CSRF cookie (`stmik_lms_link_csrf`), `Cache-Control: no-store`, `X-Frame-Options: DENY`, strict `Content-Security-Policy` (`frame-ancestors 'none'`), and a 5-attempt rate limit.
- **SSRF, Path Traversal & Archive Safety**:
  - Portal requests and downloads enforce HTTPS and host/domain allowlisting (`LMS_ALLOWED_DOMAINS`).
  - Google Drive resumable upload `Location` headers are restricted to `https://www.googleapis.com`.
  - Document extraction enforces max size, max PDF pages (`250`), max ZIP entries (`2000`), uncompressed size (`60 MB`), and compression ratio (`120x`) guards, rejecting encrypted archives.
  - Remote HTTP uploads reject arbitrary server `file_path` reads outside the user's scoped folder (`file_base64` + `file_name` required).
- **Secret Hygiene**: Never commit `.env`, `data/`, `downloads/`, `session.json`, `*.db`/`*.sqlite3`, or `client_secret*.json` (all excluded in `.gitignore`, `.dockerignore`, and `.vercelignore`).

---

## Testing

Run the full unit and mocked integration test suite (`72` tests across `tests/`):

```powershell
uv run pytest -v
```
