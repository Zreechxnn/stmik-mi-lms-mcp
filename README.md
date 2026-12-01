# STMIK-MI LMS MCP Server

Model Context Protocol (MCP) server for connecting Antigravity, Gemini, and ChatGPT to STMIK Mardira Indonesia's LMS (`https://lms.stmik-mi.ac.id/gate`).

## Features

- **Dual Transport & Persistent Docker Hosting**:
  - Local **`stdio`** transport (default for desktop MCP clients).
  - Remote **`streamable-http`** (`/mcp`) and **`sse`** (`/sse`) transports with persistent `/data/session.json` cookie storage in **Docker / Docker Compose**, eliminating serverless invocation overhead and cold starts on multi-step workflows (such as 25-question CBT exams).
  - Optional **Vercel Python ASGI** fallback (`app.py`).
- **Dual HTTP Authentication**:
  - **OAuth 2.1 + PKCE Proxy (Google Sign-In)** for **ChatGPT Web (Custom MCP Connector)** and **Gemini Web / Gemini Enterprise**, supporting both **Dynamic Client Registration (`/register`)** and optional **static `Client ID` / `Client Secret`** (`MCP_OAUTH_CLIENT_ID` / `MCP_OAUTH_CLIENT_SECRET`).
  - **Static Bearer Token** (`MCP_AUTH_TOKEN`) supported standalone or simultaneously for **Antigravity** and **Gemini CLI**.
- **LMS Authentication**:
  - Interactive **Google OAuth SSO** via **Mozilla Firefox** (`lms_login_google`, desktop display with `--extra browser`).
  - Automatic/explicit **Email & Password** login (`lms_login_credentials`) via Laravel Sanctum CSRF + Inertia (recommended for Docker / headless deployments).
- **Student Read Tools**:
  - `lms_auth_status`, `lms_get_dashboard`, `lms_get_weekly_schedule`, `lms_list_classes`, `lms_get_class_detail`, `lms_get_exam_detail`, `lms_get_exam_submission`, `lms_enter_exam_room`, `lms_get_krs_history`, `lms_get_profile`, `lms_download_file`.
- **Student Write Tools**:
  - `lms_submit_assignment` (link or file up to 3MB: `pdf, doc, docx, xls, xlsx, ppt, pptx`), `lms_submit_quiz`, `lms_submit_exam_upload` (`.pdf` up to 5MB or link), `lms_save_exam_option`, `lms_save_exam_options` (batch-save up to 200 CBT multiple-choice answers in 1 MCP call), `lms_submit_exam_room` (requires `confirm_permanent_submit=True`), `lms_post_forum`, `lms_record_attendance`.

## Local Setup (stdio)

1. Copy `.env.example` to `.env`:
   ```powershell
   Copy-Item .env.example .env
   ```
2. Install dependencies (include `--extra browser` if using Firefox Google SSO locally):
   ```powershell
   uv sync --extra dev --extra browser
   ```
3. Ensure Playwright Firefox is installed (if using `lms_login_google` locally):
   ```powershell
   uv run playwright install firefox
   ```
4. Register in `~/.gemini/config/mcp_config.json`:
   ```json
   "stmik-mi-lms": {
     "command": "uv",
     "args": ["--directory", "D:/mcp/stmik-mi-lms-mcp", "run", "stmik-mi-lms-mcp"]
   }
   ```

## Docker Deployment (Primary Remote Hosting)

The container image uses a lightweight multi-stage `python:3.12-slim` + `uv` build without Playwright/Firefox binaries and runs as non-root `appuser` with persistent `/data` storage (`./data:/data` in Compose).

### 1. Prepare `.env`

Copy `.env.example` to `.env` and configure LMS credentials plus at least one HTTP authentication mode (the server fails closed on startup if neither OAuth 2.1 nor `MCP_AUTH_TOKEN` is set):

- **LMS credentials (recommended for headless Docker auto-login)**:
  - `LMS_EMAIL`: your STMIK-MI LMS email
  - `LMS_PASSWORD`: your STMIK-MI LMS password
  *(Alternatively, copy a desktop-generated `session.json` into `./data/session.json`.)*
- **Option A — Static Bearer Token (Antigravity / Gemini CLI)**:
  - `MCP_AUTH_TOKEN`: generate with `python -c "import secrets; print(secrets.token_urlsafe(32))"`
- **Option B — Google OAuth 2.1 Proxy (ChatGPT Web / Gemini Web / Dual Auth)**:
  - In Google Cloud Console (**APIs & Services > Credentials > OAuth 2.0 Client ID**), add Authorized redirect URI:
    `https://<your-public-domain>/oauth/google/callback`
  - Set in `.env`:
    - `MCP_PUBLIC_URL`: `https://<your-public-domain>` (origin only, no trailing slash)
    - `GOOGLE_CLIENT_ID` & `GOOGLE_CLIENT_SECRET`
    - `MCP_OAUTH_ALLOWED_EMAILS`: comma-separated allowed Google emails (e.g. `you@gmail.com,you@stmik-mi.ac.id`) — **required, fails closed if empty**
    - `MCP_OAUTH_SIGNING_SECRET`: random >=32-char secret
    - Optional static client UI support: `MCP_OAUTH_CLIENT_ID` & `MCP_OAUTH_CLIENT_SECRET` (keeps `/register` DCR enabled unless `MCP_OAUTH_DCR_ENABLED=false`)
    - You may also set `MCP_AUTH_TOKEN` alongside OAuth 2.1 for simultaneous dual-auth with Antigravity / Gemini CLI.

### 2. Start with Docker Compose

```bash
docker compose up -d --build
```

Verify health:

```bash
docker compose ps
curl http://127.0.0.1:8000/health
```

Or build and run directly with Docker:

```bash
docker build -t stmik-mi-lms-mcp .
docker run -d --name stmik-mi-lms-mcp \
  -p 127.0.0.1:8000:8000 \
  -v "$(pwd)/data:/data" \
  --env-file .env \
  stmik-mi-lms-mcp
```

### 3. HTTPS Reverse Proxy & Hardening

Expose port `8000` behind an **HTTPS reverse proxy** (Caddy, Nginx, Traefik, Cloudflare Tunnel, or container PaaS HTTPS ingress such as Render/Railway/Fly.io):

- Forward all paths (`/mcp`, `/health`, `/authorize`, `/token`, `/register`, `/revoke`, `/oauth/google/callback`, `/.well-known/*`) without stripping or buffering SSE/Streamable HTTP responses.
- Set `MCP_ALLOWED_HOSTS` (e.g. `lms-mcp.example.com`) to enable DNS rebinding protection on `/mcp` (`/health` stays reachable on `127.0.0.1` for container healthchecks).
- Set `MCP_STATELESS_HTTP=true` if deploying across multiple replicas or if clients frequently reconnect after container restarts without re-initializing `mcp-session-id`.
- For container PaaS (e.g., Render Docker Web Service), do not hardcode `MCP_PORT`; the server automatically honors the platform-injected `PORT` variable and responds `200 OK` on `/` and `/health`.

## Connecting Remote Clients

### ChatGPT Web (`chatgpt.com` Custom MCP Connector)

1. Open **Settings > Apps & Connectors** (Developer Mode) -> **Create / Add Custom MCP Server**.
2. Set **MCP Server URL** to `https://<your-public-domain>/mcp`.
3. Select **OAuth**:
   - If ChatGPT uses Dynamic Client Registration, leave credentials automatic.
   - If ChatGPT asks for **Client ID** and **Client Secret**, paste `MCP_OAUTH_CLIENT_ID` and `MCP_OAUTH_CLIENT_SECRET` (if it displays a callback URL and you set `MCP_OAUTH_CLIENT_REDIRECT_URIS`, include that URL).
4. Complete the Google Sign-In prompt with an email listed in `MCP_OAUTH_ALLOWED_EMAILS`.

### Gemini Web (`gemini.google.com`) / Gemini Enterprise

- **Gemini Web Developer Mode**: Add `https://<your-public-domain>/mcp`. DCR (`/register`) registers automatically; if asked under *Additional settings*, enter `MCP_OAUTH_CLIENT_ID` and `MCP_OAUTH_CLIENT_SECRET`.
- **Gemini Enterprise (Vertex AI)**: Set **MCP Server URL** to `https://<your-public-domain>/mcp`, **Authorization URL** to `https://<your-public-domain>/authorize`, **Token URL** to `https://<your-public-domain>/token`, and enter `MCP_OAUTH_CLIENT_ID` & `MCP_OAUTH_CLIENT_SECRET`.

### Antigravity & Gemini CLI (Static Bearer Token)

- **Antigravity (`mcp_config.json`)**:
  ```json
  "stmik-mi-lms": {
    "url": "https://<your-public-domain>/mcp",
    "headers": {
      "Authorization": "Bearer your-strong-random-token"
    }
  }
  ```
- **Gemini CLI (`settings.json`)**:
  ```json
  "mcpServers": {
    "stmik-mi-lms": {
      "httpUrl": "https://<your-public-domain>/mcp",
      "headers": {
        "Authorization": "Bearer your-strong-random-token"
      }
    }
  }
  ```

## Optional: Deploy via Python on Vercel (`app.py`)

An optional zero-config Vercel Python ASGI entrypoint remains at `app.py` (`VERCEL` auto-enables `MCP_STATELESS_HTTP=true`, `MCP_HOST=0.0.0.0`, and `/tmp/stmik-mi-lms/*` paths). For heavy multi-request sessions (such as CBT exams), persistent Docker hosting is strongly recommended over serverless functions; when answering MCQs via MCP, prefer `lms_save_exam_options` to batch-save answers in a single MCP request.

## Security Notes

- Never commit `.env`, `data/`, `session.json`, or `client_secret*.json`.
- HTTP transports fail closed unless Google OAuth (`MCP_OAUTH_ALLOWED_EMAILS` + `MCP_OAUTH_SIGNING_SECRET`), `MCP_AUTH_TOKEN`, or explicit `MCP_ALLOW_UNAUTHENTICATED=true` is configured.
- Google OAuth tokens remain isolated server-side; clients receive short-lived HMAC-SHA256 signed MCP Bearer tokens scoped to `MCP_PUBLIC_URL/mcp`.
- `lms_login_google` requires a desktop GUI and `--extra browser`; inside headless Docker containers or serverless deployments, use `LMS_EMAIL` and `LMS_PASSWORD` (or mount `/data/session.json`).
- File downloads are restricted to verified `*.stmik-mi.ac.id` HTTPS hosts and sanitized inside `LMS_DOWNLOAD_DIR`.
