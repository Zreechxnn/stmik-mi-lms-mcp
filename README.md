# STMIK-MI LMS MCP Server

Model Context Protocol (MCP) server for connecting Antigravity, Gemini, and ChatGPT to STMIK Mardira Indonesia's LMS (`https://lms.stmik-mi.ac.id/gate`).

## Features

- **Dual Transport & Serverless Support**:
  - Local **`stdio`** transport (default for desktop MCP clients).
  - Remote **`streamable-http`** (`/mcp`) and **`sse`** (`/sse`) transports, ready for **Vercel Python ASGI** (`app.py`) with `MCP_STATELESS_HTTP=true`.
- **Dual HTTP Authentication**:
  - **OAuth 2.1 + PKCE Proxy (Google Sign-In)** for **ChatGPT Web (Custom MCP Connector)** and **Gemini Web / Gemini Enterprise**, supporting both **Dynamic Client Registration (`/register`)** and optional **static `Client ID` / `Client Secret`** (`MCP_OAUTH_CLIENT_ID` / `MCP_OAUTH_CLIENT_SECRET`).
  - **Static Bearer Token** (`MCP_AUTH_TOKEN`) supported simultaneously for **Antigravity** and **Gemini CLI**.
- **LMS Authentication**:
  - Interactive **Google OAuth SSO** via **Mozilla Firefox** (`lms_login_google`, desktop display with `--extra browser`).
  - Automatic/explicit **Email & Password** login (`lms_login_credentials`) via Laravel Sanctum CSRF + Inertia (recommended for Vercel serverless).
- **Student Read Tools**:
  - `lms_auth_status`, `lms_get_dashboard`, `lms_get_weekly_schedule`, `lms_list_classes`, `lms_get_class_detail`, `lms_get_exam_detail`, `lms_get_exam_submission`, `lms_enter_exam_room`, `lms_get_krs_history`, `lms_get_profile`, `lms_download_file`.
- **Student Write Tools**:
  - `lms_submit_assignment` (link or file up to 3MB: `pdf, doc, docx, xls, xlsx, ppt, pptx`), `lms_submit_quiz`, `lms_submit_exam_upload` (`.pdf` up to 5MB or link), `lms_save_exam_option`, `lms_submit_exam_room` (requires `confirm_permanent_submit=True`), `lms_post_forum`, `lms_record_attendance`.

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

## Deploy via Python on Vercel (OAuth 2.1 + Stateless HTTP)

The repository includes a zero-config Vercel Python ASGI entrypoint at `app.py` (`uv` + `pyproject.toml` + `uv.lock`, without Playwright bundled so serverless stays lightweight).

### 1. Google Cloud Console Setup

For your `GOOGLE_CLIENT_ID`:
1. Open **APIs & Services > Credentials** in Google Cloud Console and edit your **OAuth 2.0 Client ID** (`Web application`).
2. Under **Authorized redirect URIs**, add:
   ```text
   https://<your-vercel-domain>/oauth/google/callback
   ```
3. Copy your `Client ID` and `Client secret`.

### 2. Vercel Environment Variables

Set these in **Vercel Project > Settings > Environment Variables**:

- **LMS credentials (recommended for serverless auto-login)**:
  - `LMS_EMAIL`: your STMIK-MI LMS email
  - `LMS_PASSWORD`: your STMIK-MI LMS password
- **Google OAuth 2.1 Proxy**:
  - `MCP_PUBLIC_URL`: `https://<your-vercel-domain>` (origin only, no trailing slash)
  - `GOOGLE_CLIENT_ID`: your Google OAuth Client ID
  - `GOOGLE_CLIENT_SECRET`: your Google OAuth Client Secret
  - `MCP_OAUTH_ALLOWED_EMAILS`: comma-separated Google emails allowed to authorize (e.g. `you@gmail.com,you@stmik-mi.ac.id`) — **required, fails closed if empty**
  - `MCP_OAUTH_SIGNING_SECRET`: random >=32-char secret (`python -c "import secrets; print(secrets.token_urlsafe(32))"`)
- **Optional static OAuth client (for UIs requiring manual Client ID & Secret)**:
  - `MCP_OAUTH_CLIENT_ID`: any static ID you choose (e.g. `chatgpt-stmik-lms`)
  - `MCP_OAUTH_CLIENT_SECRET`: strong random secret you choose
  - `MCP_OAUTH_DCR_ENABLED`: `true` (default; keeps `/register` enabled for Gemini Web / DCR clients)
- **Optional static Bearer token (for Antigravity / Gemini CLI dual-auth)**:
  - `MCP_AUTH_TOKEN`: strong random Bearer token

### 3. Deploy to Vercel

```powershell
npm i -g vercel
vercel --prod
```

When `VERCEL` is detected, `Settings` automatically uses `MCP_STATELESS_HTTP=true`, `MCP_HOST=0.0.0.0`, and writable `/tmp/stmik-mi-lms/*` paths.

## Connecting Clients to Vercel

### ChatGPT Web (`chatgpt.com` Custom MCP Connector)

1. Open **Settings > Apps & Connectors** (Developer Mode) -> **Create / Add Custom MCP Server**.
2. Set **MCP Server URL** to `https://<your-vercel-domain>/mcp`.
3. Select **OAuth**:
   - If ChatGPT uses Dynamic Client Registration, leave credentials automatic.
   - If ChatGPT asks for **Client ID** and **Client Secret**, paste `MCP_OAUTH_CLIENT_ID` and `MCP_OAUTH_CLIENT_SECRET` (if it displays a callback URL and you set `MCP_OAUTH_CLIENT_REDIRECT_URIS`, include that URL).
4. Complete the Google Sign-In prompt with an email listed in `MCP_OAUTH_ALLOWED_EMAILS`.

### Gemini Web (`gemini.google.com`) / Gemini Enterprise

- **Gemini Web Developer Mode**: Add `https://<your-vercel-domain>/mcp`. DCR (`/register`) registers automatically; if asked under *Additional settings*, enter `MCP_OAUTH_CLIENT_ID` and `MCP_OAUTH_CLIENT_SECRET`.
- **Gemini Enterprise (Vertex AI)**: Set **MCP Server URL** to `https://<your-vercel-domain>/mcp`, **Authorization URL** to `https://<your-vercel-domain>/authorize`, **Token URL** to `https://<your-vercel-domain>/token`, and enter `MCP_OAUTH_CLIENT_ID` & `MCP_OAUTH_CLIENT_SECRET`.

### Antigravity & Gemini CLI (Static Bearer Token)

Set `MCP_AUTH_TOKEN` in Vercel alongside OAuth, then connect using static headers:

- **Antigravity (`mcp_config.json`)**:
  ```json
  "stmik-mi-lms": {
    "url": "https://<your-vercel-domain>/mcp",
    "headers": {
      "Authorization": "Bearer your-strong-random-token"
    }
  }
  ```
- **Gemini CLI (`settings.json`)**:
  ```json
  "mcpServers": {
    "stmik-mi-lms": {
      "httpUrl": "https://<your-vercel-domain>/mcp",
      "headers": {
        "Authorization": "Bearer your-strong-random-token"
      }
    }
  }
  ```

## Security Notes

- Never commit `.env`, `data/`, or `session.json`.
- HTTP transports fail closed unless Google OAuth (`MCP_OAUTH_ALLOWED_EMAILS` + `MCP_OAUTH_SIGNING_SECRET`), `MCP_AUTH_TOKEN`, or explicit `MCP_ALLOW_UNAUTHENTICATED=true` is configured.
- Google OAuth tokens remain isolated server-side; clients receive short-lived HMAC-SHA256 signed MCP Bearer tokens scoped to `MCP_PUBLIC_URL/mcp`.
- `lms_login_google` requires a desktop GUI and `--extra browser`; on Vercel serverless, use `LMS_EMAIL` and `LMS_PASSWORD`.
- File downloads are restricted to verified `*.stmik-mi.ac.id` HTTPS hosts and sanitized inside `LMS_DOWNLOAD_DIR`.
