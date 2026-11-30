# STMIK-MI LMS MCP Server

Model Context Protocol (MCP) server for connecting Antigravity / Gemini to STMIK Mardira Indonesia's LMS (`https://lms.stmik-mi.ac.id/gate`).

## Features

- **Dual Transport**:
  - Local **`stdio`** transport (default for desktop MCP clients).
  - Remote **`streamable-http`** (`/mcp`) and **`sse`** (`/sse`) transports with Bearer-token authentication (`MCP_AUTH_TOKEN`) and `/health` probe for Docker / cloud deployment.
- **Dual Authentication**:
  - Interactive **Google OAuth SSO** via **Mozilla Firefox** (`lms_login_google`, desktop display only).
  - Automatic/explicit **Email & Password** login (`lms_login_credentials`) via Laravel Sanctum CSRF + Inertia (recommended for Docker / headless deployments).
  - Persistent local session cookies (`%LOCALAPPDATA%\stmik-mi-lms\session.json` locally, `/data/session.json` in Docker).
- **Student Read Tools**:
  - `lms_auth_status`, `lms_get_dashboard`, `lms_get_weekly_schedule`, `lms_list_classes`, `lms_get_class_detail`, `lms_get_exam_detail`, `lms_get_exam_submission`, `lms_enter_exam_room`, `lms_get_krs_history`, `lms_get_profile`, `lms_download_file`.
- **Student Write Tools**:
  - `lms_submit_assignment` (link or file up to 3MB: `pdf, doc, docx, xls, xlsx, ppt, pptx`), `lms_submit_quiz`, `lms_submit_exam_upload` (`.pdf` up to 5MB or link), `lms_save_exam_option`, `lms_submit_exam_room` (requires `confirm_permanent_submit=True`), `lms_post_forum`, `lms_record_attendance`.

## Local Setup (stdio)

1. Copy `.env.example` to `.env` if you want optional email/password auto-login:
   ```powershell
   Copy-Item .env.example .env
   ```
2. Install dependencies:
   ```powershell
   uv sync --extra dev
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

## Docker Deployment (Remote URL via Streamable HTTP)

The container image uses a lightweight `python:3.12-slim` + `uv` build without Firefox binaries.

1. Prepare `.env` from `.env.example`, set a strong `MCP_AUTH_TOKEN`, and configure `LMS_EMAIL` / `LMS_PASSWORD` (or place an existing `session.json` inside `./data/session.json`):
   ```bash
   cp .env.example .env
   python3 -c "import secrets; print(secrets.token_urlsafe(32))"
   ```
2. Start the container with Docker Compose:
   ```bash
   docker compose up -d --build
   ```
   Or build and run directly with Docker:
   ```bash
   docker build -t stmik-mi-lms-mcp .
   docker run -d --name stmik-mi-lms-mcp \
     -p 127.0.0.1:8000:8000 \
     -v "$(pwd)/data:/data" \
     -e MCP_AUTH_TOKEN="your-strong-random-token" \
     -e LMS_EMAIL="your-nim@stmik-mi.ac.id" \
     -e LMS_PASSWORD="your-lms-password" \
     stmik-mi-lms-mcp
   ```
3. Expose port `8000` behind an **HTTPS reverse proxy** (Caddy, Nginx, Traefik, Cloudflare Tunnel, or your PaaS HTTPS ingress) so `Authorization: Bearer ...` and LMS payloads are encrypted in transit.
4. Optional production hardening: set `MCP_ALLOWED_HOSTS` (e.g. `lms-mcp.example.com`) to enable DNS rebinding protection, and `MCP_STATELESS_HTTP=true` if deploying on multi-instance / serverless platforms.

### Deploy on Render (Docker Web Service)

- Repository includes [`render.yaml`](render.yaml) (`runtime: docker`, `healthCheckPath: /health`).
- If creating a Web Service manually in Render:
  1. Select **Language: Docker** (do not set `MCP_PORT`; Render injects `PORT` automatically and the server binds to it).
  2. In **Environment Variables**, set **`MCP_AUTH_TOKEN`** (required, otherwise the container exits on startup), plus `LMS_EMAIL` and `LMS_PASSWORD` for automatic LMS login.
  3. Set **Health Check Path** to `/health` (both `/` and `/health` return `200 OK` without exposing tool routes).

### Connecting Gemini / Antigravity to the Deployed URL

- **Antigravity (`mcp_config.json`)**:
  ```json
  "stmik-mi-lms": {
    "url": "https://lms-mcp.example.com/mcp",
    "headers": {
      "Authorization": "Bearer your-strong-random-token"
    }
  }
  ```
  *(The legacy key `serverUrl` is also accepted instead of `url`.)*
- **Gemini CLI (`settings.json`)**:
  ```json
  "mcpServers": {
    "stmik-mi-lms": {
      "httpUrl": "https://lms-mcp.example.com/mcp",
      "headers": {
        "Authorization": "Bearer your-strong-random-token"
      }
    }
  }
  ```

### Notes for Remote Container Usage

- **Headless LMS Login**: `lms_login_google` requires a desktop GUI and will return an instructional error inside headless Linux containers. Use `LMS_EMAIL`/`LMS_PASSWORD` (`lms_login_credentials`) or mount a desktop-generated `session.json` into `/data/session.json`.
- **File Downloads & Uploads**: `lms_download_file` writes to `/data/downloads` inside the container (`./data/downloads` on the host via Compose), and `file_path` parameters on upload tools read paths inside the container filesystem.

## Security Notes

- Never commit `.env`, `data/`, or `session.json`.
- HTTP transports (`streamable-http`, `sse`) fail closed when `MCP_AUTH_TOKEN` is unset unless `MCP_ALLOW_UNAUTHENTICATED=true` is explicitly configured.
- Session cookies, passwords, and Bearer tokens are never written to logs or `mcp_config.json`.
- File downloads are restricted to verified `*.stmik-mi.ac.id` HTTPS hosts and sanitized inside `LMS_DOWNLOAD_DIR`.
