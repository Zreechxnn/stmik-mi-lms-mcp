pub mod upload;
pub mod url_guard;

use domain::{AppError, Result};
use serde::{Deserialize, Serialize};
use std::env;
use std::path::PathBuf;

pub use upload::{
    decode_base64_upload, sanitize_upload_filename, validate_upload_bytes, validate_upload_file,
};
pub use url_guard::{
    extract_hostname, is_allowed_stmik_url, is_blocked_ip, is_valid_https_url,
    validate_public_https_url,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TransportMode {
    Stdio,
    StreamableHttp,
    Sse,
}

impl TransportMode {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_lowercase().as_str() {
            "stdio" => Ok(Self::Stdio),
            "streamable-http" | "streamable_http" | "http" => Ok(Self::StreamableHttp),
            "sse" => Ok(Self::Sse),
            other => Err(AppError::Config(format!(
                "Unsupported MCP_TRANSPORT '{other}'. Expected stdio, streamable-http, or sse."
            ))),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GoogleDriveToken {
    pub token: String,
    pub refresh_token: Option<String>,
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
    pub token_uri: String,
}

#[derive(Debug, Clone)]
pub struct Settings {
    pub database_url: Option<String>,
    pub database_ssl_mode: String,
    pub database_pool_min_size: u32,
    pub database_pool_max_size: u32,
    pub credential_encryption_key: Option<String>,
    pub mcp_transport: TransportMode,
    pub mcp_host: String,
    pub mcp_port: u16,
    pub mcp_path: String,
    pub mcp_stateless_http: bool,
    pub mcp_auth_token: Option<String>,
    pub mcp_allow_unauthenticated: bool,
    pub mcp_allowed_hosts: Vec<String>,
    pub mcp_allowed_origins: Vec<String>,
    pub mcp_public_url: Option<String>,
    pub google_client_id: Option<String>,
    pub google_client_secret: Option<String>,
    pub mcp_oauth_public_access: bool,
    pub mcp_oauth_signing_secret: Option<String>,
    pub mcp_oauth_client_id: Option<String>,
    pub mcp_oauth_client_secret: Option<String>,
    pub mcp_oauth_client_redirect_uris: Vec<String>,
    pub mcp_oauth_dcr_enabled: bool,
    pub mcp_oauth_access_ttl_seconds: i64,
    pub mcp_oauth_refresh_ttl_seconds: i64,
    pub google_drive_token_json: Option<String>,
    pub google_drive_folder_id: Option<String>,
    pub google_drive_max_upload_bytes: usize,
    pub lms_download_dir: PathBuf,
    pub lms_session_path: PathBuf,
    pub rag_db_path: PathBuf,
    pub firefox_profile_dir: PathBuf,
    pub lms_base_url: String,
    pub siakad_base_url: String,
    pub lms_allowed_domains: Vec<String>,
    pub gemini_api_key: Option<String>,
    pub openai_api_key: Option<String>,
    pub is_vercel: bool,
}

impl Settings {
    pub fn from_env() -> Result<Self> {
        let _ = dotenvy::dotenv();

        let is_vercel = env_present("VERCEL") || env_present("VERCEL_ENV");
        let transport_default = if is_vercel {
            "streamable-http"
        } else {
            "stdio"
        };
        let mcp_transport = TransportMode::parse(
            &env_str("MCP_TRANSPORT").unwrap_or_else(|| transport_default.to_owned()),
        )?;

        let host_default = if is_vercel { "0.0.0.0" } else { "127.0.0.1" };
        let mcp_host = env_str("MCP_HOST").unwrap_or_else(|| host_default.to_owned());

        let mcp_port = env_u16("MCP_PORT")
            .or_else(|| env_u16("PORT"))
            .unwrap_or(8000);

        let mcp_path =
            normalize_mcp_path(&env_str("MCP_PATH").unwrap_or_else(|| "/mcp".to_owned()))?;
        let mcp_stateless_http = env_bool("MCP_STATELESS_HTTP", is_vercel);

        let default_pool_max = if is_vercel { 2 } else { 10 };
        let database_pool_min_size = env_u32("DATABASE_POOL_MIN_SIZE").unwrap_or(1).clamp(1, 20);
        let database_pool_max_size = env_u32("DATABASE_POOL_MAX_SIZE")
            .unwrap_or(default_pool_max)
            .clamp(database_pool_min_size, 50);

        let database_url = env_str("DATABASE_URL");
        let database_ssl_mode = env_str("DATABASE_SSL_MODE").unwrap_or_else(|| {
            if database_url
                .as_deref()
                .is_some_and(|u| u.contains("127.0.0.1") || u.contains("localhost"))
            {
                "prefer".to_owned()
            } else {
                "require".to_owned()
            }
        });

        let mcp_public_url = env_str("MCP_PUBLIC_URL")
            .or_else(|| env_str("RENDER_EXTERNAL_URL"))
            .or_else(|| env_str("VERCEL_PROJECT_PRODUCTION_URL").map(|h| format_https_host(&h)))
            .or_else(|| env_str("VERCEL_URL").map(|h| format_https_host(&h)))
            .map(|u| validate_public_https_url(&u))
            .transpose()?;

        let lms_session_path = env_str("LMS_SESSION_PATH")
            .map(PathBuf::from)
            .unwrap_or_else(default_session_path);

        let session_dir = lms_session_path
            .parent()
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."));

        let lms_download_dir = env_str("LMS_DOWNLOAD_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                if is_vercel {
                    PathBuf::from("/tmp/stmik-mi-lms/downloads")
                } else {
                    PathBuf::from("downloads")
                }
            });

        let rag_db_path = env_str("RAG_DB_PATH")
            .map(PathBuf::from)
            .unwrap_or_else(|| session_dir.join("rag_index.sqlite3"));

        let firefox_profile_dir = env_str("LMS_FIREFOX_PROFILE_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| session_dir.join("firefox-profile"));

        Ok(Self {
            database_url,
            database_ssl_mode,
            database_pool_min_size,
            database_pool_max_size,
            credential_encryption_key: env_str("CREDENTIAL_ENCRYPTION_KEY"),
            mcp_transport,
            mcp_host,
            mcp_port,
            mcp_path,
            mcp_stateless_http,
            mcp_auth_token: env_str("MCP_AUTH_TOKEN"),
            mcp_allow_unauthenticated: env_bool("MCP_ALLOW_UNAUTHENTICATED", false),
            mcp_allowed_hosts: env_csv("MCP_ALLOWED_HOSTS"),
            mcp_allowed_origins: env_csv("MCP_ALLOWED_ORIGINS"),
            mcp_public_url,
            google_client_id: env_str("GOOGLE_CLIENT_ID"),
            google_client_secret: env_str("GOOGLE_CLIENT_SECRET"),
            mcp_oauth_public_access: env_bool("MCP_OAUTH_PUBLIC_ACCESS", true),
            mcp_oauth_signing_secret: env_str("MCP_OAUTH_SIGNING_SECRET"),
            mcp_oauth_client_id: env_str("MCP_OAUTH_CLIENT_ID"),
            mcp_oauth_client_secret: env_str("MCP_OAUTH_CLIENT_SECRET"),
            mcp_oauth_client_redirect_uris: env_csv("MCP_OAUTH_CLIENT_REDIRECT_URIS"),
            mcp_oauth_dcr_enabled: env_bool("MCP_OAUTH_DCR_ENABLED", true),
            mcp_oauth_access_ttl_seconds: env_i64("MCP_OAUTH_ACCESS_TTL_SECONDS")
                .unwrap_or(3600)
                .clamp(60, 86_400),
            mcp_oauth_refresh_ttl_seconds: env_i64("MCP_OAUTH_REFRESH_TTL_SECONDS")
                .unwrap_or(2_592_000)
                .clamp(300, 31_536_000),
            google_drive_token_json: env_str("GoogleDrive__TokenJson"),
            google_drive_folder_id: env_str("GoogleDrive__FolderId"),
            google_drive_max_upload_bytes: env_usize("GOOGLE_DRIVE_MAX_UPLOAD_BYTES")
                .unwrap_or(52_428_800)
                .clamp(1_048_576, 262_144_000),
            lms_download_dir,
            lms_session_path,
            rag_db_path,
            firefox_profile_dir,
            lms_base_url: env_str("LMS_BASE_URL")
                .unwrap_or_else(|| "https://lms.stmik-mi.ac.id".to_owned()),
            siakad_base_url: env_str("SIAKAD_BASE_URL")
                .unwrap_or_else(|| "https://siakadmi.stmik-mi.ac.id".to_owned()),
            lms_allowed_domains: {
                let csv = env_csv("LMS_ALLOWED_DOMAINS");
                if csv.is_empty() {
                    vec!["stmik-mi.ac.id".to_owned()]
                } else {
                    csv
                }
            },
            gemini_api_key: env_str("GEMINI_API_KEY"),
            openai_api_key: env_str("OPENAI_API_KEY"),
            is_vercel,
        })
    }

    #[must_use]
    pub fn effective_encryption_secret(&self) -> Option<&str> {
        self.credential_encryption_key
            .as_deref()
            .or(self.mcp_oauth_signing_secret.as_deref())
    }

    #[must_use]
    pub fn oauth_enabled(&self) -> bool {
        self.google_client_id.is_some()
            && self.google_client_secret.is_some()
            && self.mcp_oauth_signing_secret.is_some()
            && self.database_url.is_some()
    }
}

pub fn parse_google_drive_token_json(raw: &str) -> Result<GoogleDriveToken> {
    let val: serde_json::Value = serde_json::from_str(raw)
        .map_err(|e| AppError::Config(format!("Invalid GoogleDrive__TokenJson: {e}")))?;

    let token = val
        .get("token")
        .or_else(|| val.get("access_token"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .to_owned();

    let refresh_token = val
        .get("refresh_token")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);

    if token.is_empty() && refresh_token.is_none() {
        return Err(AppError::Config(
            "GoogleDrive__TokenJson must contain 'token' or 'refresh_token'.".to_owned(),
        ));
    }

    Ok(GoogleDriveToken {
        token,
        refresh_token,
        client_id: val
            .get("client_id")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned),
        client_secret: val
            .get("client_secret")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned),
        token_uri: val
            .get("token_uri")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("https://oauth2.googleapis.com/token")
            .to_owned(),
    })
}

fn normalize_mcp_path(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    let with_slash = if trimmed.starts_with('/') {
        trimmed.to_owned()
    } else {
        format!("/{trimmed}")
    };
    let clean = with_slash.trim_end_matches('/').to_owned();
    let reserved = [
        "",
        "/",
        "/health",
        "/authorize",
        "/token",
        "/register",
        "/revoke",
    ];
    if reserved.contains(&clean.as_str())
        || clean.starts_with("/oauth/")
        || clean.starts_with("/.well-known/")
    {
        return Err(AppError::Config(format!(
            "MCP_PATH '{clean}' collides with a reserved HTTP or OAuth route."
        )));
    }
    Ok(clean)
}

fn default_session_path() -> PathBuf {
    if let Some(local_app_data) = env_str("LOCALAPPDATA") {
        return PathBuf::from(local_app_data)
            .join("stmik-mi-lms-mcp")
            .join("session.json");
    }
    if let Some(home) = env_str("HOME") {
        return PathBuf::from(home)
            .join("stmik-mi-lms-mcp")
            .join("session.json");
    }
    PathBuf::from("session.json")
}

fn format_https_host(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.starts_with("https://") || trimmed.starts_with("http://") {
        trimmed.to_owned()
    } else {
        format!("https://{trimmed}")
    }
}

fn env_present(name: &str) -> bool {
    env::var(name).is_ok_and(|v| !v.trim().is_empty())
}

fn env_str(name: &str) -> Option<String> {
    env::var(name)
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
}

fn env_bool(name: &str, default: bool) -> bool {
    match env_str(name).as_deref().map(str::to_lowercase).as_deref() {
        Some("1" | "true" | "yes" | "on") => true,
        Some("0" | "false" | "no" | "off") => false,
        _ => default,
    }
}

fn env_u16(name: &str) -> Option<u16> {
    env_str(name).and_then(|v| v.parse().ok())
}

fn env_u32(name: &str) -> Option<u32> {
    env_str(name).and_then(|v| v.parse().ok())
}

fn env_i64(name: &str) -> Option<i64> {
    env_str(name).and_then(|v| v.parse().ok())
}

fn env_usize(name: &str) -> Option<usize> {
    env_str(name).and_then(|v| v.parse().ok())
}

fn env_csv(name: &str) -> Vec<String> {
    env_str(name)
        .map(|raw| {
            raw.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}
