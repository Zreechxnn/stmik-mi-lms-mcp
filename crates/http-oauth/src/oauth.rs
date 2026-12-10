use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{Duration, Utc};
use config::Settings;
use crypto::HmacTokenSigner;
use domain::{JtiReplayStore, UserRepository};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use storage::PostgresDatabase;
use subtle::ConstantTimeEq;
use uuid::Uuid;

pub const GOOGLE_AUTH_URL: &str = "https://accounts.google.com/o/oauth2/v2/auth";
pub const GOOGLE_TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
pub const GOOGLE_USERINFO_URL: &str = "https://openidconnect.googleapis.com/v1/userinfo";
pub const GOOGLE_CALLBACK_PATH: &str = "/oauth/google/callback";
pub const LMS_LINK_PATH: &str = "/oauth/lms-link";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingAuthState {
    pub jti: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub state: Option<String>,
    pub code_challenge: String,
    pub code_challenge_method: String,
    pub scope: String,
    pub exp: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IssuedAuthCode {
    pub jti: String,
    pub user_id: i64,
    pub email: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub code_challenge: String,
    pub scope: String,
    pub exp: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingLmsLink {
    pub jti: String,
    pub user_id: i64,
    pub email: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub state: Option<String>,
    pub code_challenge: String,
    pub scope: String,
    pub exp: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthTokenClaims {
    pub jti: String,
    pub kind: String,
    pub user_id: i64,
    pub email: String,
    pub client_id: String,
    pub scope: String,
    pub exp: i64,
}

#[derive(Clone)]
pub struct OAuthState {
    pub settings: Arc<Settings>,
    pub signer: Arc<HmacTokenSigner>,
    pub db: PostgresDatabase,
    pub http: reqwest::Client,
}

impl OAuthState {
    #[must_use]
    pub fn new(
        settings: Arc<Settings>,
        signer: Arc<HmacTokenSigner>,
        db: PostgresDatabase,
    ) -> Self {
        Self {
            settings,
            signer,
            db,
            http: reqwest::Client::new(),
        }
    }

    #[must_use]
    pub fn public_origin(&self) -> String {
        self.settings.mcp_public_url.clone().unwrap_or_else(|| {
            format!(
                "http://{}:{}",
                self.settings.mcp_host, self.settings.mcp_port
            )
        })
    }

    pub fn verify_pkce_s256(code_verifier: &str, expected_challenge: &str) -> bool {
        let mut hasher = Sha256::new();
        hasher.update(code_verifier.as_bytes());
        let computed = URL_SAFE_NO_PAD.encode(hasher.finalize());
        computed
            .as_bytes()
            .ct_eq(expected_challenge.as_bytes())
            .unwrap_u8()
            == 1
    }

    pub fn issue_auth_code(
        &self,
        user_id: i64,
        email: &str,
        client_id: &str,
        redirect_uri: &str,
        code_challenge: &str,
        scope: &str,
    ) -> Result<String, String> {
        let exp = (Utc::now() + Duration::seconds(120)).timestamp();
        let code = IssuedAuthCode {
            jti: Uuid::new_v4().to_string(),
            user_id,
            email: email.to_owned(),
            client_id: client_id.to_owned(),
            redirect_uri: redirect_uri.to_owned(),
            code_challenge: code_challenge.to_owned(),
            scope: scope.to_owned(),
            exp,
        };
        self.signer.sign(&code).map_err(|e| e.to_string())
    }

    pub fn issue_token_pair(
        &self,
        user_id: i64,
        email: &str,
        client_id: &str,
        scope: &str,
    ) -> Result<(String, String, i64), String> {
        let now = Utc::now().timestamp();
        let access_ttl = self.settings.mcp_oauth_access_ttl_seconds;
        let refresh_ttl = self.settings.mcp_oauth_refresh_ttl_seconds;

        let access = OAuthTokenClaims {
            jti: Uuid::new_v4().to_string(),
            kind: "access".to_owned(),
            user_id,
            email: email.to_owned(),
            client_id: client_id.to_owned(),
            scope: scope.to_owned(),
            exp: now + access_ttl,
        };
        let refresh = OAuthTokenClaims {
            jti: Uuid::new_v4().to_string(),
            kind: "refresh".to_owned(),
            user_id,
            email: email.to_owned(),
            client_id: client_id.to_owned(),
            scope: scope.to_owned(),
            exp: now + refresh_ttl,
        };

        let access_tok = self.signer.sign(&access).map_err(|e| e.to_string())?;
        let refresh_tok = self.signer.sign(&refresh).map_err(|e| e.to_string())?;
        Ok((access_tok, refresh_tok, access_ttl))
    }

    pub fn derive_client_secret(&self, client_id: &str) -> Result<String, String> {
        self.signer
            .derive_client_secret(client_id)
            .map_err(|e| e.to_string())
    }

    pub async fn verify_access_token(&self, token: &str) -> Option<OAuthTokenClaims> {
        let claims: OAuthTokenClaims = self.signer.verify(token).ok()?;
        if claims.kind != "access" || claims.exp < Utc::now().timestamp() {
            return None;
        }
        match self.db.is_jti_present("revoked", &claims.jti).await {
            Ok(true) => return None,
            Ok(false) => {}
            Err(e) => {
                tracing::warn!(error = %e, "Failed to check revoked JTI in PostgreSQL");
                return None;
            }
        }
        Some(claims)
    }

    pub async fn upsert_google_user(
        &self,
        email: &str,
        sub: Option<&str>,
        name: Option<&str>,
    ) -> Result<domain::UserRecord, String> {
        self.db
            .upsert_google_user(email, sub, name)
            .await
            .map_err(|e| e.to_string())
    }
}
