pub mod oauth;

use axum::{
    Form, Json, Router,
    body::Body,
    extract::{Path, Query, State},
    http::{Request, StatusCode, header},
    middleware::{self, Next},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
};
use chrono::{DateTime, Duration, Utc};
use config::Settings;
use crypto::HmacTokenSigner;
use domain::JtiReplayStore;
use mcp_server::{CURRENT_USER, StmikMcpServer, ToolkitManager};
use oauth::{
    GOOGLE_AUTH_URL, GOOGLE_CALLBACK_PATH, GOOGLE_TOKEN_URL, GOOGLE_USERINFO_URL, IssuedAuthCode,
    LMS_LINK_PATH, OAuthState, OAuthTokenClaims, PendingAuthState, PendingLmsLink,
};
use rmcp::transport::streamable_http_server::{
    StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
};
use serde::Deserialize;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::Arc;
use subtle::ConstantTimeEq;
use tower_http::cors::{Any, CorsLayer};
use uuid::Uuid;

#[derive(Clone)]
pub struct AppState {
    pub settings: Arc<Settings>,
    pub manager: Arc<ToolkitManager>,
    pub oauth: Option<OAuthState>,
}

pub fn build_router(
    settings: Arc<Settings>,
    manager: Arc<ToolkitManager>,
) -> Result<Router, String> {
    let oauth = if settings.oauth_enabled() {
        let db = manager
            .pg_db
            .clone()
            .ok_or_else(|| "OAuth requires PostgreSQL DATABASE_URL.".to_owned())?;
        let secret = settings
            .mcp_oauth_signing_secret
            .as_deref()
            .ok_or_else(|| "MCP_OAUTH_SIGNING_SECRET is required.".to_owned())?;
        let signer = Arc::new(HmacTokenSigner::new(secret).map_err(|e| e.to_string())?);
        Some(OAuthState::new(Arc::clone(&settings), signer, db))
    } else {
        None
    };

    let state = AppState {
        settings: Arc::clone(&settings),
        manager: Arc::clone(&manager),
        oauth,
    };

    let mcp_service = StreamableHttpService::new(
        {
            let mgr = Arc::clone(&manager);
            move || Ok(StmikMcpServer::new(Arc::clone(&mgr)))
        },
        LocalSessionManager::default().into(),
        StreamableHttpServerConfig::default().with_json_response(settings.mcp_stateless_http),
    );

    let mcp_router = Router::new()
        .nest_service(&settings.mcp_path, mcp_service)
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth_middleware,
        ));

    let mcp_path_clean = settings.mcp_path.trim_start_matches('/');
    let mut router = Router::new()
        .route("/", get(health_check))
        .route("/health", get(health_check))
        .route(
            "/.well-known/oauth-protected-resource",
            get(well_known_protected_resource),
        )
        .route(
            &format!("/.well-known/oauth-protected-resource/{mcp_path_clean}"),
            get(well_known_protected_resource),
        )
        .route(
            "/.well-known/oauth-authorization-server",
            get(well_known_auth_server),
        )
        .route(
            &format!("/.well-known/oauth-authorization-server/{mcp_path_clean}"),
            get(well_known_auth_server),
        )
        .route(
            "/.well-known/openid-configuration",
            get(well_known_auth_server),
        )
        .route("/register", post(handle_dcr))
        .route("/authorize", get(handle_authorize))
        .route(GOOGLE_CALLBACK_PATH, get(handle_google_callback))
        .route(
            LMS_LINK_PATH,
            get(handle_lms_link_get).post(handle_lms_link_post),
        )
        .route("/token", post(handle_token))
        .route("/revoke", post(handle_revoke))
        .route("/downloads/{token}", get(handle_download_placeholder))
        .merge(mcp_router)
        .with_state(state.clone());

    if !settings.mcp_allowed_hosts.is_empty() {
        router = router.layer(middleware::from_fn_with_state(
            state,
            host_allowlist_middleware,
        ));
    }

    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods(Any)
        .allow_headers(Any);

    Ok(router.layer(cors))
}

async fn health_check() -> Json<Value> {
    Json(serde_json::json!({
        "status": "ok",
        "service": "stmik-mi-lms-mcp",
    }))
}

async fn host_allowlist_middleware(
    State(state): State<AppState>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let host = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(|h| h.split(':').next().unwrap_or(h).to_lowercase())
        .unwrap_or_default();

    let allowed = state
        .settings
        .mcp_allowed_hosts
        .iter()
        .any(|h| h.eq_ignore_ascii_case(&host));

    if !allowed {
        return (StatusCode::MISDIRECTED_REQUEST, "Host not allowed").into_response();
    }
    next.run(req).await
}

async fn auth_middleware(
    State(state): State<AppState>,
    req: Request<Body>,
    next: Next,
) -> Response {
    if state.settings.mcp_allow_unauthenticated {
        return next.run(req).await;
    }

    let bearer = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| {
            v.strip_prefix("Bearer ")
                .or_else(|| v.strip_prefix("bearer "))
        })
        .map(str::trim);

    if let (Some(provided), Some(expected)) = (bearer, state.settings.mcp_auth_token.as_deref()) {
        if provided.len() == expected.len()
            && provided.as_bytes().ct_eq(expected.as_bytes()).unwrap_u8() == 1
        {
            if let Ok(tk) = state.manager.get_local_owner_toolkit().await {
                let uid = tk.user_id;
                let email = tk.user_email.clone();
                return CURRENT_USER.scope((uid, email), next.run(req)).await;
            }
            return next.run(req).await;
        }
    }

    if let (Some(provided), Some(oauth)) = (bearer, &state.oauth) {
        if let Some(claims) = oauth.verify_access_token(provided).await {
            return CURRENT_USER
                .scope((claims.user_id, claims.email), next.run(req))
                .await;
        }
    }

    let origin = state.settings.mcp_public_url.clone().unwrap_or_else(|| {
        format!(
            "http://{}:{}",
            state.settings.mcp_host, state.settings.mcp_port
        )
    });
    let www_auth = format!(
        "Bearer resource_metadata=\"{origin}/.well-known/oauth-protected-resource{}\"",
        state.settings.mcp_path
    );
    (
        StatusCode::UNAUTHORIZED,
        [(header::WWW_AUTHENTICATE, www_auth)],
        "Unauthorized",
    )
        .into_response()
}

async fn well_known_protected_resource(State(state): State<AppState>) -> Json<Value> {
    let origin = state.settings.mcp_public_url.clone().unwrap_or_else(|| {
        format!(
            "http://{}:{}",
            state.settings.mcp_host, state.settings.mcp_port
        )
    });
    Json(serde_json::json!({
        "resource": format!("{origin}{}", state.settings.mcp_path),
        "authorization_servers": [origin],
        "scopes_supported": ["mcp:tools"],
        "bearer_methods_supported": ["header"],
    }))
}

async fn well_known_auth_server(State(state): State<AppState>) -> Json<Value> {
    let origin = state.settings.mcp_public_url.clone().unwrap_or_else(|| {
        format!(
            "http://{}:{}",
            state.settings.mcp_host, state.settings.mcp_port
        )
    });
    Json(serde_json::json!({
        "issuer": origin,
        "authorization_endpoint": format!("{origin}/authorize"),
        "token_endpoint": format!("{origin}/token"),
        "registration_endpoint": format!("{origin}/register"),
        "revocation_endpoint": format!("{origin}/revoke"),
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none", "client_secret_post", "client_secret_basic"],
        "scopes_supported": ["mcp:tools"],
    }))
}

async fn handle_dcr(State(state): State<AppState>, Json(payload): Json<Value>) -> Response {
    if !state.settings.mcp_oauth_dcr_enabled {
        return (
            StatusCode::FORBIDDEN,
            "Dynamic Client Registration is disabled.",
        )
            .into_response();
    }
    let client_id = format!("dcr_{}", Uuid::new_v4().simple());
    let mut out = payload.as_object().cloned().unwrap_or_default();
    out.insert("client_id".to_owned(), Value::String(client_id));
    out.insert(
        "client_id_issued_at".to_owned(),
        Value::Number(Utc::now().timestamp().into()),
    );
    (StatusCode::CREATED, Json(Value::Object(out))).into_response()
}

#[derive(Deserialize)]
struct AuthorizeQuery {
    client_id: String,
    redirect_uri: String,
    code_challenge: String,
    code_challenge_method: Option<String>,
    state: Option<String>,
    scope: Option<String>,
}

async fn handle_authorize(
    State(state): State<AppState>,
    Query(q): Query<AuthorizeQuery>,
) -> Response {
    let Some(oauth) = &state.oauth else {
        return (StatusCode::NOT_FOUND, "OAuth is not configured.").into_response();
    };
    let method = q.code_challenge_method.unwrap_or_else(|| "S256".to_owned());
    if method != "S256" {
        return (StatusCode::BAD_REQUEST, "Only PKCE S256 is supported.").into_response();
    }

    let pending = PendingAuthState {
        jti: Uuid::new_v4().to_string(),
        client_id: q.client_id,
        redirect_uri: q.redirect_uri,
        state: q.state,
        code_challenge: q.code_challenge,
        code_challenge_method: method,
        scope: q.scope.unwrap_or_else(|| "mcp:tools".to_owned()),
        exp: (Utc::now() + Duration::seconds(600)).timestamp(),
    };
    let Ok(signed_state) = oauth.signer.sign(&pending) else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "Failed to sign state.").into_response();
    };

    let callback = format!("{}{GOOGLE_CALLBACK_PATH}", oauth.public_origin());
    let google_client_id = state
        .settings
        .google_client_id
        .as_deref()
        .unwrap_or_default();
    let url = format!(
        "{GOOGLE_AUTH_URL}?client_id={}&redirect_uri={}&response_type=code&scope=openid%20email%20profile&state={}",
        urlencoding::encode(google_client_id),
        urlencoding::encode(&callback),
        urlencoding::encode(&signed_state),
    );
    Redirect::temporary(&url).into_response()
}

#[derive(Deserialize)]
struct GoogleCallbackQuery {
    code: String,
    state: String,
}

async fn handle_google_callback(
    State(state): State<AppState>,
    Query(q): Query<GoogleCallbackQuery>,
) -> Response {
    let Some(oauth) = &state.oauth else {
        return (StatusCode::NOT_FOUND, "OAuth not configured.").into_response();
    };
    let Ok(pending) = oauth.signer.verify::<PendingAuthState>(&q.state) else {
        return (StatusCode::BAD_REQUEST, "Invalid OAuth state.").into_response();
    };
    if pending.exp < Utc::now().timestamp() {
        return (StatusCode::BAD_REQUEST, "Expired OAuth state.").into_response();
    }
    let exp_dt = DateTime::from_timestamp(pending.exp, 0).unwrap_or_else(Utc::now);
    if !oauth
        .db
        .consume_jti("state", &pending.jti, exp_dt)
        .await
        .unwrap_or(false)
    {
        return (StatusCode::BAD_REQUEST, "OAuth state already consumed.").into_response();
    }

    let callback = format!("{}{GOOGLE_CALLBACK_PATH}", oauth.public_origin());
    let token_resp = oauth
        .http
        .post(GOOGLE_TOKEN_URL)
        .form(&[
            ("code", q.code.as_str()),
            (
                "client_id",
                state
                    .settings
                    .google_client_id
                    .as_deref()
                    .unwrap_or_default(),
            ),
            (
                "client_secret",
                state
                    .settings
                    .google_client_secret
                    .as_deref()
                    .unwrap_or_default(),
            ),
            ("redirect_uri", callback.as_str()),
            ("grant_type", "authorization_code"),
        ])
        .send()
        .await;

    let Ok(resp) = token_resp else {
        return (
            StatusCode::BAD_GATEWAY,
            "Failed to exchange Google auth code.",
        )
            .into_response();
    };
    let Ok(tok_json) = resp.json::<Value>().await else {
        return (StatusCode::BAD_GATEWAY, "Invalid Google token response.").into_response();
    };
    let Some(access_token) = tok_json.get("access_token").and_then(Value::as_str) else {
        return (StatusCode::BAD_GATEWAY, "Missing Google access_token.").into_response();
    };

    let Ok(ui_resp) = oauth
        .http
        .get(GOOGLE_USERINFO_URL)
        .bearer_auth(access_token)
        .send()
        .await
    else {
        return (StatusCode::BAD_GATEWAY, "Failed to fetch Google userinfo.").into_response();
    };
    let Ok(userinfo) = ui_resp.json::<Value>().await else {
        return (StatusCode::BAD_GATEWAY, "Invalid Google userinfo JSON.").into_response();
    };

    if !userinfo
        .get("email_verified")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        return (StatusCode::FORBIDDEN, "Google email is not verified.").into_response();
    }
    let Some(email) = userinfo.get("email").and_then(Value::as_str) else {
        return (StatusCode::BAD_GATEWAY, "Missing email in Google userinfo.").into_response();
    };
    let sub = userinfo.get("sub").and_then(Value::as_str);
    let name = userinfo.get("name").and_then(Value::as_str);

    let Ok(user) = oauth.upsert_google_user(email, sub, name).await else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "Failed to persist user.").into_response();
    };

    if !user.has_lms_password {
        let link_payload = PendingLmsLink {
            jti: Uuid::new_v4().to_string(),
            user_id: user.id,
            email: user.oauth_email.clone(),
            client_id: pending.client_id.clone(),
            redirect_uri: pending.redirect_uri.clone(),
            state: pending.state.clone(),
            code_challenge: pending.code_challenge.clone(),
            scope: pending.scope.clone(),
            exp: (Utc::now() + Duration::seconds(600)).timestamp(),
        };
        if let Ok(link_tok) = oauth.signer.sign(&link_payload) {
            let dest = format!("{LMS_LINK_PATH}?token={}", urlencoding::encode(&link_tok));
            return Redirect::temporary(&dest).into_response();
        }
    }

    match oauth
        .issue_auth_code(
            user.id,
            &user.oauth_email,
            &pending.client_id,
            &pending.redirect_uri,
            &pending.code_challenge,
            &pending.scope,
        )
    {
        Ok(code) => redirect_with_code(&pending.redirect_uri, &code, pending.state.as_deref()),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "Failed to issue auth code.",
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct LmsLinkQuery {
    token: String,
}

async fn handle_lms_link_get(Query(q): Query<LmsLinkQuery>) -> Response {
    let html = format!(
        r#"<!DOCTYPE html>
<html lang="id"><head><meta charset="utf-8"><title>Link Akun STMIK-MI</title></head>
<body style="font-family:system-ui,sans-serif;max-width:420px;margin:48px auto;padding:16px">
<h2>Hubungkan Akun LMS / SIAKAD</h2>
<form method="post" action="{LMS_LINK_PATH}">
<input type="hidden" name="token" value="{}" />
<label>Email Kampus<br><input name="email" type="email" style="width:100%;padding:8px;margin:6px 0"></label><br>
<label>Password<br><input name="password" type="password" style="width:100%;padding:8px;margin:6px 0"></label><br>
<button type="submit" name="action" value="link" style="padding:10px 16px;margin-top:8px">Hubungkan &amp; Lanjutkan</button>
<button type="submit" name="action" value="skip" style="padding:10px 16px;margin-top:8px">Lewati dulu</button>
</form></body></html>"#,
        q.token.replace('"', "&quot;")
    );
    (
        [
            (header::CACHE_CONTROL, "no-store, no-cache, must-revalidate"),
            (header::X_FRAME_OPTIONS, "DENY"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        Html(html),
    )
        .into_response()
}

#[derive(Deserialize)]
struct LmsLinkForm {
    token: String,
    action: Option<String>,
    email: Option<String>,
    password: Option<String>,
}

async fn handle_lms_link_post(
    State(state): State<AppState>,
    Form(form): Form<LmsLinkForm>,
) -> Response {
    let Some(oauth) = &state.oauth else {
        return (StatusCode::NOT_FOUND, "OAuth not configured.").into_response();
    };
    let Ok(pending) = oauth.signer.verify::<PendingLmsLink>(&form.token) else {
        return (StatusCode::BAD_REQUEST, "Invalid link token.").into_response();
    };
    if pending.exp < Utc::now().timestamp() {
        return (StatusCode::BAD_REQUEST, "Expired link token.").into_response();
    }

    if form.action.as_deref() != Some("skip") {
        if let (Some(email), Some(password)) = (form.email.as_deref(), form.password.as_deref()) {
            if !email.trim().is_empty() && !password.is_empty() {
                if let Ok(tk) = state
                    .manager
                    .get_or_create_toolkit(pending.user_id, &pending.email)
                    .await
                {
                    if let Err(e) = tk
                        .login_credentials(Some(email), Some(password), "both", true)
                        .await
                    {
                        return (StatusCode::BAD_REQUEST, format!("Login LMS gagal: {e}"))
                            .into_response();
                    }
                }
            }
        }
    }

    match oauth
        .issue_auth_code(
            pending.user_id,
            &pending.email,
            &pending.client_id,
            &pending.redirect_uri,
            &pending.code_challenge,
            &pending.scope,
        )
    {
        Ok(code) => redirect_with_code(&pending.redirect_uri, &code, pending.state.as_deref()),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "Failed to issue auth code.",
        )
            .into_response(),
    }
}

async fn handle_token(
    State(state): State<AppState>,
    Form(params): Form<HashMap<String, String>>,
) -> Response {
    let Some(oauth) = &state.oauth else {
        return (StatusCode::NOT_FOUND, "OAuth not configured.").into_response();
    };

    let grant_type = params
        .get("grant_type")
        .map(String::as_str)
        .unwrap_or_default();
    match grant_type {
        "authorization_code" => {
            let Some(code_str) = params.get("code") else {
                return (StatusCode::BAD_REQUEST, "Missing code.").into_response();
            };
            let Some(verifier) = params.get("code_verifier") else {
                return (StatusCode::BAD_REQUEST, "Missing code_verifier.").into_response();
            };
            let Ok(code) = oauth.signer.verify::<IssuedAuthCode>(code_str) else {
                return (StatusCode::BAD_REQUEST, "Invalid authorization code.").into_response();
            };
            if code.exp < Utc::now().timestamp() {
                return (StatusCode::BAD_REQUEST, "Expired authorization code.").into_response();
            }
            if !OAuthState::verify_pkce_s256(verifier, &code.code_challenge) {
                return (StatusCode::BAD_REQUEST, "PKCE verification failed.").into_response();
            }
            let exp_dt = DateTime::from_timestamp(code.exp, 0).unwrap_or_else(Utc::now);
            if !oauth
                .db
                .consume_jti("code", &code.jti, exp_dt)
                .await
                .unwrap_or(false)
            {
                return (StatusCode::BAD_REQUEST, "Authorization code already used.")
                    .into_response();
            }

            match oauth
                .issue_token_pair(code.user_id, &code.email, &code.client_id, &code.scope)
            {
                Ok((access, refresh, ttl)) => Json(serde_json::json!({
                    "access_token": access,
                    "token_type": "Bearer",
                    "expires_in": ttl,
                    "refresh_token": refresh,
                    "scope": code.scope,
                }))
                .into_response(),
                Err(_) => {
                    (StatusCode::INTERNAL_SERVER_ERROR, "Token issuance failed.").into_response()
                }
            }
        }
        "refresh_token" => {
            let Some(refresh_str) = params.get("refresh_token") else {
                return (StatusCode::BAD_REQUEST, "Missing refresh_token.").into_response();
            };
            let Ok(claims) = oauth.signer.verify::<OAuthTokenClaims>(refresh_str) else {
                return (StatusCode::BAD_REQUEST, "Invalid refresh_token.").into_response();
            };
            if claims.kind != "refresh" || claims.exp < Utc::now().timestamp() {
                return (StatusCode::BAD_REQUEST, "Expired refresh_token.").into_response();
            }
            if oauth
                .db
                .is_jti_present("revoked", &claims.jti)
                .await
                .unwrap_or(true)
            {
                return (StatusCode::BAD_REQUEST, "Refresh token revoked.").into_response();
            }
            let exp_dt = DateTime::from_timestamp(claims.exp, 0).unwrap_or_else(Utc::now);
            let _ = oauth.db.revoke_jti(&claims.jti, exp_dt).await;

            match oauth
                .issue_token_pair(
                    claims.user_id,
                    &claims.email,
                    &claims.client_id,
                    &claims.scope,
                )
            {
                Ok((access, refresh, ttl)) => Json(serde_json::json!({
                    "access_token": access,
                    "token_type": "Bearer",
                    "expires_in": ttl,
                    "refresh_token": refresh,
                    "scope": claims.scope,
                }))
                .into_response(),
                Err(_) => {
                    (StatusCode::INTERNAL_SERVER_ERROR, "Token rotation failed.").into_response()
                }
            }
        }
        _ => (StatusCode::BAD_REQUEST, "Unsupported grant_type.").into_response(),
    }
}

async fn handle_revoke(
    State(state): State<AppState>,
    Form(params): Form<HashMap<String, String>>,
) -> Response {
    if let (Some(oauth), Some(tok)) = (&state.oauth, params.get("token")) {
        if let Ok(claims) = oauth.signer.verify::<OAuthTokenClaims>(tok) {
            let exp_dt = DateTime::from_timestamp(claims.exp, 0).unwrap_or_else(Utc::now);
            let _ = oauth.db.revoke_jti(&claims.jti, exp_dt).await;
        }
    }
    StatusCode::OK.into_response()
}

async fn handle_download_placeholder(Path(_token): Path<String>) -> Response {
    (
        StatusCode::GONE,
        "Use Google Drive download link returned by tool.",
    )
        .into_response()
}

fn redirect_with_code(redirect_uri: &str, code: &str, state: Option<&str>) -> Response {
    let sep = if redirect_uri.contains('?') { '&' } else { '?' };
    let mut url = format!("{redirect_uri}{sep}code={}", urlencoding::encode(code));
    if let Some(st) = state {
        url.push_str(&format!("&state={}", urlencoding::encode(st)));
    }
    Redirect::temporary(&url).into_response()
}
