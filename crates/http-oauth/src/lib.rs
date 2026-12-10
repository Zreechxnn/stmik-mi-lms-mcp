pub mod oauth;

use axum::{
    Form, Json, Router,
    body::Body,
    extract::{Multipart, Path, Query, State},
    http::{HeaderMap, Request, StatusCode, header},
    middleware::{self, Next},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use chrono::{DateTime, Duration, Utc};
use config::Settings;
use crypto::{HmacTokenSigner, SecretBox};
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

    let mut http_config =
        StreamableHttpServerConfig::default().with_json_response(settings.mcp_stateless_http);
    http_config.legacy_session_mode = !settings.mcp_stateless_http;
    http_config.allowed_hosts = if settings.mcp_allowed_hosts.is_empty() {
        Vec::new()
    } else {
        settings.mcp_allowed_hosts.clone()
    };

    let mcp_service = StreamableHttpService::new(
        {
            let mgr = Arc::clone(&manager);
            move || Ok(StmikMcpServer::new(Arc::clone(&mgr)))
        },
        LocalSessionManager::default().into(),
        http_config,
    );

    let mcp_router = Router::new()
        .nest_service(&settings.mcp_path, mcp_service)
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth_middleware,
        ));

    let api_upload_router = Router::new()
        .route(
            "/api/assignments/upload",
            post(handle_api_assignment_upload),
        )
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
        .route(
            "/assignment-upload",
            get(handle_assignment_upload_get).post(handle_assignment_upload_post),
        )
        .route("/token", post(handle_token))
        .route("/revoke", post(handle_revoke))
        .route("/downloads/{token}", get(handle_download_placeholder))
        .merge(api_upload_router)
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

fn resolve_origin(settings: &Settings, headers: &HeaderMap) -> String {
    if let Some(url) = settings.mcp_public_url.as_deref() {
        return url.trim_end_matches('/').to_owned();
    }
    let host = headers
        .get("x-forwarded-host")
        .or_else(|| headers.get(header::HOST))
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(host) = host {
        let proto = headers
            .get("x-forwarded-proto")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| *s == "http" || *s == "https")
            .unwrap_or_else(|| {
                if host.starts_with("localhost") || host.starts_with("127.0.0.1") {
                    "http"
                } else {
                    "https"
                }
            });
        return format!("{proto}://{host}");
    }
    format!("http://{}:{}", settings.mcp_host, settings.mcp_port)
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

    let origin = resolve_origin(&state.settings, req.headers());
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

async fn well_known_protected_resource(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Json<Value> {
    let origin = resolve_origin(&state.settings, &headers);
    Json(serde_json::json!({
        "resource": format!("{origin}{}", state.settings.mcp_path),
        "authorization_servers": [origin],
        "scopes_supported": ["mcp:tools"],
        "bearer_methods_supported": ["header"],
    }))
}

async fn well_known_auth_server(State(state): State<AppState>, headers: HeaderMap) -> Json<Value> {
    let origin = resolve_origin(&state.settings, &headers);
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
    let auth_method = out
        .get("token_endpoint_auth_method")
        .and_then(Value::as_str)
        .unwrap_or("none")
        .to_owned();
    out.insert("client_id".to_owned(), Value::String(client_id.clone()));
    out.insert(
        "client_id_issued_at".to_owned(),
        Value::Number(Utc::now().timestamp().into()),
    );
    out.entry("token_endpoint_auth_method".to_owned())
        .or_insert_with(|| Value::String(auth_method.clone()));
    out.entry("grant_types".to_owned())
        .or_insert_with(|| serde_json::json!(["authorization_code", "refresh_token"]));
    out.entry("response_types".to_owned())
        .or_insert_with(|| serde_json::json!(["code"]));

    if auth_method != "none" {
        if let Some(oauth) = &state.oauth {
            if let Ok(secret) = oauth.derive_client_secret(&client_id) {
                out.insert("client_secret".to_owned(), Value::String(secret));
                out.insert(
                    "client_secret_expires_at".to_owned(),
                    Value::Number(0.into()),
                );
            }
        }
    }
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
    headers: HeaderMap,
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

    let origin = resolve_origin(&state.settings, &headers);
    let callback = format!("{origin}{GOOGLE_CALLBACK_PATH}");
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
    Redirect::to(&url).into_response()
}

#[derive(Deserialize)]
struct GoogleCallbackQuery {
    code: Option<String>,
    state: String,
    error: Option<String>,
    error_description: Option<String>,
}

async fn handle_google_callback(
    State(state): State<AppState>,
    headers: HeaderMap,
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
    match oauth.db.consume_jti("state", &pending.jti, exp_dt).await {
        Ok(true) => {}
        Ok(false) => {
            return (StatusCode::BAD_REQUEST, "OAuth state already consumed.").into_response();
        }
        Err(e) => {
            tracing::error!(error = %e, "Failed to consume OAuth state JTI in PostgreSQL");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                "Failed to verify OAuth state.",
            )
                .into_response();
        }
    }

    if let Some(err) = q.error.as_deref() {
        return redirect_with_error(
            &pending.redirect_uri,
            err,
            q.error_description.as_deref(),
            pending.state.as_deref(),
        );
    }
    let Some(google_code) = q.code.as_deref().filter(|s| !s.is_empty()) else {
        return (
            StatusCode::BAD_REQUEST,
            "Missing Google authorization code.",
        )
            .into_response();
    };

    let origin = resolve_origin(&state.settings, &headers);
    let callback = format!("{origin}{GOOGLE_CALLBACK_PATH}");
    let token_resp = oauth
        .http
        .post(GOOGLE_TOKEN_URL)
        .form(&[
            ("code", google_code),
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
            return Redirect::to(&dest).into_response();
        }
    }

    match oauth.issue_auth_code(
        user.id,
        &user.oauth_email,
        &pending.client_id,
        &pending.redirect_uri,
        &pending.code_challenge,
        &pending.scope,
    ) {
        Ok(code) => redirect_with_code(&pending.redirect_uri, &code, pending.state.as_deref()),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "Failed to issue auth code.",
        )
            .into_response(),
    }
}

const LMS_LINK_CSRF_COOKIE: &str = "stmik_lms_link_csrf";

#[derive(Deserialize)]
struct LmsLinkQuery {
    token: String,
}

fn render_lms_link_response(
    token: &str,
    default_email: &str,
    error_message: Option<&str>,
    csrf_token: &str,
    is_https: bool,
    status: StatusCode,
) -> Response {
    let error_html = match error_message {
        Some(msg) if !msg.is_empty() => format!(
            r#"<div style="background:#fef2f2;border:1px solid #fecaca;color:#991b1b;padding:10px 12px;border-radius:6px;margin-bottom:14px;font-size:14px">{}</div>"#,
            html_escape(msg)
        ),
        _ => String::new(),
    };
    let html = format!(
        r#"<!DOCTYPE html>
<html lang="id"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Link Akun STMIK-MI</title></head>
<body style="font-family:system-ui,sans-serif;max-width:420px;margin:48px auto;padding:16px">
<h2>Hubungkan Akun LMS / SIAKAD</h2>
{error_html}
<form method="post" action="{LMS_LINK_PATH}">
<input type="hidden" name="token" value="{}" />
<input type="hidden" name="csrf_token" value="{}" />
<label>Email Kampus<br><input name="email" type="email" value="{}" style="width:100%;padding:8px;margin:6px 0;box-sizing:border-box"></label><br>
<label>Password<br><input name="password" type="password" style="width:100%;padding:8px;margin:6px 0;box-sizing:border-box"></label><br>
<button type="submit" name="action" value="link" style="padding:10px 16px;margin-top:8px">Hubungkan &amp; Lanjutkan</button>
<button type="submit" name="action" value="skip" style="padding:10px 16px;margin-top:8px">Lewati dulu</button>
</form></body></html>"#,
        html_escape(token),
        html_escape(csrf_token),
        html_escape(default_email),
    );
    let secure_flag = if is_https { "; Secure" } else { "" };
    let set_cookie = format!(
        "{LMS_LINK_CSRF_COOKIE}={csrf_token}; Path={LMS_LINK_PATH}; HttpOnly; SameSite=Lax; Max-Age=600{secure_flag}"
    );
    (
        status,
        [
            (
                header::CACHE_CONTROL,
                "no-store, no-cache, must-revalidate".to_owned(),
            ),
            (header::X_FRAME_OPTIONS, "DENY".to_owned()),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff".to_owned()),
            (header::SET_COOKIE, set_cookie),
        ],
        Html(html),
    )
        .into_response()
}

async fn handle_lms_link_get(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<LmsLinkQuery>,
) -> Response {
    let default_email = state
        .oauth
        .as_ref()
        .and_then(|o| o.signer.verify::<PendingLmsLink>(&q.token).ok())
        .map(|p| p.email)
        .unwrap_or_default();
    let csrf = Uuid::new_v4().simple().to_string();
    let is_https = resolve_origin(&state.settings, &headers).starts_with("https://");
    render_lms_link_response(
        &q.token,
        &default_email,
        None,
        &csrf,
        is_https,
        StatusCode::OK,
    )
}

#[derive(Deserialize)]
struct LmsLinkForm {
    token: String,
    csrf_token: Option<String>,
    action: Option<String>,
    email: Option<String>,
    password: Option<String>,
}

async fn handle_lms_link_post(
    State(state): State<AppState>,
    headers: HeaderMap,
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

    let cookie_csrf = extract_cookie(&headers, LMS_LINK_CSRF_COOKIE);
    let form_csrf = form.csrf_token.as_deref().unwrap_or_default();
    let csrf_ok = !form_csrf.is_empty()
        && cookie_csrf.as_deref().is_some_and(|c| {
            c.len() == form_csrf.len() && c.as_bytes().ct_eq(form_csrf.as_bytes()).unwrap_u8() == 1
        });
    if !csrf_ok {
        let new_csrf = Uuid::new_v4().simple().to_string();
        let is_https = resolve_origin(&state.settings, &headers).starts_with("https://");
        return render_lms_link_response(
            &form.token,
            &pending.email,
            Some("Sesi formulir tidak valid atau kedaluwarsa. Silakan kirim ulang."),
            &new_csrf,
            is_https,
            StatusCode::FORBIDDEN,
        );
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
                        let is_https =
                            resolve_origin(&state.settings, &headers).starts_with("https://");
                        return render_lms_link_response(
                            &form.token,
                            email,
                            Some(&format!("Login LMS gagal: {e}")),
                            form_csrf,
                            is_https,
                            StatusCode::BAD_REQUEST,
                        );
                    }
                }
            }
        }
    }

    match oauth.issue_auth_code(
        pending.user_id,
        &pending.email,
        &pending.client_id,
        &pending.redirect_uri,
        &pending.code_challenge,
        &pending.scope,
    ) {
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
    headers: HeaderMap,
    Form(params): Form<HashMap<String, String>>,
) -> Response {
    let Some(oauth) = &state.oauth else {
        return (StatusCode::NOT_FOUND, "OAuth not configured.").into_response();
    };

    let (basic_id, basic_secret) = parse_basic_auth(&headers);
    let req_client_id = params.get("client_id").cloned().or(basic_id);
    let req_client_secret = params.get("client_secret").cloned().or(basic_secret);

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
            if let Some(cid) = req_client_id.as_deref() {
                if cid != code.client_id {
                    return (StatusCode::BAD_REQUEST, "client_id mismatch.").into_response();
                }
            }
            if let Some(ru) = params.get("redirect_uri") {
                if ru != &code.redirect_uri {
                    return (StatusCode::BAD_REQUEST, "redirect_uri mismatch.").into_response();
                }
            }
            if let Some(secret) = req_client_secret.as_deref() {
                if !verify_client_secret(oauth, &state.settings, &code.client_id, secret) {
                    return (StatusCode::UNAUTHORIZED, "Invalid client_secret.").into_response();
                }
            }
            if !OAuthState::verify_pkce_s256(verifier, &code.code_challenge) {
                return (StatusCode::BAD_REQUEST, "PKCE verification failed.").into_response();
            }
            let exp_dt = DateTime::from_timestamp(code.exp, 0).unwrap_or_else(Utc::now);
            match oauth.db.consume_jti("code", &code.jti, exp_dt).await {
                Ok(true) => {}
                Ok(false) => {
                    return (StatusCode::BAD_REQUEST, "Authorization code already used.")
                        .into_response();
                }
                Err(e) => {
                    tracing::error!(error = %e, "Failed to consume auth code JTI in PostgreSQL");
                    return (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "Failed to verify authorization code.",
                    )
                        .into_response();
                }
            }

            match oauth.issue_token_pair(code.user_id, &code.email, &code.client_id, &code.scope) {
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
            if let Some(secret) = req_client_secret.as_deref() {
                if !verify_client_secret(oauth, &state.settings, &claims.client_id, secret) {
                    return (StatusCode::UNAUTHORIZED, "Invalid client_secret.").into_response();
                }
            }
            match oauth.db.is_jti_present("revoked", &claims.jti).await {
                Ok(true) => {
                    return (StatusCode::BAD_REQUEST, "Refresh token revoked.").into_response();
                }
                Ok(false) => {}
                Err(e) => {
                    tracing::error!(error = %e, "Failed to check refresh token revocation");
                    return (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "Failed to verify refresh token.",
                    )
                        .into_response();
                }
            }
            let exp_dt = DateTime::from_timestamp(claims.exp, 0).unwrap_or_else(Utc::now);
            let _ = oauth.db.revoke_jti(&claims.jti, exp_dt).await;

            match oauth.issue_token_pair(
                claims.user_id,
                &claims.email,
                &claims.client_id,
                &claims.scope,
            ) {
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

const ASSIGNMENT_UPLOAD_PATH: &str = "/assignment-upload";
const UPLOAD_CSRF_COOKIE: &str = "stmik_upload_csrf";
const MAX_ASSIGNMENT_UPLOAD_BYTES: usize = 3 * 1024 * 1024;

#[derive(Deserialize)]
struct AssignmentUploadQuery {
    t: Option<String>,
}

fn verify_upload_portal_token(
    settings: &Settings,
    raw_token: &str,
) -> Option<(i64, String, i64, i64, i64)> {
    let secret = settings.effective_encryption_secret()?;
    let sb = SecretBox::new(secret).ok()?;
    let payload = sb.verify_upload_token(raw_token)?;
    let user_id = payload.get("user_id").and_then(Value::as_i64)?;
    let user_email = payload
        .get("user_email")
        .and_then(Value::as_str)
        .unwrap_or("owner@local.mcp")
        .to_owned();
    let tugas_id = payload.get("tugas_id").and_then(Value::as_i64)?;
    let kelas_id = payload.get("kelas_id").and_then(Value::as_i64)?;
    let sesi_id = payload.get("sesi_id").and_then(Value::as_i64)?;
    Some((user_id, user_email, tugas_id, kelas_id, sesi_id))
}

fn render_assignment_upload_html(
    token: &str,
    csrf_token: &str,
    tugas_id: Option<i64>,
    error_message: Option<&str>,
    success_message: Option<&str>,
) -> String {
    let alert_html = if let Some(err) = error_message {
        format!(
            r#"<div style="background:#fef2f2;border:1px solid #fecaca;color:#991b1b;padding:12px;border-radius:8px;margin-bottom:16px">{}</div>"#,
            html_escape(err)
        )
    } else if let Some(ok) = success_message {
        format!(
            r#"<div style="background:#f0fdf4;border:1px solid #bbf7d0;color:#166534;padding:12px;border-radius:8px;margin-bottom:16px">{}</div>"#,
            html_escape(ok)
        )
    } else {
        String::new()
    };

    let form_html = if success_message.is_none() && !token.is_empty() {
        let tugas_info = tugas_id
            .map(|id| {
                format!(
                    "<p style=\"color:#475569;font-size:14px\">ID Tugas: <strong>{id}</strong></p>"
                )
            })
            .unwrap_or_default();
        format!(
            r#"{tugas_info}
<form method="post" action="{ASSIGNMENT_UPLOAD_PATH}" enctype="multipart/form-data">
  <input type="hidden" name="t" value="{}" />
  <input type="hidden" name="csrf" value="{}" />
  <label style="display:block;border:2px dashed #cbd5e1;border-radius:10px;padding:24px;text-align:center;cursor:pointer;margin:12px 0">
    <input type="file" name="file_tugas" accept=".pdf,.doc,.docx,.xls,.xlsx,.ppt,.pptx" required />
    <div style="font-size:13px;color:#64748b;margin-top:8px">Maks 3 MB (.pdf, .doc, .docx, .xls, .xlsx, .ppt, .pptx)</div>
  </label>
  <button type="submit" style="width:100%;padding:12px;background:#0f172a;color:#fff;border:none;border-radius:8px;font-weight:600;cursor:pointer">Upload ke LMS</button>
</form>"#,
            html_escape(token),
            html_escape(csrf_token),
        )
    } else {
        String::new()
    };

    format!(
        r#"<!DOCTYPE html>
<html lang="id"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Upload Tugas STMIK-MI</title></head>
<body style="font-family:system-ui,sans-serif;max-width:480px;margin:48px auto;padding:20px">
<h2>Upload Tugas LMS STMIK-MI</h2>
{alert_html}
{form_html}
</body></html>"#
    )
}

async fn handle_assignment_upload_get(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<AssignmentUploadQuery>,
) -> Response {
    let raw_token = q.t.as_deref().unwrap_or_default().trim();
    let Some((_, _, tugas_id, _, _)) = verify_upload_portal_token(&state.settings, raw_token)
    else {
        let html = render_assignment_upload_html(
            "",
            "",
            None,
            Some(
                "Tautan upload tidak valid atau sudah kedaluwarsa. Minta AI agent membuat tautan baru.",
            ),
            None,
        );
        return (
            StatusCode::BAD_REQUEST,
            [(header::CACHE_CONTROL, "no-store, no-cache, must-revalidate")],
            Html(html),
        )
            .into_response();
    };
    let csrf = Uuid::new_v4().simple().to_string();
    let is_https = resolve_origin(&state.settings, &headers).starts_with("https://");
    let secure_flag = if is_https { "; Secure" } else { "" };
    let cookie = format!(
        "{UPLOAD_CSRF_COOKIE}={csrf}; Path={ASSIGNMENT_UPLOAD_PATH}; HttpOnly; SameSite=Lax; Max-Age=900{secure_flag}"
    );
    let html = render_assignment_upload_html(raw_token, &csrf, Some(tugas_id), None, None);
    (
        StatusCode::OK,
        [
            (
                header::CACHE_CONTROL,
                "no-store, no-cache, must-revalidate".to_owned(),
            ),
            (header::X_FRAME_OPTIONS, "DENY".to_owned()),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff".to_owned()),
            (header::SET_COOKIE, cookie),
        ],
        Html(html),
    )
        .into_response()
}

async fn handle_assignment_upload_post(
    State(state): State<AppState>,
    headers: HeaderMap,
    mut multipart: Multipart,
) -> Response {
    let mut raw_token = String::new();
    let mut csrf_form = String::new();
    let mut file_name = String::new();
    let mut file_bytes: Vec<u8> = Vec::new();

    while let Ok(Some(field)) = multipart.next_field().await {
        let name = field.name().unwrap_or_default().to_owned();
        match name.as_str() {
            "t" => raw_token = field.text().await.unwrap_or_default().trim().to_owned(),
            "csrf" => csrf_form = field.text().await.unwrap_or_default().trim().to_owned(),
            "file_tugas" => {
                file_name = field.file_name().unwrap_or("tugas.pdf").to_owned();
                match field.bytes().await {
                    Ok(b) if b.len() <= MAX_ASSIGNMENT_UPLOAD_BYTES => file_bytes = b.to_vec(),
                    Ok(_) => {
                        let html = render_assignment_upload_html(
                            &raw_token,
                            &csrf_form,
                            None,
                            Some("Ukuran file melebihi batas maksimum 3 MB."),
                            None,
                        );
                        return (StatusCode::BAD_REQUEST, Html(html)).into_response();
                    }
                    Err(e) => {
                        let html = render_assignment_upload_html(
                            &raw_token,
                            &csrf_form,
                            None,
                            Some(&format!("Gagal membaca file upload: {e}")),
                            None,
                        );
                        return (StatusCode::BAD_REQUEST, Html(html)).into_response();
                    }
                }
            }
            _ => {}
        }
    }

    let Some((user_id, user_email, tugas_id, kelas_id, sesi_id)) =
        verify_upload_portal_token(&state.settings, &raw_token)
    else {
        let html = render_assignment_upload_html(
            "",
            "",
            None,
            Some(
                "Tautan upload tidak valid atau sudah kedaluwarsa. Minta AI agent membuat tautan baru.",
            ),
            None,
        );
        return (StatusCode::BAD_REQUEST, Html(html)).into_response();
    };

    let cookie_csrf = extract_cookie(&headers, UPLOAD_CSRF_COOKIE);
    let csrf_ok = !csrf_form.is_empty()
        && cookie_csrf.as_deref().is_some_and(|c| {
            c.len() == csrf_form.len() && c.as_bytes().ct_eq(csrf_form.as_bytes()).unwrap_u8() == 1
        });
    if !csrf_ok {
        let new_csrf = Uuid::new_v4().simple().to_string();
        let html = render_assignment_upload_html(
            &raw_token,
            &new_csrf,
            Some(tugas_id),
            Some("Sesi formulir tidak valid. Silakan muat ulang halaman."),
            None,
        );
        return (StatusCode::FORBIDDEN, Html(html)).into_response();
    }

    if file_bytes.is_empty() {
        let html = render_assignment_upload_html(
            &raw_token,
            &csrf_form,
            Some(tugas_id),
            Some("Pilih file tugas terlebih dahulu."),
            None,
        );
        return (StatusCode::BAD_REQUEST, Html(html)).into_response();
    }

    let Ok(tk) = state
        .manager
        .get_or_create_toolkit(user_id, &user_email)
        .await
    else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            "Failed to initialize toolkit.",
        )
            .into_response();
    };
    match tk
        .submit_assignment_bytes(tugas_id, kelas_id, sesi_id, &file_bytes, &file_name)
        .await
    {
        Ok(_) => {
            let html = render_assignment_upload_html(
                "",
                "",
                Some(tugas_id),
                None,
                Some("Tugas berhasil diunggah ke LMS STMIK-MI! Anda dapat menutup halaman ini."),
            );
            (StatusCode::OK, Html(html)).into_response()
        }
        Err(e) => {
            let html = render_assignment_upload_html(
                &raw_token,
                &csrf_form,
                Some(tugas_id),
                Some(&format!("Upload ke LMS gagal: {e}")),
                None,
            );
            (StatusCode::BAD_REQUEST, Html(html)).into_response()
        }
    }
}

async fn handle_api_assignment_upload(
    State(state): State<AppState>,
    mut multipart: Multipart,
) -> Response {
    let mut tugas_id: Option<i64> = None;
    let mut kelas_id: Option<i64> = None;
    let mut sesi_id: Option<i64> = None;
    let mut file_name = String::new();
    let mut file_bytes: Vec<u8> = Vec::new();

    while let Ok(Some(field)) = multipart.next_field().await {
        let name = field.name().unwrap_or_default().to_owned();
        match name.as_str() {
            "tugas_id" => tugas_id = field.text().await.ok().and_then(|s| s.trim().parse().ok()),
            "kelas_id" => kelas_id = field.text().await.ok().and_then(|s| s.trim().parse().ok()),
            "sesi_id" => sesi_id = field.text().await.ok().and_then(|s| s.trim().parse().ok()),
            "file_tugas" => {
                file_name = field.file_name().unwrap_or("tugas.pdf").to_owned();
                match field.bytes().await {
                    Ok(b) if b.len() <= MAX_ASSIGNMENT_UPLOAD_BYTES => file_bytes = b.to_vec(),
                    Ok(_) => {
                        return (
                            StatusCode::BAD_REQUEST,
                            Json(serde_json::json!({"error": "File exceeds 3 MB limit."})),
                        )
                            .into_response();
                    }
                    Err(e) => {
                        return (
                            StatusCode::BAD_REQUEST,
                            Json(serde_json::json!({"error": format!("Failed to read file: {e}")})),
                        )
                            .into_response();
                    }
                }
            }
            _ => {}
        }
    }

    let (Some(tid), Some(kid), Some(sid)) = (tugas_id, kelas_id, sesi_id) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "tugas_id, kelas_id, and sesi_id are required."})),
        )
            .into_response();
    };
    if file_bytes.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "file_tugas is required."})),
        )
            .into_response();
    }

    let tk = match CURRENT_USER.try_with(|(uid, email)| (*uid, email.clone())) {
        Ok((uid, email)) => state.manager.get_or_create_toolkit(uid, &email).await,
        Err(_) => state.manager.get_local_owner_toolkit().await,
    };
    let Ok(tk) = tk else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": "Failed to resolve user toolkit."})),
        )
            .into_response();
    };
    match tk
        .submit_assignment_bytes(tid, kid, sid, &file_bytes, &file_name)
        .await
    {
        Ok(res) => (StatusCode::OK, Json(res)).into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": e.to_string()})),
        )
            .into_response(),
    }
}

fn redirect_with_code(redirect_uri: &str, code: &str, state: Option<&str>) -> Response {
    let sep = if redirect_uri.contains('?') { '&' } else { '?' };
    let mut url = format!("{redirect_uri}{sep}code={}", urlencoding::encode(code));
    if let Some(st) = state {
        url.push_str(&format!("&state={}", urlencoding::encode(st)));
    }
    Redirect::to(&url).into_response()
}

fn redirect_with_error(
    redirect_uri: &str,
    error: &str,
    description: Option<&str>,
    state: Option<&str>,
) -> Response {
    let sep = if redirect_uri.contains('?') { '&' } else { '?' };
    let mut url = format!("{redirect_uri}{sep}error={}", urlencoding::encode(error));
    if let Some(desc) = description.filter(|d| !d.is_empty()) {
        url.push_str(&format!("&error_description={}", urlencoding::encode(desc)));
    }
    if let Some(st) = state {
        url.push_str(&format!("&state={}", urlencoding::encode(st)));
    }
    Redirect::to(&url).into_response()
}

fn html_escape(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#x27;")
}

fn extract_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    let cookie_hdr = headers.get(header::COOKIE)?.to_str().ok()?;
    for part in cookie_hdr.split(';') {
        if let Some((k, v)) = part.trim().split_once('=') {
            if k.trim() == name {
                return Some(v.trim().to_owned());
            }
        }
    }
    None
}

fn parse_basic_auth(headers: &HeaderMap) -> (Option<String>, Option<String>) {
    let Some(raw) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    else {
        return (None, None);
    };
    let Some(b64) = raw
        .strip_prefix("Basic ")
        .or_else(|| raw.strip_prefix("basic "))
    else {
        return (None, None);
    };
    let Ok(decoded) = BASE64_STANDARD.decode(b64.trim()) else {
        return (None, None);
    };
    let Ok(text) = String::from_utf8(decoded) else {
        return (None, None);
    };
    let Some((id, secret)) = text.split_once(':') else {
        return (None, None);
    };
    (Some(id.to_owned()), Some(secret.to_owned()))
}

fn verify_client_secret(
    oauth: &OAuthState,
    settings: &Settings,
    client_id: &str,
    provided_secret: &str,
) -> bool {
    if let (Some(static_id), Some(static_secret)) = (
        settings.mcp_oauth_client_id.as_deref(),
        settings.mcp_oauth_client_secret.as_deref(),
    ) {
        if client_id == static_id {
            return provided_secret.len() == static_secret.len()
                && provided_secret
                    .as_bytes()
                    .ct_eq(static_secret.as_bytes())
                    .unwrap_u8()
                    == 1;
        }
    }
    if client_id.starts_with("dcr_") {
        if let Ok(expected) = oauth.derive_client_secret(client_id) {
            return provided_secret.len() == expected.len()
                && provided_secret
                    .as_bytes()
                    .ct_eq(expected.as_bytes())
                    .unwrap_u8()
                    == 1;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oauth_redirect_uses_303_see_other_not_307() {
        let resp = redirect_with_code(
            "https://claude.ai/api/mcp/auth_callback",
            "abc123",
            Some("st_1"),
        );
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        let loc = resp
            .headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        assert_eq!(
            loc,
            "https://claude.ai/api/mcp/auth_callback?code=abc123&state=st_1"
        );
    }

    #[test]
    fn parse_basic_auth_extracts_credentials() {
        let mut headers = HeaderMap::new();
        let encoded = BASE64_STANDARD.encode("dcr_123:my_secret");
        headers.insert(
            header::AUTHORIZATION,
            format!("Basic {encoded}").parse().expect("valid header"),
        );
        let (id, sec) = parse_basic_auth(&headers);
        assert_eq!(id.as_deref(), Some("dcr_123"));
        assert_eq!(sec.as_deref(), Some("my_secret"));
    }

    #[test]
    fn upload_portal_token_roundtrip() {
        let mut settings = Settings::from_env().expect("settings");
        settings.credential_encryption_key =
            Some("test-encryption-secret-at-least-32-chars".to_owned());
        let sb = SecretBox::new(
            settings
                .effective_encryption_secret()
                .expect("secret present"),
        )
        .expect("secretbox");
        let tok = sb
            .sign_upload_token(
                &serde_json::json!({
                    "user_id": 7,
                    "user_email": "mhs@stmik-mi.ac.id",
                    "tugas_id": 101,
                    "kelas_id": 202,
                    "sesi_id": 303,
                }),
                900,
            )
            .expect("sign");
        let (uid, email, tid, kid, sid) =
            verify_upload_portal_token(&settings, &tok).expect("verify");
        assert_eq!(
            (uid, email.as_str(), tid, kid, sid),
            (7, "mhs@stmik-mi.ac.id", 101, 202, 303)
        );
    }
}
