use bytes::Bytes;
use config::{is_allowed_stmik_url, sanitize_upload_filename};
use domain::{AppError, CredentialProvider, PortalSessionStore, Result};
use reqwest::{
    Client, Method, Response, StatusCode,
    header::{
        ACCEPT, CONTENT_DISPOSITION, CONTENT_TYPE, COOKIE, HeaderMap, HeaderName, HeaderValue,
    },
};
use scraper::{Html, Selector};
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Mutex, RwLock};
use url::Url;

const MAX_RATE_LIMIT_RETRIES: usize = 3;

#[derive(Debug, Clone)]
pub struct UploadPart {
    pub field_name: String,
    pub filename: String,
    pub mime_type: String,
    pub bytes: Bytes,
}

#[derive(Debug, Clone)]
pub enum RequestBody {
    Empty,
    Json(Value),
    Form(Vec<(String, String)>),
    Multipart {
        fields: Vec<(String, String)>,
        files: Vec<UploadPart>,
    },
}

pub struct InertiaClient {
    http: Client,
    base_url: String,
    origin_key: Option<String>,
    service_label: String,
    allowed_domains: Vec<String>,
    store: Arc<dyn PortalSessionStore>,
    credentials: Option<Arc<dyn CredentialProvider>>,
    cookies: RwLock<BTreeMap<String, String>>,
    inertia_version: RwLock<Option<String>>,
    reauth_lock: Mutex<()>,
}

impl InertiaClient {
    pub fn new(
        base_url: String,
        origin_key: Option<String>,
        service_label: impl Into<String>,
        allowed_domains: Vec<String>,
        timeout_seconds: u64,
        store: Arc<dyn PortalSessionStore>,
        credentials: Option<Arc<dyn CredentialProvider>>,
    ) -> Result<Self> {
        let http = Client::builder()
            .timeout(Duration::from_secs(timeout_seconds.max(5)))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| AppError::Internal(format!("Failed to build HTTP client: {e}")))?;

        Ok(Self {
            http,
            base_url: base_url.trim_end_matches('/').to_owned(),
            origin_key,
            service_label: service_label.into(),
            allowed_domains,
            store,
            credentials,
            cookies: RwLock::new(BTreeMap::new()),
            inertia_version: RwLock::new(None),
            reauth_lock: Mutex::new(()),
        })
    }

    #[must_use]
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    #[must_use]
    pub fn origin_key(&self) -> Option<&str> {
        self.origin_key.as_deref()
    }

    pub async fn reload_session(&self) -> Result<()> {
        let session = self.store.load().await?;
        let (cookies, version) = session.get_origin(self.origin_key.as_deref());
        *self.cookies.write().await = cookies;
        *self.inertia_version.write().await = version;
        Ok(())
    }

    pub async fn has_session_or_credentials(&self) -> bool {
        if !self.cookies.read().await.is_empty() {
            return true;
        }
        if let Ok(session) = self.store.load().await {
            let (cookies, _) = session.get_origin(self.origin_key.as_deref());
            if !cookies.is_empty() {
                return true;
            }
        }
        if let Some(creds) = &self.credentials {
            return creds.has_credentials().await.unwrap_or(false);
        }
        false
    }

    pub async fn login_with_credentials(&self, email: &str, password: &str) -> Result<Value> {
        let _guard = self.reauth_lock.lock().await;
        self.login_unlocked(email, password).await
    }

    pub async fn logout(&self) -> Result<Value> {
        let _ = self.post_inertia("/logout", RequestBody::Empty).await;
        self.cookies.write().await.clear();
        *self.inertia_version.write().await = None;
        self.store
            .update_origin(self.origin_key.as_deref(), BTreeMap::new(), None)
            .await?;
        Ok(serde_json::json!({
            "logged_out": true,
            "service": self.service_label,
        }))
    }

    pub async fn get_inertia(&self, path: &str, query: &[(&str, String)]) -> Result<Value> {
        self.with_reauth(|| async {
            let mut resp = self
                .send_same_origin(Method::GET, path, query, RequestBody::Empty, true)
                .await?;
            if resp.status() == StatusCode::CONFLICT {
                let loc = resp
                    .headers()
                    .get("x-inertia-location")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned)
                    .unwrap_or_else(|| path.to_owned());
                // Fetch plain HTML page to refresh X-Inertia-Version cleanly
                let refresh_resp = self
                    .send_same_origin(Method::GET, &loc, query, RequestBody::Empty, false)
                    .await?;
                if refresh_resp.status().is_success() {
                    return self.parse_inertia_response(refresh_resp).await;
                }
                resp = refresh_resp;
            }
            self.parse_inertia_response(resp).await
        })
        .await
    }

    pub async fn get_json(&self, path: &str, query: &[(&str, String)]) -> Result<Value> {
        self.with_reauth(|| async {
            let resp = self
                .send_same_origin(Method::GET, path, query, RequestBody::Empty, false)
                .await?;
            let status = resp.status();
            if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
                return Err(AppError::SessionExpired(format!(
                    "{} session expired (HTTP {status}).",
                    self.service_label
                )));
            }
            if !status.is_success() {
                return Err(AppError::Http {
                    status: status.as_u16(),
                    message: format!(
                        "{} GET {path} failed with HTTP {status}",
                        self.service_label
                    ),
                });
            }
            resp.json::<Value>()
                .await
                .map_err(|e| AppError::Lms(format!("Invalid JSON response from {path}: {e}")))
        })
        .await
    }

    pub async fn post_inertia(&self, path: &str, body: RequestBody) -> Result<Value> {
        self.request_inertia(Method::POST, path, body, false).await
    }

    pub async fn post_inertia_with_props(&self, path: &str, body: RequestBody) -> Result<Value> {
        self.request_inertia(Method::POST, path, body, true).await
    }

    pub async fn patch_inertia(&self, path: &str, body: RequestBody) -> Result<Value> {
        self.request_inertia(Method::PATCH, path, body, false).await
    }

    pub async fn delete_inertia(&self, path: &str) -> Result<Value> {
        self.request_inertia(Method::DELETE, path, RequestBody::Empty, false)
            .await
    }

    pub async fn request_inertia(
        &self,
        method: Method,
        path: &str,
        body: RequestBody,
        include_props: bool,
    ) -> Result<Value> {
        self.with_reauth(|| {
            let method = method.clone();
            let body = body.clone();
            async move {
                let resp = self
                    .send_with_rate_limit_retry(method, path, &[], body, true)
                    .await?;
                let status = resp.status();
                if status == StatusCode::NO_CONTENT {
                    return Ok(serde_json::json!({"ok": true}));
                }
                if status == StatusCode::CONFLICT {
                    let loc = resp
                        .headers()
                        .get("x-inertia-location")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned)
                        .unwrap_or_else(|| path.to_owned());
                    let page = self
                        .send_same_origin(Method::GET, &loc, &[], RequestBody::Empty, false)
                        .await?;
                    let parsed = self.parse_inertia_response(page).await?;
                    return self.format_mutation_result(parsed, include_props);
                }
                let parsed = self.parse_inertia_response(resp).await?;
                self.format_mutation_result(parsed, include_props)
            }
        })
        .await
    }

    pub async fn fetch_download_bytes(
        &self,
        url_or_path: &str,
        max_bytes: usize,
        target_filename: Option<&str>,
    ) -> Result<(Vec<u8>, String, String)> {
        self.with_reauth(|| async {
            let resp = self
                .send_download_request(Method::GET, url_or_path, RequestBody::Empty)
                .await?;
            self.extract_download_response(resp, url_or_path, max_bytes, target_filename)
                .await
        })
        .await
    }

    pub async fn post_download_bytes(
        &self,
        path: &str,
        body: Value,
        max_bytes: usize,
        target_filename: Option<&str>,
        fallback_filename: &str,
    ) -> Result<(Vec<u8>, String, String)> {
        self.with_reauth(|| {
            let body = body.clone();
            async move {
                let resp = self
                    .send_download_request(Method::POST, path, RequestBody::Json(body))
                    .await?;
                self.extract_download_response(resp, fallback_filename, max_bytes, target_filename)
                    .await
            }
        })
        .await
    }

    async fn login_unlocked(&self, email: &str, password: &str) -> Result<Value> {
        let cleaned_email = email.trim();
        if cleaned_email.is_empty() || password.is_empty() {
            return Err(AppError::Auth(
                "Email and password are required.".to_owned(),
            ));
        }

        let _ = self
            .send_same_origin(
                Method::GET,
                "/sanctum/csrf-cookie",
                &[],
                RequestBody::Empty,
                false,
            )
            .await?;

        let login_page_resp = self
            .send_same_origin(Method::GET, "/login", &[], RequestBody::Empty, false)
            .await?;
        let _ = self.parse_inertia_response(login_page_resp).await;

        let mut resp = self
            .send_same_origin(
                Method::POST,
                "/login",
                &[],
                RequestBody::Json(serde_json::json!({
                    "email": cleaned_email,
                    "password": password,
                    "remember": true,
                })),
                true,
            )
            .await?;

        for _ in 0..5 {
            if resp.status().is_redirection() {
                let loc = resp
                    .headers()
                    .get(http::header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("/gate")
                    .to_owned();
                resp = self
                    .send_same_origin(Method::GET, &loc, &[], RequestBody::Empty, true)
                    .await?;
                continue;
            }
            if resp.status() == StatusCode::CONFLICT {
                let loc = resp
                    .headers()
                    .get("x-inertia-location")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("/gate")
                    .to_owned();
                resp = self
                    .send_same_origin(Method::GET, &loc, &[], RequestBody::Empty, false)
                    .await?;
                continue;
            }
            break;
        }

        let page = self.parse_inertia_response(resp).await?;

        let props = page.get("props").and_then(Value::as_object);
        let user = props
            .and_then(|p| p.get("auth"))
            .and_then(|a| a.get("user"))
            .and_then(Value::as_object);

        let Some(user_obj) = user else {
            let err_msg = props
                .and_then(|p| p.get("errors"))
                .map(flatten_validation_errors)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| format!("{} credential login failed.", self.service_label));
            return Err(AppError::Auth(err_msg));
        };

        self.persist_origin().await?;
        Ok(serde_json::json!({
            "authenticated": true,
            "service": self.service_label,
            "user": user_obj,
        }))
    }

    async fn with_reauth<F, Fut, T>(&self, mut op: F) -> Result<T>
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = Result<T>>,
    {
        if self.cookies.read().await.is_empty() {
            let _ = self.reload_session().await;
        }

        match op().await {
            Err(AppError::SessionExpired(msg)) => {
                let Some(creds) = &self.credentials else {
                    return Err(AppError::SessionExpired(msg));
                };
                let (email, password) = creds.get_credentials().await?;
                let (Some(email), Some(password)) = (email, password) else {
                    return Err(AppError::SessionExpired(msg));
                };
                {
                    let _guard = self.reauth_lock.lock().await;
                    self.login_unlocked(&email, &password).await?;
                }
                op().await
            }
            other => other,
        }
    }

    async fn send_with_rate_limit_retry(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, String)],
        body: RequestBody,
        inertia: bool,
    ) -> Result<Response> {
        for attempt in 0..=MAX_RATE_LIMIT_RETRIES {
            let resp = self
                .send_same_origin(method.clone(), path, query, body.clone(), inertia)
                .await?;
            if resp.status() != StatusCode::TOO_MANY_REQUESTS || attempt == MAX_RATE_LIMIT_RETRIES {
                return Ok(resp);
            }
            let wait_secs = resp
                .headers()
                .get("retry-after")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(1 << attempt)
                .min(10);
            tokio::time::sleep(Duration::from_secs(wait_secs)).await;
        }
        Err(AppError::Http {
            status: 429,
            message: "Rate limited by portal.".to_owned(),
        })
    }

    async fn send_same_origin(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, String)],
        body: RequestBody,
        inertia: bool,
    ) -> Result<Response> {
        let target_url = self.resolve_same_origin_url(path)?;
        let mut headers = HeaderMap::new();
        if inertia {
            headers.insert(
                HeaderName::from_static("x-inertia"),
                HeaderValue::from_static("true"),
            );
            headers.insert(
                HeaderName::from_static("x-requested-with"),
                HeaderValue::from_static("XMLHttpRequest"),
            );
            headers.insert(
                ACCEPT,
                HeaderValue::from_static("text/html, application/xhtml+xml, application/json"),
            );
            if let Some(version) = self.inertia_version.read().await.as_deref() {
                if let Ok(val) = HeaderValue::from_str(version) {
                    headers.insert(HeaderName::from_static("x-inertia-version"), val);
                }
            }
        } else {
            headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
        }

        let cookies_snapshot = self.cookies.read().await.clone();
        if !cookies_snapshot.is_empty() {
            let cookie_header = cookies_snapshot
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join("; ");
            if let Ok(val) = HeaderValue::from_str(&cookie_header) {
                headers.insert(COOKIE, val);
            }
            if let Some(xsrf) = cookies_snapshot.get("XSRF-TOKEN") {
                if let Ok(decoded) = urlencoding::decode(xsrf) {
                    if let Ok(val) = HeaderValue::from_str(&decoded) {
                        headers.insert(HeaderName::from_static("x-xsrf-token"), val);
                    }
                }
            }
        }

        let mut req = self.http.request(method, target_url).headers(headers);
        if !query.is_empty() {
            req = req.query(query);
        }
        req = match body {
            RequestBody::Empty => req,
            RequestBody::Json(val) => req.json(&val),
            RequestBody::Form(pairs) => req.form(&pairs),
            RequestBody::Multipart { fields, files } => {
                let mut form = reqwest::multipart::Form::new();
                for (k, v) in fields {
                    form = form.text(k, v);
                }
                for part in files {
                    let p = reqwest::multipart::Part::bytes(part.bytes.to_vec())
                        .file_name(part.filename)
                        .mime_str(&part.mime_type)
                        .map_err(|e| AppError::Validation(format!("Invalid MIME type: {e}")))?;
                    form = form.part(part.field_name, p);
                }
                req.multipart(form)
            }
        };

        let resp = req.send().await.map_err(|e| AppError::Http {
            status: 502,
            message: format!("{} request failed: {e}", self.service_label),
        })?;

        self.merge_response_cookies(resp.headers()).await;
        Ok(resp)
    }

    async fn send_download_request(
        &self,
        method: Method,
        url_or_path: &str,
        body: RequestBody,
    ) -> Result<Response> {
        let url = if url_or_path.starts_with("http://") || url_or_path.starts_with("https://") {
            if !is_allowed_stmik_url(url_or_path, &self.allowed_domains) {
                return Err(AppError::Validation(format!(
                    "Download URL '{url_or_path}' is outside allowed STMIK-MI domains."
                )));
            }
            url_or_path.to_owned()
        } else {
            self.resolve_same_origin_url(url_or_path)?
        };

        let resp = self
            .send_same_origin(method, &url, &[], body, false)
            .await?;
        if resp.status() == StatusCode::UNAUTHORIZED || resp.status() == StatusCode::FORBIDDEN {
            return Err(AppError::SessionExpired(format!(
                "{} session expired while downloading.",
                self.service_label
            )));
        }
        if resp.status().is_redirection() {
            let loc = resp
                .headers()
                .get(http::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default();
            if is_login_url(loc) {
                return Err(AppError::SessionExpired(format!(
                    "{} redirected download to login.",
                    self.service_label
                )));
            }
        }
        if !resp.status().is_success() {
            return Err(AppError::Http {
                status: resp.status().as_u16(),
                message: format!("Download failed with HTTP {}", resp.status()),
            });
        }
        Ok(resp)
    }

    async fn extract_download_response(
        &self,
        resp: Response,
        fallback_url: &str,
        max_bytes: usize,
        target_filename: Option<&str>,
    ) -> Result<(Vec<u8>, String, String)> {
        let mime = resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.split(';').next().unwrap_or(s).trim().to_owned())
            .unwrap_or_else(|| "application/octet-stream".to_owned());

        let header_name = resp
            .headers()
            .get(CONTENT_DISPOSITION)
            .and_then(|v| v.to_str().ok())
            .and_then(parse_content_disposition_filename);

        let url_name = Url::parse(fallback_url)
            .ok()
            .and_then(|u| {
                u.path_segments()
                    .and_then(|mut segs| segs.next_back().map(str::to_owned))
            })
            .filter(|s| !s.is_empty());

        let chosen = target_filename
            .map(sanitize_upload_filename)
            .or_else(|| header_name.map(|n| sanitize_upload_filename(&n)))
            .or_else(|| url_name.map(|n| sanitize_upload_filename(&n)))
            .unwrap_or_else(|| "download.bin".to_owned());

        let bytes = resp.bytes().await.map_err(|e| AppError::Http {
            status: 502,
            message: format!("Failed to read download stream: {e}"),
        })?;

        if bytes.len() > max_bytes {
            return Err(AppError::Validation(format!(
                "Downloaded file exceeds max allowed size ({} > {max_bytes} bytes).",
                bytes.len()
            )));
        }

        Ok((bytes.to_vec(), chosen, mime))
    }

    async fn parse_inertia_response(&self, resp: Response) -> Result<Value> {
        let status = resp.status();
        let url_str = resp.url().to_string();
        if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
            return Err(AppError::SessionExpired(format!(
                "{} session expired (HTTP {status}).",
                self.service_label
            )));
        }
        if status.is_redirection() {
            let loc = resp
                .headers()
                .get(http::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default();
            if is_login_url(loc) {
                return Err(AppError::SessionExpired(format!(
                    "{} session expired (redirected to login).",
                    self.service_label
                )));
            }
        }

        let content_type = resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_lowercase();

        let body = resp.text().await.map_err(|e| AppError::Http {
            status: 502,
            message: format!("Failed to read {} response body: {e}", self.service_label),
        })?;

        if status.as_u16() >= 400 && status != StatusCode::UNPROCESSABLE_ENTITY {
            return Err(AppError::Http {
                status: status.as_u16(),
                message: format!("{} HTTP {status} on {url_str}", self.service_label),
            });
        }

        let page: Value = if content_type.contains("application/json")
            || body.trim_start().starts_with('{')
        {
            serde_json::from_str(&body)
                .map_err(|e| AppError::Lms(format!("Invalid Inertia JSON from {url_str}: {e}")))?
        } else {
            extract_inertia_from_html(&body).ok_or_else(|| {
                if is_login_url(&url_str) || body.contains("/login") {
                    AppError::SessionExpired(format!(
                        "{} session expired (HTML login page).",
                        self.service_label
                    ))
                } else {
                    AppError::Lms(format!("Missing Inertia data-page in HTML from {url_str}"))
                }
            })?
        };

        if let Some(version) = page.get("version").and_then(Value::as_str) {
            *self.inertia_version.write().await = Some(version.to_owned());
        }

        if let Some(page_url) = page.get("url").and_then(Value::as_str) {
            if is_login_url(page_url) && !url_str.ends_with("/login") {
                return Err(AppError::SessionExpired(format!(
                    "{} session expired (page url {page_url}).",
                    self.service_label
                )));
            }
        }

        Ok(page)
    }

    fn format_mutation_result(&self, page: Value, include_props: bool) -> Result<Value> {
        let props = page.get("props").and_then(Value::as_object);
        if let Some(errors) = props.and_then(|p| p.get("errors")) {
            let msg = flatten_validation_errors(errors);
            if !msg.is_empty() {
                return Err(AppError::Validation(msg));
            }
        }
        let mut out = serde_json::json!({
            "ok": true,
            "component": page.get("component"),
            "url": page.get("url"),
            "flash": props.and_then(|p| p.get("flash")).cloned().unwrap_or(Value::Null),
        });
        if include_props {
            if let Some(obj) = out.as_object_mut() {
                obj.insert(
                    "props".to_owned(),
                    page.get("props").cloned().unwrap_or(Value::Null),
                );
            }
        }
        Ok(out)
    }

    async fn merge_response_cookies(&self, headers: &HeaderMap) {
        let mut updated = false;
        {
            let mut guard = self.cookies.write().await;
            for val in headers.get_all(http::header::SET_COOKIE) {
                if let Ok(raw) = val.to_str() {
                    if let Some((nv, _)) = raw.split_once(';').or(Some((raw, ""))) {
                        if let Some((name, value)) = nv.split_once('=') {
                            let name = name.trim();
                            let value = value.trim();
                            if !name.is_empty() {
                                guard.insert(name.to_owned(), value.to_owned());
                                updated = true;
                            }
                        }
                    }
                }
            }
        }
        if updated {
            let _ = self.persist_origin().await;
        }
    }

    async fn persist_origin(&self) -> Result<()> {
        let cookies = self.cookies.read().await.clone();
        let version = self.inertia_version.read().await.clone();
        self.store
            .update_origin(self.origin_key.as_deref(), cookies, version)
            .await?;
        Ok(())
    }

    fn resolve_same_origin_url(&self, path_or_url: &str) -> Result<String> {
        if path_or_url.starts_with("http://") || path_or_url.starts_with("https://") {
            let target = Url::parse(path_or_url)
                .map_err(|e| AppError::Validation(format!("Invalid URL '{path_or_url}': {e}")))?;
            let base = Url::parse(&self.base_url)
                .map_err(|e| AppError::Config(format!("Invalid base URL: {e}")))?;
            if target.host_str() != base.host_str() {
                return Err(AppError::Validation(format!(
                    "Cross-origin request blocked: '{path_or_url}' != '{}'",
                    self.base_url
                )));
            }
            return Ok(path_or_url.to_owned());
        }
        let clean = if path_or_url.starts_with('/') {
            path_or_url.to_owned()
        } else {
            format!("/{path_or_url}")
        };
        Ok(format!("{}{clean}", self.base_url))
    }
}

pub fn validate_safe_segment(raw: &str, label: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains("..")
        || trimmed.contains('?')
        || trimmed.contains('#')
    {
        return Err(AppError::Validation(format!("Invalid {label}: '{raw}'")));
    }
    Ok(trimmed.to_owned())
}

pub fn flatten_validation_errors(errors: &Value) -> String {
    let Some(obj) = errors.as_object() else {
        return String::new();
    };
    obj.iter()
        .filter_map(|(k, v)| match v {
            Value::String(s) if !s.trim().is_empty() => Some(format!("{k}: {s}")),
            Value::Array(arr) => {
                let joined: Vec<_> = arr.iter().filter_map(Value::as_str).collect();
                if joined.is_empty() {
                    None
                } else {
                    Some(format!("{k}: {}", joined.join(", ")))
                }
            }
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("; ")
}

fn is_login_url(url_str: &str) -> bool {
    let path = Url::parse(url_str)
        .map(|u| u.path().to_owned())
        .unwrap_or_else(|_| url_str.to_owned());
    path == "/login" || path.starts_with("/login?") || path.starts_with("/auth/")
}

fn extract_inertia_from_html(body: &str) -> Option<Value> {
    let doc = Html::parse_document(body);
    let sel = Selector::parse("#app").ok()?;
    let el = doc.select(&sel).next()?;
    let raw = el.value().attr("data-page")?;
    serde_json::from_str(raw).ok()
}

fn parse_content_disposition_filename(header: &str) -> Option<String> {
    for part in header.split(';') {
        let trimmed = part.trim();
        if let Some(rest) = trimmed.strip_prefix("filename=") {
            return Some(rest.trim_matches('"').to_owned());
        }
    }
    None
}
