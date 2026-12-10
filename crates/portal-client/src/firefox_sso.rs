use async_trait::async_trait;
use config::extract_hostname;
use domain::{AppError, BrowserSsoLauncher, PortalSessionStore, Result};
use fantoccini::ClientBuilder;
use serde_json::Value;
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

pub struct FantocciniFirefoxLauncher;

#[async_trait]
impl BrowserSsoLauncher for FantocciniFirefoxLauncher {
    async fn login_via_firefox(
        &self,
        lms_base_url: &str,
        siakad_base_url: &str,
        service: &str,
        auto_google: bool,
        timeout_seconds: u64,
        store: &dyn PortalSessionStore,
    ) -> Result<Value> {
        let webdriver_url =
            std::env::var("WEBDRIVER_URL").unwrap_or_else(|_| "http://127.0.0.1:4444".to_owned());

        let client = ClientBuilder::native()
            .connect(&webdriver_url)
            .await
            .map_err(|e| {
                AppError::Auth(format!(
                    "Failed to connect to Mozilla Firefox WebDriver at {webdriver_url} (start geckodriver first): {e}"
                ))
            })?;

        let siakad_host = extract_hostname(siakad_base_url);
        let mut targets: Vec<(&str, &str, Option<&str>, &str)> = Vec::new();
        match service {
            "lms" => targets.push(("lms", lms_base_url, None, "lms_mi_session")),
            "siakad" => targets.push((
                "siakad",
                siakad_base_url,
                Some(&siakad_host),
                "siakad_session",
            )),
            "both" => {
                targets.push(("lms", lms_base_url, None, "lms_mi_session"));
                targets.push((
                    "siakad",
                    siakad_base_url,
                    Some(&siakad_host),
                    "siakad_session",
                ));
            }
            other => {
                let _ = client.close().await;
                return Err(AppError::Validation(format!(
                    "Unsupported Firefox auth service '{other}'. Expected lms, siakad, or both."
                )));
            }
        }

        let deadline = Instant::now() + Duration::from_secs(timeout_seconds);
        let mut results = serde_json::Map::new();

        for (key, base_url, origin_key, cookie_name) in targets {
            let start_url = if auto_google {
                format!("{}/auth/redirect", base_url.trim_end_matches('/'))
            } else {
                format!("{}/login", base_url.trim_end_matches('/'))
            };

            if let Err(e) = client.goto(&start_url).await {
                let _ = client.close().await;
                return Err(AppError::Auth(format!("Firefox navigation failed: {e}")));
            }

            let mut authed = None;
            while Instant::now() < deadline {
                if let Ok(current_url) = client.current_url().await {
                    let path = current_url.path();
                    if current_url.scheme() == "https"
                        && !path.starts_with("/login")
                        && !path.starts_with("/auth")
                    {
                        if let Ok(cookies) = client.get_all_cookies().await {
                            let mut cookie_map = BTreeMap::new();
                            for c in cookies {
                                cookie_map.insert(c.name().to_owned(), c.value().to_owned());
                            }
                            if cookie_map.contains_key(cookie_name) {
                                let raw_page = client
                                    .execute(
                                        "return document.querySelector('#app')?.getAttribute('data-page') || null;",
                                        vec![],
                                    )
                                    .await
                                    .ok()
                                    .and_then(|v| v.as_str().map(str::to_owned));

                                if let Some(raw) = raw_page {
                                    if let Ok(parsed) = serde_json::from_str::<Value>(&raw) {
                                        let user = parsed
                                            .pointer("/props/auth/user")
                                            .filter(|u| u.is_object())
                                            .cloned();
                                        let version = parsed
                                            .get("version")
                                            .and_then(Value::as_str)
                                            .map(str::to_owned);
                                        if let Some(user_val) = user {
                                            store
                                                .update_origin(origin_key, cookie_map, version)
                                                .await?;
                                            authed = Some(serde_json::json!({
                                                "authenticated": true,
                                                "user": user_val,
                                                "landing_url": current_url.as_str(),
                                            }));
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }

            let Some(res) = authed else {
                let _ = client.close().await;
                return Err(AppError::Auth(format!(
                    "Timed out after {timeout_seconds}s waiting for {key} Google SSO login in Firefox."
                )));
            };
            results.insert(key.to_owned(), res);
        }

        let _ = client.close().await;
        Ok(serde_json::json!({
            "authenticated": true,
            "services": results,
        }))
    }
}
