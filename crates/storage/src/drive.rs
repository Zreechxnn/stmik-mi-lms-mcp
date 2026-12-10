use async_trait::async_trait;
use config::GoogleDriveToken;
use domain::{AppError, CloudStorageProvider, DriveUploadResult, Result};
use reqwest::Client;
use reqwest::multipart::{Form, Part};
use serde_json::Value;
use tokio::sync::Mutex;

const DRIVE_FILES_URL: &str = "https://www.googleapis.com/drive/v3/files";
const DRIVE_UPLOAD_URL: &str = "https://www.googleapis.com/upload/drive/v3/files";

pub struct GoogleDriveStorage {
    http: Client,
    folder_id: String,
    token_state: Mutex<GoogleDriveToken>,
}

impl GoogleDriveStorage {
    pub fn new(token: GoogleDriveToken, folder_id: String) -> Result<Self> {
        let http = Client::builder()
            .build()
            .map_err(|e| AppError::Internal(format!("Failed to build Drive HTTP client: {e}")))?;
        Ok(Self {
            http,
            folder_id,
            token_state: Mutex::new(token),
        })
    }

    async fn access_token(&self) -> Result<String> {
        let mut guard = self.token_state.lock().await;
        if let (Some(refresh), Some(client_id), Some(client_secret)) = (
            guard.refresh_token.as_deref(),
            guard.client_id.as_deref(),
            guard.client_secret.as_deref(),
        ) {
            let resp = self
                .http
                .post(&guard.token_uri)
                .form(&[
                    ("client_id", client_id),
                    ("client_secret", client_secret),
                    ("refresh_token", refresh),
                    ("grant_type", "refresh_token"),
                ])
                .send()
                .await
                .map_err(|e| AppError::Storage(format!("Drive token refresh failed: {e}")))?;

            if resp.status().is_success() {
                if let Ok(json) = resp.json::<Value>().await {
                    if let Some(new_tok) = json.get("access_token").and_then(Value::as_str) {
                        guard.token = new_tok.to_owned();
                    }
                }
            }
        }

        if guard.token.is_empty() {
            return Err(AppError::Storage(
                "Missing Google Drive access token.".to_owned(),
            ));
        }
        Ok(guard.token.clone())
    }

    async fn ensure_user_subfolder(
        &self,
        token: &str,
        user_id: i64,
        email: &str,
    ) -> Result<String> {
        let clean_email: String = email
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '.' || c == '-' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let folder_name = format!("u{user_id}_{clean_email}");
        let query = format!(
            "name = '{}' and '{}' in parents and mimeType = 'application/vnd.google-apps.folder' and trashed = false",
            folder_name.replace('\'', "\\'"),
            self.folder_id
        );

        let search = self
            .http
            .get(DRIVE_FILES_URL)
            .bearer_auth(token)
            .query(&[("q", query.as_str()), ("fields", "files(id,name)")])
            .send()
            .await
            .map_err(|e| AppError::Storage(format!("Drive subfolder search failed: {e}")))?;

        if search.status().is_success() {
            if let Ok(val) = search.json::<Value>().await {
                if let Some(id) = val.pointer("/files/0/id").and_then(Value::as_str) {
                    return Ok(id.to_owned());
                }
            }
        }

        let create = self
            .http
            .post(DRIVE_FILES_URL)
            .bearer_auth(token)
            .json(&serde_json::json!({
                "name": folder_name,
                "mimeType": "application/vnd.google-apps.folder",
                "parents": [self.folder_id],
            }))
            .send()
            .await
            .map_err(|e| AppError::Storage(format!("Drive subfolder creation failed: {e}")))?;

        let body: Value = create
            .json()
            .await
            .map_err(|e| AppError::Storage(format!("Invalid Drive folder response: {e}")))?;
        body.get("id")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| AppError::Storage("Drive did not return folder id.".to_owned()))
    }
}

#[async_trait]
impl CloudStorageProvider for GoogleDriveStorage {
    async fn upload_bytes(
        &self,
        user_id: i64,
        user_email: &str,
        filename: &str,
        mime_type: &str,
        bytes: &[u8],
    ) -> Result<DriveUploadResult> {
        let token = self.access_token().await?;
        let parent_id = self
            .ensure_user_subfolder(&token, user_id, user_email)
            .await?;

        let metadata = serde_json::json!({
            "name": filename,
            "parents": [parent_id],
        });
        let meta_part = Part::text(metadata.to_string())
            .mime_str("application/json")
            .map_err(|e| AppError::Internal(format!("Invalid JSON MIME: {e}")))?;
        let file_part = Part::bytes(bytes.to_vec())
            .file_name(filename.to_owned())
            .mime_str(mime_type)
            .map_err(|e| AppError::Validation(format!("Invalid file MIME: {e}")))?;

        let form = Form::new()
            .part("metadata", meta_part)
            .part("file", file_part);

        let resp = self
            .http
            .post(format!(
                "{DRIVE_UPLOAD_URL}?uploadType=multipart&fields=id,name"
            ))
            .bearer_auth(&token)
            .multipart(form)
            .send()
            .await
            .map_err(|e| AppError::Storage(format!("Drive upload failed: {e}")))?;

        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(AppError::Storage(format!(
                "Drive upload HTTP {status}: {text}"
            )));
        }

        let body: Value = resp
            .json()
            .await
            .map_err(|e| AppError::Storage(format!("Invalid Drive upload JSON: {e}")))?;
        let file_id = body
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| AppError::Storage("Missing file id in Drive response.".to_owned()))?
            .to_owned();

        Ok(DriveUploadResult {
            drive_url: format!("https://drive.google.com/file/d/{file_id}/view"),
            drive_download_url: format!("https://drive.google.com/uc?export=download&id={file_id}"),
            file_id,
            name: filename.to_owned(),
            size_bytes: bytes.len(),
        })
    }

    async fn download_file(&self, file_id: &str, max_bytes: usize) -> Result<(String, Vec<u8>)> {
        let token = self.access_token().await?;
        let meta_resp = self
            .http
            .get(format!("{DRIVE_FILES_URL}/{file_id}?fields=name,size"))
            .bearer_auth(&token)
            .send()
            .await
            .map_err(|e| AppError::Storage(format!("Drive metadata failed: {e}")))?;
        if !meta_resp.status().is_success() {
            return Err(AppError::Storage(format!(
                "Drive metadata HTTP {}",
                meta_resp.status()
            )));
        }
        let meta: Value = meta_resp
            .json()
            .await
            .map_err(|e| AppError::Storage(format!("Invalid Drive metadata JSON: {e}")))?;
        let name = meta
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("assignment.bin")
            .to_owned();
        if let Some(sz) = meta
            .get("size")
            .and_then(Value::as_str)
            .and_then(|s| s.parse::<usize>().ok())
        {
            if sz > max_bytes {
                return Err(AppError::Validation(format!(
                    "Drive file exceeds max allowed size ({sz} > {max_bytes} bytes)."
                )));
            }
        }

        let dl_resp = self
            .http
            .get(format!("{DRIVE_FILES_URL}/{file_id}?alt=media"))
            .bearer_auth(&token)
            .send()
            .await
            .map_err(|e| AppError::Storage(format!("Drive download failed: {e}")))?;
        if !dl_resp.status().is_success() {
            return Err(AppError::Storage(format!(
                "Drive download HTTP {}",
                dl_resp.status()
            )));
        }
        let bytes = dl_resp
            .bytes()
            .await
            .map_err(|e| AppError::Storage(format!("Drive body read failed: {e}")))?;
        if bytes.len() > max_bytes {
            return Err(AppError::Validation(format!(
                "Drive file exceeds max allowed size ({} > {max_bytes} bytes).",
                bytes.len()
            )));
        }
        Ok((name, bytes.to_vec()))
    }
}
