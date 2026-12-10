use crate::error::Result;
use crate::models::{
    DriveUploadResult, LmsFileRecord, NewRagChunk, NewRagDocument, RagDocument, RuntimeSettings,
    SearchHit, SearchMode, SessionData, UserRecord,
};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use std::collections::BTreeMap;

#[async_trait]
pub trait PortalSessionStore: Send + Sync {
    async fn load(&self) -> Result<SessionData>;
    async fn update_origin(
        &self,
        origin_key: Option<&str>,
        cookies: BTreeMap<String, String>,
        inertia_version: Option<String>,
    ) -> Result<SessionData>;
    async fn clear(&self) -> Result<()>;
}

#[async_trait]
pub trait CredentialProvider: Send + Sync {
    async fn default_email(&self) -> Result<Option<String>>;
    async fn has_credentials(&self) -> Result<bool>;
    async fn get_credentials(&self) -> Result<(Option<String>, Option<String>)>;
    async fn save_credentials(&self, email: &str, password: &str) -> Result<()>;
    async fn clear_credentials(&self) -> Result<()>;
}

#[async_trait]
pub trait UserRepository: Send + Sync {
    async fn upsert_google_user(
        &self,
        oauth_email: &str,
        google_sub: Option<&str>,
        display_name: Option<&str>,
    ) -> Result<UserRecord>;
    async fn ensure_local_owner(&self) -> Result<UserRecord>;
    async fn get_user_by_id(&self, user_id: i64) -> Result<Option<UserRecord>>;
    async fn set_lms_credentials(
        &self,
        user_id: i64,
        lms_email: &str,
        lms_password: &str,
    ) -> Result<()>;
    async fn get_lms_credentials(&self, user_id: i64) -> Result<(Option<String>, Option<String>)>;
    async fn clear_lms_credentials(&self, user_id: i64) -> Result<()>;
}

#[async_trait]
pub trait JtiReplayStore: Send + Sync {
    async fn consume_jti(&self, kind: &str, jti: &str, expires_at: DateTime<Utc>) -> Result<bool>;
    async fn is_jti_present(&self, kind: &str, jti: &str) -> Result<bool>;
    async fn revoke_jti(&self, jti: &str, expires_at: DateTime<Utc>) -> Result<()>;
}

#[async_trait]
pub trait SettingsRepository: Send + Sync {
    async fn load_runtime_settings(&self) -> Result<RuntimeSettings>;
    async fn list_settings_masked(
        &self,
    ) -> Result<Vec<(String, Option<String>, bool, Option<String>)>>;
    async fn set_setting(&self, key: &str, value: &str, is_secret: bool) -> Result<()>;
}

#[async_trait]
pub trait RagRepository: Send + Sync {
    async fn find_by_source_key(
        &self,
        user_id: i64,
        source_key: &str,
    ) -> Result<Option<RagDocument>>;
    async fn upsert_document_with_chunks(
        &self,
        doc: NewRagDocument,
        chunks: Vec<NewRagChunk>,
    ) -> Result<RagDocument>;
    async fn search(
        &self,
        user_id: i64,
        query: &str,
        query_embedding: Option<&[f32]>,
        mode: SearchMode,
        limit: usize,
        kelas_id: Option<i64>,
        source_kind: Option<&str>,
        include_neighbors: bool,
    ) -> Result<Vec<SearchHit>>;
    async fn list_documents(&self, user_id: i64, limit: i64) -> Result<Vec<RagDocument>>;
    async fn count_user_usage(&self, user_id: i64) -> Result<(i64, i64)>;
    async fn delete_document(&self, user_id: i64, document_id: i64) -> Result<u64>;
    async fn delete_by_kelas(&self, user_id: i64, kelas_id: i64) -> Result<u64>;
    async fn clear_all(&self, user_id: i64) -> Result<u64>;
}

#[async_trait]
pub trait LmsFileRepository: Send + Sync {
    async fn save_file_url(
        &self,
        user_id: i64,
        file_url: &str,
        filename: &str,
        kelas_id: Option<i64>,
        sesi_number: Option<i32>,
        source_kind: Option<&str>,
        source_portal: &str,
    ) -> Result<LmsFileRecord>;

    async fn list_file_urls(
        &self,
        user_id: i64,
        kelas_id: Option<i64>,
        limit: i64,
    ) -> Result<Vec<LmsFileRecord>>;
}

#[async_trait]
pub trait CloudStorageProvider: Send + Sync {
    async fn upload_bytes(
        &self,
        user_id: i64,
        user_email: &str,
        filename: &str,
        mime_type: &str,
        bytes: &[u8],
    ) -> Result<DriveUploadResult>;

    async fn download_file(&self, file_id: &str, max_bytes: usize) -> Result<(String, Vec<u8>)>;
}

#[async_trait]
pub trait EmbeddingProvider: Send + Sync {
    fn model_name(&self) -> &str;
    async fn embed_texts(&self, texts: &[String], dimensions: usize) -> Result<Vec<Vec<f32>>>;
}

#[async_trait]
pub trait OcrProvider: Send + Sync {
    async fn extract_text_from_image(&self, bytes: &[u8], mime_type: &str) -> Result<String>;
}

#[async_trait]
pub trait BrowserSsoLauncher: Send + Sync {
    async fn login_via_firefox(
        &self,
        lms_base_url: &str,
        siakad_base_url: &str,
        service: &str,
        auto_google: bool,
        timeout_seconds: u64,
        store: &dyn PortalSessionStore,
    ) -> Result<serde_json::Value>;
}
