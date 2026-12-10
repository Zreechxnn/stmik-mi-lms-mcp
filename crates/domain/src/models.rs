use chrono::{DateTime, Utc};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UserRecord {
    pub id: i64,
    pub oauth_email: String,
    pub google_sub: Option<String>,
    pub display_name: Option<String>,
    pub lms_email: Option<String>,
    pub has_lms_password: bool,
    pub credentials_verified_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub last_login_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct OriginSession {
    #[serde(default)]
    pub cookies: BTreeMap<String, String>,
    #[serde(default)]
    pub inertia_version: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SessionData {
    #[serde(default)]
    pub cookies: BTreeMap<String, String>,
    #[serde(default)]
    pub inertia_version: Option<String>,
    #[serde(default)]
    pub origins: BTreeMap<String, OriginSession>,
    #[serde(default)]
    pub updated_at: String,
}

impl SessionData {
    #[must_use]
    pub fn get_origin(
        &self,
        origin_key: Option<&str>,
    ) -> (BTreeMap<String, String>, Option<String>) {
        match origin_key {
            None => (self.cookies.clone(), self.inertia_version.clone()),
            Some(key) => match self.origins.get(key) {
                Some(origin) => (origin.cookies.clone(), origin.inertia_version.clone()),
                None => (BTreeMap::new(), None),
            },
        }
    }

    #[must_use]
    pub fn with_origin(
        &self,
        origin_key: Option<&str>,
        cookies: BTreeMap<String, String>,
        inertia_version: Option<String>,
    ) -> Self {
        let mut next = self.clone();
        match origin_key {
            None => {
                next.cookies = cookies;
                next.inertia_version = inertia_version;
            }
            Some(key) => {
                if cookies.is_empty() && inertia_version.is_none() {
                    next.origins.remove(key);
                } else {
                    next.origins.insert(
                        key.to_owned(),
                        OriginSession {
                            cookies,
                            inertia_version,
                        },
                    );
                }
            }
        }
        next
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeSettings {
    pub lms_base_url: String,
    pub siakad_base_url: String,
    pub lms_allowed_domains: Vec<String>,
    pub request_timeout_seconds: u64,
    pub rag_embedding_provider: String,
    pub gemini_api_key: Option<String>,
    pub openai_api_key: Option<String>,
    pub rag_gemini_embedding_model: String,
    pub rag_openai_embedding_model: String,
    pub rag_embedding_dimensions: usize,
    pub rag_ocr_enabled: bool,
    pub rag_gemini_ocr_model: String,
    pub rag_openai_ocr_model: String,
    pub rag_max_file_bytes: usize,
    pub rag_max_docs_per_user: i64,
    pub rag_max_chunks_per_user: i64,
}

impl Default for RuntimeSettings {
    fn default() -> Self {
        Self {
            lms_base_url: "https://lms.stmik-mi.ac.id".to_owned(),
            siakad_base_url: "https://siakadmi.stmik-mi.ac.id".to_owned(),
            lms_allowed_domains: vec!["stmik-mi.ac.id".to_owned()],
            request_timeout_seconds: 30,
            rag_embedding_provider: "auto".to_owned(),
            gemini_api_key: None,
            openai_api_key: None,
            rag_gemini_embedding_model: "gemini-embedding-001".to_owned(),
            rag_openai_embedding_model: "text-embedding-3-small".to_owned(),
            rag_embedding_dimensions: 768,
            rag_ocr_enabled: true,
            rag_gemini_ocr_model: "gemini-2.5-flash".to_owned(),
            rag_openai_ocr_model: "gpt-4o-mini".to_owned(),
            rag_max_file_bytes: 15_728_640,
            rag_max_docs_per_user: 200,
            rag_max_chunks_per_user: 10_000,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SearchMode {
    Hybrid,
    Vector,
    Keyword,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum OcrMode {
    Auto,
    Always,
    Never,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RagDocument {
    pub id: i64,
    pub user_id: i64,
    pub source_key: String,
    pub kelas_id: Option<i64>,
    pub course_name: Option<String>,
    pub sesi_number: Option<i32>,
    pub source_kind: String,
    pub title: String,
    pub filename: String,
    pub source_url: Option<String>,
    pub content_sha256: String,
    pub mime_type: Option<String>,
    pub char_count: i32,
    pub chunk_count: i32,
    pub page_count: Option<i32>,
    pub extraction_method: String,
    pub embedding_model: Option<String>,
    pub metadata: serde_json::Value,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewRagDocument {
    pub user_id: i64,
    pub source_key: String,
    pub kelas_id: Option<i64>,
    pub course_name: Option<String>,
    pub sesi_number: Option<i32>,
    pub source_kind: String,
    pub title: String,
    pub filename: String,
    pub source_url: Option<String>,
    pub content_sha256: String,
    pub mime_type: Option<String>,
    pub char_count: i32,
    pub chunk_count: i32,
    pub page_count: Option<i32>,
    pub extraction_method: String,
    pub embedding_model: Option<String>,
    pub metadata: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RagChunk {
    pub id: i64,
    pub document_id: i64,
    pub user_id: i64,
    pub chunk_index: i32,
    pub page_label: Option<String>,
    pub content: String,
    pub embedding_model: Option<String>,
    pub metadata: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewRagChunk {
    pub chunk_index: i32,
    pub page_label: Option<String>,
    pub content: String,
    pub embedding: Option<Vec<f32>>,
    pub embedding_model: Option<String>,
    pub metadata: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchHit {
    pub document_id: i64,
    pub chunk_id: i64,
    pub chunk_index: i32,
    pub source_kind: String,
    pub title: String,
    pub filename: String,
    pub kelas_id: Option<i64>,
    pub course_name: Option<String>,
    pub sesi_number: Option<i32>,
    pub page_label: Option<String>,
    pub content: String,
    pub score: f64,
    pub neighbors: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ExamOptionAnswer {
    pub id_soal: i64,
    pub id_option: i64,
    pub saved_id: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct KrsCourseItem {
    pub mata_kuliah_id: i64,
    pub semester: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct EdomAnswerItem {
    pub question_index: usize,
    pub skala_id: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct EdomSpecialAnswerItem {
    pub pertanyaan_khusus_id: i64,
    pub jawaban: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct PaymentAllocationItem {
    pub tagihan_id: i64,
    pub nominal: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthUserContext {
    pub user_id: i64,
    pub email: String,
    pub display_name: Option<String>,
    pub scopes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriveUploadResult {
    pub file_id: String,
    pub name: String,
    pub drive_url: String,
    pub drive_download_url: String,
    pub size_bytes: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LmsFileRecord {
    pub id: i64,
    pub user_id: i64,
    pub kelas_id: Option<i64>,
    pub sesi_number: Option<i32>,
    pub source_kind: Option<String>,
    pub source_portal: String,
    pub filename: String,
    pub file_url: String,
}
