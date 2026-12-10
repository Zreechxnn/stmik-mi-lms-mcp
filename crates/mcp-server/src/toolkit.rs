use config::{Settings, TransportMode, extract_hostname, sanitize_upload_filename};
use crypto::SecretBox;
use domain::{
    AppError, BrowserSsoLauncher, CloudStorageProvider, CredentialProvider, EmbeddingProvider,
    LmsFileRepository, NewRagChunk, NewRagDocument, OcrMode, OcrProvider, PortalSessionStore,
    RagRepository, Result, RuntimeSettings, SearchMode, SettingsRepository, UserRepository,
};
use portal_client::{
    FantocciniFirefoxLauncher, InertiaClient, LmsClient, SiakadClient, UploadInput,
};
use rag::{GeminiClient, OpenAiClient, chunk_text, extract_document_text, sha256_hex};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use storage::{
    FileSessionStore, InMemoryCredentialProvider, PostgresCredentialProvider, PostgresDatabase,
    PostgresSessionStore, SqliteRagStore,
};
use tokio::sync::RwLock;

const CHUNK_SIZE: usize = 900;
const CHUNK_OVERLAP: usize = 160;
const SETTINGS_REFRESH_INTERVAL: Duration = Duration::from_secs(60);

pub type RagProviders = (
    Option<Arc<dyn EmbeddingProvider>>,
    Option<Arc<dyn OcrProvider>>,
);

pub type UserRepos = (
    Arc<dyn PortalSessionStore>,
    Arc<dyn CredentialProvider>,
    Arc<dyn RagRepository>,
    Arc<dyn LmsFileRepository>,
);

pub struct LmsToolkit {
    pub user_id: i64,
    pub user_email: String,
    pub settings: Arc<Settings>,
    pub runtime: Arc<RwLock<RuntimeSettings>>,
    pub session_store: Arc<dyn PortalSessionStore>,
    pub credentials: Arc<dyn CredentialProvider>,
    pub lms: LmsClient,
    pub siakad: SiakadClient,
    pub rag_repo: Arc<dyn RagRepository>,
    pub file_repo: Arc<dyn LmsFileRepository>,
    pub drive: Option<Arc<dyn CloudStorageProvider>>,
    pub browser_sso: Option<Arc<dyn BrowserSsoLauncher>>,
    pub sandbox_upload_dir: Option<PathBuf>,
}

impl LmsToolkit {
    #[must_use]
    pub fn build_providers(rt: &RuntimeSettings) -> RagProviders {
        let provider_mode = rt.rag_embedding_provider.trim().to_lowercase();
        let gemini = rt.gemini_api_key.as_deref().and_then(|k| {
            GeminiClient::new(
                k.to_owned(),
                rt.rag_gemini_embedding_model.clone(),
                rt.rag_gemini_ocr_model.clone(),
            )
            .ok()
            .map(Arc::new)
        });
        let openai = rt.openai_api_key.as_deref().and_then(|k| {
            OpenAiClient::new(
                k.to_owned(),
                rt.rag_openai_embedding_model.clone(),
                rt.rag_openai_ocr_model.clone(),
            )
            .ok()
            .map(Arc::new)
        });

        let embedder: Option<Arc<dyn EmbeddingProvider>> = match provider_mode.as_str() {
            "none" => None,
            "gemini" => gemini.clone().map(|g| g as Arc<dyn EmbeddingProvider>),
            "openai" => openai.clone().map(|o| o as Arc<dyn EmbeddingProvider>),
            _ => gemini
                .clone()
                .map(|g| g as Arc<dyn EmbeddingProvider>)
                .or_else(|| openai.clone().map(|o| o as Arc<dyn EmbeddingProvider>)),
        };

        let ocr: Option<Arc<dyn OcrProvider>> = if rt.rag_ocr_enabled {
            gemini
                .map(|g| g as Arc<dyn OcrProvider>)
                .or_else(|| openai.map(|o| o as Arc<dyn OcrProvider>))
        } else {
            None
        };

        (embedder, ocr)
    }

    pub async fn auth_status(&self) -> Result<Value> {
        let has_creds = self.credentials.has_credentials().await.unwrap_or(false);
        let default_email = self.credentials.default_email().await.unwrap_or(None);
        let lms_authed = self.lms.inner().has_session_or_credentials().await;
        let siakad_authed = self.siakad.inner().has_session_or_credentials().await;
        let gate = if lms_authed {
            self.lms.get_dashboard().await.ok()
        } else {
            None
        };
        let user = gate
            .as_ref()
            .and_then(|g| g.pointer("/props/auth/user"))
            .cloned();

        Ok(serde_json::json!({
            "oauth_user": {
                "id": self.user_id,
                "email": self.user_email,
            },
            "has_saved_credentials": has_creds,
            "default_email": default_email,
            "lms_authenticated": lms_authed,
            "siakad_authenticated": siakad_authed,
            "student": user,
        }))
    }

    pub async fn login_credentials(
        &self,
        email: Option<&str>,
        password: Option<&str>,
        target: &str,
        save_credentials: bool,
    ) -> Result<Value> {
        let resolved_email = match email.map(str::trim).filter(|s| !s.is_empty()) {
            Some(e) => e.to_owned(),
            None => self
                .credentials
                .default_email()
                .await?
                .ok_or_else(|| AppError::Auth("Email is required.".to_owned()))?,
        };
        let resolved_password = match password.filter(|p| !p.is_empty()) {
            Some(p) => p.to_owned(),
            None => {
                let (_, saved_pw) = self.credentials.get_credentials().await?;
                saved_pw.ok_or_else(|| AppError::Auth("Password is required.".to_owned()))?
            }
        };

        let mut results = Map::new();
        match target.trim().to_lowercase().as_str() {
            "lms" => {
                results.insert(
                    "lms".to_owned(),
                    self.lms
                        .inner()
                        .login_with_credentials(&resolved_email, &resolved_password)
                        .await?,
                );
            }
            "siakad" => {
                results.insert(
                    "siakad".to_owned(),
                    self.siakad
                        .inner()
                        .login_with_credentials(&resolved_email, &resolved_password)
                        .await?,
                );
            }
            "both" => {
                results.insert(
                    "lms".to_owned(),
                    self.lms
                        .inner()
                        .login_with_credentials(&resolved_email, &resolved_password)
                        .await?,
                );
                results.insert(
                    "siakad".to_owned(),
                    self.siakad
                        .inner()
                        .login_with_credentials(&resolved_email, &resolved_password)
                        .await?,
                );
            }
            other => {
                return Err(AppError::Validation(format!(
                    "Unsupported target '{other}'. Expected lms, siakad, or both."
                )));
            }
        }

        if save_credentials {
            self.credentials
                .save_credentials(&resolved_email, &resolved_password)
                .await?;
        }

        Ok(serde_json::json!({
            "authenticated": true,
            "target": target,
            "results": results,
        }))
    }

    pub async fn logout(&self, target: &str, forget_credentials: bool) -> Result<Value> {
        let mut out = Map::new();
        match target.trim().to_lowercase().as_str() {
            "lms" => {
                out.insert("lms".to_owned(), self.lms.inner().logout().await?);
            }
            "siakad" => {
                out.insert("siakad".to_owned(), self.siakad.inner().logout().await?);
            }
            "both" => {
                out.insert("lms".to_owned(), self.lms.inner().logout().await?);
                out.insert("siakad".to_owned(), self.siakad.inner().logout().await?);
            }
            other => {
                return Err(AppError::Validation(format!(
                    "Unsupported target '{other}'. Expected lms, siakad, or both."
                )));
            }
        }
        if forget_credentials {
            self.credentials.clear_credentials().await?;
        }
        Ok(serde_json::json!({
            "logged_out": true,
            "forgot_credentials": forget_credentials,
            "services": out,
        }))
    }

    pub async fn deliver_download(
        &self,
        bytes: &[u8],
        filename: &str,
        mime_type: &str,
    ) -> Result<Value> {
        let safe_name = sanitize_upload_filename(filename);
        if let Some(drive) = &self.drive {
            let uploaded = drive
                .upload_bytes(self.user_id, &self.user_email, &safe_name, mime_type, bytes)
                .await?;
            return Ok(serde_json::json!({
                "storage": "google_drive",
                "file_id": uploaded.file_id,
                "filename": uploaded.name,
                "size_bytes": uploaded.size_bytes,
                "drive_url": uploaded.drive_url,
                "drive_download_url": uploaded.drive_download_url,
            }));
        }

        if self.settings.mcp_transport != TransportMode::Stdio {
            return Err(AppError::Validation(
                "Penyimpanan Google Drive belum dikonfigurasi pada server HTTP ini (atur GoogleDrive__TokenJson dan GoogleDrive__FolderId di environment)."
                    .to_owned(),
            ));
        }

        std::fs::create_dir_all(&self.settings.lms_download_dir)
            .map_err(|e| AppError::Storage(format!("Failed to create download dir: {e}")))?;
        let dest = self.settings.lms_download_dir.join(&safe_name);
        std::fs::write(&dest, bytes)
            .map_err(|e| AppError::Storage(format!("Failed to write download file: {e}")))?;

        Ok(serde_json::json!({
            "storage": "local",
            "path": dest.display().to_string(),
            "filename": safe_name,
            "size_bytes": bytes.len(),
            "mime_type": mime_type,
        }))
    }

    pub async fn resolve_portal_is_siakad(&self, target_ref: &str, source: &str) -> bool {
        match source.trim().to_lowercase().as_str() {
            "siakad" => true,
            "lms" => false,
            _ => {
                let rt = self.runtime.read().await;
                let siakad_host = extract_hostname(&rt.siakad_base_url);
                let target_host = extract_hostname(target_ref);
                !target_host.is_empty()
                    && target_host == siakad_host
                    && self.siakad.inner().has_session_or_credentials().await
            }
        }
    }

    pub fn extract_class_file_candidates(
        detail: &Value,
        sesi_number: Option<i32>,
        include_announcements: bool,
    ) -> Vec<Value> {
        fn collect_refs(
            val: &Value,
            source_kind: &str,
            sesi_num: Option<i64>,
            out: &mut Vec<Value>,
        ) {
            match val {
                Value::Object(map) => {
                    let title = map
                        .get("judul")
                        .or_else(|| map.get("nama"))
                        .or_else(|| map.get("title"))
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_owned();
                    for key in [
                        "file",
                        "file_url",
                        "url",
                        "lampiran",
                        "file_materi",
                        "file_tugas",
                        "file_rps",
                        "link",
                    ] {
                        if let Some(s) = map.get(key).and_then(Value::as_str) {
                            let trimmed = s.trim();
                            if !trimmed.is_empty()
                                && (trimmed.starts_with("https://") || trimmed.starts_with('/'))
                            {
                                let hint = url::Url::parse(trimmed)
                                    .ok()
                                    .and_then(|u| {
                                        u.path_segments()
                                            .and_then(|mut seg| seg.next_back())
                                            .map(str::to_owned)
                                    })
                                    .unwrap_or_else(|| {
                                        trimmed.rsplit('/').next().unwrap_or("").to_owned()
                                    });
                                out.push(serde_json::json!({
                                    "source_kind": source_kind,
                                    "sesi_number": sesi_num,
                                    "title": title,
                                    "url_or_path": trimmed,
                                    "filename_hint": hint,
                                }));
                            }
                        }
                    }
                    for v in map.values() {
                        if v.is_array() || v.is_object() {
                            collect_refs(v, source_kind, sesi_num, out);
                        }
                    }
                }
                Value::Array(arr) => {
                    for item in arr {
                        collect_refs(item, source_kind, sesi_num, out);
                    }
                }
                _ => {}
            }
        }

        let mut out = Vec::new();
        if let Some(rps) = detail.pointer("/props/rps") {
            collect_refs(rps, "rps", None, &mut out);
        }
        if let Some(kelas_rps) = detail.pointer("/props/kelas/rps") {
            collect_refs(kelas_rps, "rps", None, &mut out);
        }
        if let Some(sesi_arr) = detail.pointer("/props/sesi").and_then(Value::as_array) {
            for s in sesi_arr {
                let s_num = s
                    .get("sesi")
                    .or_else(|| s.get("pertemuan"))
                    .and_then(Value::as_i64);
                if let Some(wanted) = sesi_number {
                    if s_num != Some(i64::from(wanted)) {
                        continue;
                    }
                }
                if let Some(m) = s.get("materi") {
                    collect_refs(m, "materi", s_num, &mut out);
                }
                if let Some(t) = s.get("tugas") {
                    collect_refs(t, "tugas", s_num, &mut out);
                }
                if include_announcements {
                    if let Some(p) = s.get("pengumuman") {
                        collect_refs(p, "pengumuman", s_num, &mut out);
                    }
                }
            }
        }
        if include_announcements {
            if let Some(p) = detail.pointer("/props/pengumuman") {
                collect_refs(p, "pengumuman", None, &mut out);
            }
        }
        out
    }

    pub async fn resolve_class_download_target(
        &self,
        url_or_path: Option<&str>,
        source: &str,
        kelas_id: Option<i64>,
        sesi_number: Option<i32>,
        kind: &str,
    ) -> Result<(String, String, Option<String>, Option<String>, Option<i32>)> {
        if let Some(u) = url_or_path.map(str::trim).filter(|s| !s.is_empty()) {
            return Ok((u.to_owned(), source.to_owned(), None, None, sesi_number));
        }
        let resolved_kelas_id = kelas_id.ok_or_else(|| {
            AppError::Validation(
                "Berikan url_or_path atau kelas_id (opsional dengan sesi_number dan kind) untuk mengunduh file."
                    .to_owned(),
            )
        })?;

        let kind_norm = kind.trim().to_lowercase();
        let effective_sesi = if kind_norm == "rps" || kind_norm == "pengumuman" {
            None
        } else {
            sesi_number
        };
        let detail = self.lms.get_class_detail(resolved_kelas_id).await?;
        let files = Self::extract_class_file_candidates(
            &detail,
            effective_sesi,
            kind_norm == "auto" || kind_norm == "pengumuman",
        );

        let candidates: Vec<Value> = if kind_norm != "auto" && !kind_norm.is_empty() {
            files
                .into_iter()
                .filter(|f| {
                    f.get("source_kind").and_then(Value::as_str) == Some(kind_norm.as_str())
                })
                .collect()
        } else if let Some(s_num) = sesi_number {
            let materi_hits: Vec<Value> = files
                .iter()
                .filter(|f| {
                    f.get("source_kind").and_then(Value::as_str) == Some("materi")
                        && f.get("sesi_number").and_then(Value::as_i64) == Some(i64::from(s_num))
                })
                .cloned()
                .collect();
            if materi_hits.is_empty() {
                files
                    .into_iter()
                    .filter(|f| {
                        f.get("sesi_number").and_then(Value::as_i64) == Some(i64::from(s_num))
                    })
                    .collect()
            } else {
                materi_hits
            }
        } else {
            files
        };

        if candidates.is_empty() {
            return Err(AppError::Validation(format!(
                "Tidak ditemukan file untuk kelas_id={resolved_kelas_id}, sesi_number={sesi_number:?}, kind={kind_norm:?}."
            )));
        }
        if candidates.len() > 1 && kind_norm != "rps" {
            let preview: Vec<String> = candidates
                .iter()
                .take(6)
                .map(|c| {
                    format!(
                        "sesi={:?} kind={:?} url={}",
                        c.get("sesi_number").and_then(Value::as_i64),
                        c.get("source_kind").and_then(Value::as_str),
                        c.get("url_or_path").and_then(Value::as_str).unwrap_or("")
                    )
                })
                .collect();
            return Err(AppError::Validation(format!(
                "Ditemukan {} file yang cocok untuk kelas_id={resolved_kelas_id}. Tentukan sesi_number, kind, atau url_or_path spesifik: {}",
                candidates.len(),
                preview.join("; ")
            )));
        }

        let chosen = &candidates[0];
        let target_url = chosen
            .get("url_or_path")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let hint = chosen
            .get("filename_hint")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let resolved_kind = chosen
            .get("source_kind")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let resolved_sesi = chosen
            .get("sesi_number")
            .and_then(Value::as_i64)
            .map(|n| n as i32)
            .or(sesi_number);
        Ok((
            target_url,
            source.to_owned(),
            hint,
            resolved_kind,
            resolved_sesi,
        ))
    }

    pub async fn download_file(
        &self,
        url_or_path: Option<&str>,
        filename: Option<&str>,
        source: &str,
        kelas_id: Option<i64>,
        sesi_number: Option<i32>,
        kind: &str,
    ) -> Result<Value> {
        let (target_ref, resolved_source, fallback_hint, resolved_kind, resolved_sesi) = self
            .resolve_class_download_target(url_or_path, source, kelas_id, sesi_number, kind)
            .await?;
        let use_siakad = self
            .resolve_portal_is_siakad(&target_ref, &resolved_source)
            .await;

        if self.settings.mcp_transport == TransportMode::Stdio {
            let max_bytes = self.settings.google_drive_max_upload_bytes;
            let name_override = filename.or(fallback_hint.as_deref());
            let (bytes, fname, mime) = if use_siakad {
                self.siakad
                    .inner()
                    .fetch_download_bytes(&target_ref, max_bytes, name_override)
                    .await?
            } else {
                self.lms
                    .inner()
                    .fetch_download_bytes(&target_ref, max_bytes, name_override)
                    .await?
            };
            return self.deliver_download(&bytes, &fname, &mime).await;
        }

        if !use_siakad {
            let rt = self.runtime.read().await;
            let full_url =
                if target_ref.starts_with("https://") || target_ref.starts_with("http://") {
                    target_ref.clone()
                } else {
                    let base = rt.lms_base_url.trim_end_matches('/');
                    let rel = target_ref.trim_start_matches('/');
                    format!("{base}/{rel}")
                };
            drop(rt);

            let raw_name = filename
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .or_else(|| fallback_hint.clone())
                .or_else(|| {
                    url::Url::parse(&full_url)
                        .ok()
                        .and_then(|u| {
                            u.path_segments()
                                .and_then(|mut seg| seg.next_back())
                                .map(str::to_owned)
                        })
                        .filter(|s| !s.is_empty())
                })
                .unwrap_or_else(|| "dokumen".to_owned());
            let resolved_name = sanitize_upload_filename(&raw_name);
            let saved = self
                .file_repo
                .save_file_url(
                    self.user_id,
                    &full_url,
                    &resolved_name,
                    kelas_id,
                    resolved_sesi,
                    resolved_kind.as_deref(),
                    "lms",
                )
                .await?;
            return Ok(serde_json::json!({
                "storage": "lms_url",
                "file_url": saved.file_url,
                "filename": saved.filename,
                "source": "lms",
                "kelas_id": saved.kelas_id,
                "sesi_number": saved.sesi_number,
                "source_kind": saved.source_kind,
                "saved_to_db": true,
                "record_id": saved.id,
            }));
        }

        let max_bytes = self.settings.google_drive_max_upload_bytes;
        let name_override = filename.or(fallback_hint.as_deref());
        let (bytes, fname, mime) = self
            .siakad
            .inner()
            .fetch_download_bytes(&target_ref, max_bytes, name_override)
            .await?;
        self.deliver_download(&bytes, &fname, &mime).await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn index_document_bytes(
        &self,
        source_key: &str,
        kelas_id: Option<i64>,
        course_name: Option<String>,
        sesi_number: Option<i32>,
        source_kind: &str,
        title: &str,
        filename: &str,
        source_url: Option<String>,
        mime_type: Option<String>,
        bytes: &[u8],
        ocr_mode: OcrMode,
        force_reindex: bool,
    ) -> Result<Value> {
        let rt = self.runtime.read().await.clone();
        let sha = sha256_hex(bytes);
        if !force_reindex {
            if let Some(existing) = self
                .rag_repo
                .find_by_source_key(self.user_id, source_key)
                .await?
            {
                if existing.content_sha256 == sha {
                    return Ok(serde_json::json!({
                        "status": "unchanged",
                        "document_id": existing.id,
                        "chunk_count": existing.chunk_count,
                    }));
                }
            }
        }

        let (docs_used, chunks_used) = self.rag_repo.count_user_usage(self.user_id).await?;
        if docs_used >= rt.rag_max_docs_per_user {
            return Err(AppError::Validation(format!(
                "RAG document limit reached ({docs_used}/{}).",
                rt.rag_max_docs_per_user
            )));
        }

        let (embedder, ocr) = Self::build_providers(&rt);
        let extracted = extract_document_text(filename, bytes, ocr_mode, ocr.as_deref()).await?;
        let text_chunks = chunk_text(&extracted.text, CHUNK_SIZE, CHUNK_OVERLAP);
        if chunks_used + (text_chunks.len() as i64) > rt.rag_max_chunks_per_user {
            return Err(AppError::Validation(format!(
                "RAG chunk limit would be exceeded ({} + {} > {}).",
                chunks_used,
                text_chunks.len(),
                rt.rag_max_chunks_per_user
            )));
        }

        let embeddings = if let Some(emb) = &embedder {
            if text_chunks.is_empty() {
                Vec::new()
            } else {
                emb.embed_texts(&text_chunks, rt.rag_embedding_dimensions)
                    .await
                    .unwrap_or_default()
            }
        } else {
            Vec::new()
        };

        let embed_model = embedder.as_ref().map(|e| e.model_name().to_owned());
        let new_chunks: Vec<NewRagChunk> = text_chunks
            .iter()
            .enumerate()
            .map(|(i, content)| NewRagChunk {
                chunk_index: i as i32,
                page_label: None,
                content: content.clone(),
                embedding: embeddings.get(i).cloned(),
                embedding_model: embed_model.clone(),
                metadata: serde_json::json!({}),
            })
            .collect();

        let saved = self
            .rag_repo
            .upsert_document_with_chunks(
                NewRagDocument {
                    user_id: self.user_id,
                    source_key: source_key.to_owned(),
                    kelas_id,
                    course_name,
                    sesi_number,
                    source_kind: source_kind.to_owned(),
                    title: title.to_owned(),
                    filename: filename.to_owned(),
                    source_url,
                    content_sha256: sha,
                    mime_type,
                    char_count: extracted.text.len() as i32,
                    chunk_count: new_chunks.len() as i32,
                    page_count: extracted.page_count,
                    extraction_method: extracted.extraction_method,
                    embedding_model: embed_model,
                    metadata: serde_json::json!({}),
                },
                new_chunks,
            )
            .await?;

        Ok(serde_json::json!({
            "status": "indexed",
            "document_id": saved.id,
            "chunk_count": saved.chunk_count,
            "char_count": saved.char_count,
        }))
    }

    pub async fn search_materials(
        &self,
        query: &str,
        mode: SearchMode,
        limit: usize,
        kelas_id: Option<i64>,
        source_kind: Option<&str>,
        include_neighbors: bool,
    ) -> Result<Value> {
        let rt = self.runtime.read().await.clone();
        let (embedder, _) = Self::build_providers(&rt);
        let query_vec = if matches!(mode, SearchMode::Hybrid | SearchMode::Vector) {
            if let Some(emb) = &embedder {
                emb.embed_texts(&[query.to_owned()], rt.rag_embedding_dimensions)
                    .await
                    .ok()
                    .and_then(|mut v| v.pop())
            } else {
                None
            }
        } else {
            None
        };

        let hits = self
            .rag_repo
            .search(
                self.user_id,
                query,
                query_vec.as_deref(),
                mode,
                limit,
                kelas_id,
                source_kind,
                include_neighbors,
            )
            .await?;

        Ok(serde_json::json!({
            "query": query,
            "count": hits.len(),
            "hits": hits,
        }))
    }

    pub fn build_assignment_upload_portal_response(
        &self,
        tugas_id: i64,
        kelas_id: i64,
        sesi_id: i64,
    ) -> Option<Value> {
        if self.settings.mcp_transport == TransportMode::Stdio {
            return None;
        }
        let secret = self.settings.effective_encryption_secret()?;
        let sb = SecretBox::new(secret).ok()?;
        let base_url = self
            .settings
            .mcp_public_url
            .clone()
            .unwrap_or_else(|| {
                format!(
                    "http://{}:{}",
                    self.settings.mcp_host, self.settings.mcp_port
                )
            })
            .trim_end_matches('/')
            .to_owned();
        let payload = serde_json::json!({
            "user_id": self.user_id,
            "user_email": self.user_email,
            "tugas_id": tugas_id,
            "kelas_id": kelas_id,
            "sesi_id": sesi_id,
        });
        let token = sb.sign_upload_token(&payload, 900).ok()?;
        Some(serde_json::json!({
            "status": "upload_required",
            "message": "File belum diterima. Gunakan upload_url atau api_upload_endpoint untuk mengunggah tugas langsung ke LMS.",
            "upload_url": format!("{base_url}/assignment-upload?t={}", urlencoding::encode(&token)),
            "api_upload_endpoint": format!("{base_url}/api/assignments/upload"),
            "expires_in_seconds": 900,
            "tugas_id": tugas_id,
            "kelas_id": kelas_id,
            "sesi_id": sesi_id,
            "allowed_extensions": [".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx"],
            "max_file_bytes": 3 * 1024 * 1024,
            "instructions": "Tampilkan upload_url ke mahasiswa agar bisa memilih/drop file dan langsung diupload ke LMS.",
        }))
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn submit_assignment(
        &self,
        tugas_id: i64,
        kelas_id: i64,
        sesi_id: i64,
        jenis_tugas: Option<&str>,
        link_tugas: Option<&str>,
        file_path: Option<&PathBuf>,
        file_base64: Option<&str>,
        file_name: Option<&str>,
        file_url: Option<&str>,
        drive_file_id: Option<&str>,
    ) -> Result<Value> {
        const MAX_ASSIGNMENT_BYTES: usize = 3 * 1024 * 1024;
        let has_inline = file_path.is_some() || file_base64.is_some_and(|s| !s.trim().is_empty());
        let has_remote = file_url.is_some_and(|s| !s.trim().is_empty())
            || drive_file_id.is_some_and(|s| !s.trim().is_empty());

        let mode = jenis_tugas
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_lowercase);

        let is_link_mode = mode.as_deref() == Some("link")
            || (mode.is_none()
                && !has_inline
                && !has_remote
                && link_tugas.is_some_and(|s| !s.trim().is_empty()));

        if is_link_mode {
            return self
                .lms
                .submit_assignment(
                    tugas_id,
                    kelas_id,
                    sesi_id,
                    Some("link"),
                    link_tugas,
                    None,
                    self.sandbox_upload_dir.as_deref(),
                )
                .await;
        }

        if !has_inline && !has_remote {
            if let Some(portal) =
                self.build_assignment_upload_portal_response(tugas_id, kelas_id, sesi_id)
            {
                return Ok(portal);
            }
        }

        if let Some(fid) = drive_file_id.map(str::trim).filter(|s| !s.is_empty()) {
            let drive = self.drive.as_ref().ok_or_else(|| {
                AppError::Validation(
                    "Google Drive storage is not configured on this server for drive_file_id."
                        .to_owned(),
                )
            })?;
            let (resolved_name, bytes) = drive.download_file(fid, MAX_ASSIGNMENT_BYTES).await?;
            let final_name = file_name
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(sanitize_upload_filename)
                .unwrap_or_else(|| sanitize_upload_filename(&resolved_name));
            return self
                .lms
                .submit_assignment(
                    tugas_id,
                    kelas_id,
                    sesi_id,
                    Some("upload"),
                    None,
                    Some(UploadInput::Bytes {
                        data: &bytes,
                        name: &final_name,
                    }),
                    self.sandbox_upload_dir.as_deref(),
                )
                .await;
        }

        if let Some(url_raw) = file_url.map(str::trim).filter(|s| !s.is_empty()) {
            let validated = config::validate_public_https_url(url_raw)?;
            let resp = reqwest::Client::builder()
                .timeout(Duration::from_secs(30))
                .build()
                .map_err(|e| AppError::Internal(format!("HTTP client init failed: {e}")))?
                .get(&validated)
                .send()
                .await
                .map_err(|e| AppError::Http {
                    status: 502,
                    message: format!("Failed to download file_url: {e}"),
                })?;
            if !resp.status().is_success() {
                return Err(AppError::Http {
                    status: resp.status().as_u16(),
                    message: format!("file_url returned HTTP {}", resp.status()),
                });
            }
            let bytes = resp.bytes().await.map_err(|e| AppError::Http {
                status: 502,
                message: format!("Failed to read file_url body: {e}"),
            })?;
            if bytes.len() > MAX_ASSIGNMENT_BYTES {
                return Err(AppError::Validation(format!(
                    "file_url exceeds max 3 MB ({} bytes).",
                    bytes.len()
                )));
            }
            let inferred_name = url::Url::parse(&validated)
                .ok()
                .and_then(|u| {
                    u.path_segments()
                        .and_then(|mut s| s.next_back())
                        .map(str::to_owned)
                })
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "assignment.pdf".to_owned());
            let final_name = file_name
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(sanitize_upload_filename)
                .unwrap_or_else(|| sanitize_upload_filename(&inferred_name));
            return self
                .lms
                .submit_assignment(
                    tugas_id,
                    kelas_id,
                    sesi_id,
                    Some("upload"),
                    None,
                    Some(UploadInput::Bytes {
                        data: &bytes,
                        name: &final_name,
                    }),
                    self.sandbox_upload_dir.as_deref(),
                )
                .await;
        }

        let upload = self.upload_input(file_path, file_base64, file_name)?;
        self.lms
            .submit_assignment(
                tugas_id,
                kelas_id,
                sesi_id,
                jenis_tugas,
                link_tugas,
                upload,
                self.sandbox_upload_dir.as_deref(),
            )
            .await
    }

    pub async fn submit_assignment_bytes(
        &self,
        tugas_id: i64,
        kelas_id: i64,
        sesi_id: i64,
        bytes: &[u8],
        filename: &str,
    ) -> Result<Value> {
        let safe_name = sanitize_upload_filename(filename);
        self.lms
            .submit_assignment(
                tugas_id,
                kelas_id,
                sesi_id,
                Some("upload"),
                None,
                Some(UploadInput::Bytes {
                    data: bytes,
                    name: &safe_name,
                }),
                self.sandbox_upload_dir.as_deref(),
            )
            .await
    }

    pub fn upload_input<'a>(
        &self,
        file_path: Option<&'a PathBuf>,
        file_base64: Option<&'a str>,
        file_name: Option<&'a str>,
    ) -> Result<Option<UploadInput<'a>>> {
        if let Some(b64) = file_base64.filter(|s| !s.trim().is_empty()) {
            let name = file_name
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    AppError::Validation(
                        "file_name is required when passing file_base64.".to_owned(),
                    )
                })?;
            return Ok(Some(UploadInput::Base64 { data: b64, name }));
        }
        if let Some(p) = file_path {
            return Ok(Some(UploadInput::Path(p.as_path())));
        }
        Ok(None)
    }
}

pub struct ToolkitManager {
    pub settings: Arc<Settings>,
    pub pg_db: Option<PostgresDatabase>,
    pub local_rag: Option<Arc<SqliteRagStore>>,
    pub drive: Option<Arc<dyn CloudStorageProvider>>,
    runtime: Arc<RwLock<RuntimeSettings>>,
    last_refresh: RwLock<Option<Instant>>,
    toolkits: RwLock<HashMap<i64, Arc<LmsToolkit>>>,
}

impl ToolkitManager {
    pub async fn new(
        settings: Arc<Settings>,
        pg_db: Option<PostgresDatabase>,
        drive: Option<Arc<dyn CloudStorageProvider>>,
    ) -> Result<Self> {
        let mut rt = RuntimeSettings {
            lms_base_url: settings.lms_base_url.clone(),
            siakad_base_url: settings.siakad_base_url.clone(),
            lms_allowed_domains: settings.lms_allowed_domains.clone(),
            gemini_api_key: settings.gemini_api_key.clone(),
            openai_api_key: settings.openai_api_key.clone(),
            ..RuntimeSettings::default()
        };

        let local_rag = if let Some(db) = &pg_db {
            if let Ok(loaded) = db.load_runtime_settings().await {
                rt = loaded;
            }
            None
        } else {
            Some(Arc::new(SqliteRagStore::open(&settings.rag_db_path).await?))
        };

        Ok(Self {
            settings,
            pg_db,
            local_rag,
            drive,
            runtime: Arc::new(RwLock::new(rt)),
            last_refresh: RwLock::new(Some(Instant::now())),
            toolkits: RwLock::new(HashMap::new()),
        })
    }

    pub async fn refresh_settings_if_stale(&self) {
        let Some(db) = &self.pg_db else {
            return;
        };
        let is_stale = {
            let guard = self.last_refresh.read().await;
            guard.is_none_or(|t| t.elapsed() >= SETTINGS_REFRESH_INTERVAL)
        };
        if is_stale {
            if let Ok(loaded) = db.load_runtime_settings().await {
                *self.runtime.write().await = loaded;
                *self.last_refresh.write().await = Some(Instant::now());
            }
        }
    }

    pub async fn get_or_create_toolkit(
        &self,
        user_id: i64,
        user_email: &str,
    ) -> Result<Arc<LmsToolkit>> {
        self.refresh_settings_if_stale().await;
        if let Some(existing) = self.toolkits.read().await.get(&user_id) {
            return Ok(Arc::clone(existing));
        }

        let rt = self.runtime.read().await.clone();
        let (session_store, credentials, rag_repo, file_repo): UserRepos =
            if let Some(db) = &self.pg_db {
                (
                    Arc::new(PostgresSessionStore::new(db.clone(), user_id)),
                    Arc::new(PostgresCredentialProvider::new(db.clone(), user_id)),
                    Arc::new(db.clone()),
                    Arc::new(db.clone()),
                )
            } else {
                let rag = self.local_rag.as_ref().ok_or_else(|| {
                    AppError::Internal("Local SQLite RAG store missing.".to_owned())
                })?;
                (
                    Arc::new(FileSessionStore::new(
                        self.settings.lms_session_path.clone(),
                    )),
                    Arc::new(InMemoryCredentialProvider::default()),
                    Arc::clone(rag) as Arc<dyn RagRepository>,
                    Arc::clone(rag) as Arc<dyn LmsFileRepository>,
                )
            };

        let siakad_host = extract_hostname(&rt.siakad_base_url);
        let lms_inertia = Arc::new(InertiaClient::new(
            rt.lms_base_url.clone(),
            None,
            "LMS",
            rt.lms_allowed_domains.clone(),
            rt.request_timeout_seconds,
            Arc::clone(&session_store),
            Some(Arc::clone(&credentials)),
        )?);
        let siakad_inertia = Arc::new(InertiaClient::new(
            rt.siakad_base_url.clone(),
            Some(siakad_host),
            "SIAKAD",
            rt.lms_allowed_domains.clone(),
            rt.request_timeout_seconds,
            Arc::clone(&session_store),
            Some(Arc::clone(&credentials)),
        )?);

        let sandbox_upload_dir = if self.pg_db.is_some() {
            let mut hasher = Sha256::new();
            hasher.update(user_id.to_string().as_bytes());
            let hash = hex::encode(hasher.finalize());
            Some(
                self.settings
                    .lms_download_dir
                    .join(format!("u_{}", &hash[..16])),
            )
        } else {
            None
        };

        let toolkit = Arc::new(LmsToolkit {
            user_id,
            user_email: user_email.to_owned(),
            settings: Arc::clone(&self.settings),
            runtime: Arc::clone(&self.runtime),
            session_store,
            credentials,
            lms: LmsClient::new(lms_inertia),
            siakad: SiakadClient::new(siakad_inertia),
            rag_repo,
            file_repo,
            drive: self.drive.clone(),
            browser_sso: Some(Arc::new(FantocciniFirefoxLauncher)),
            sandbox_upload_dir,
        });

        self.toolkits
            .write()
            .await
            .insert(user_id, Arc::clone(&toolkit));
        Ok(toolkit)
    }

    pub async fn get_local_owner_toolkit(&self) -> Result<Arc<LmsToolkit>> {
        if let Some(db) = &self.pg_db {
            let owner = db.ensure_local_owner().await?;
            self.get_or_create_toolkit(owner.id, &owner.oauth_email)
                .await
        } else {
            self.get_or_create_toolkit(1, "owner@local.mcp").await
        }
    }
}
