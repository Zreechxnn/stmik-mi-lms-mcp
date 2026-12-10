use async_trait::async_trait;
use chrono::{DateTime, Utc};
use crypto::SecretBox;
use domain::{
    AppError, CredentialProvider, JtiReplayStore, LmsFileRecord, LmsFileRepository, NewRagChunk,
    NewRagDocument, OriginSession, PortalSessionStore, RagDocument, RagRepository, Result,
    RuntimeSettings, SearchHit, SearchMode, SessionData, SettingsRepository, UserRecord,
    UserRepository,
};
use serde_json::Value;
use sqlx::{
    PgPool, Row,
    postgres::{PgConnectOptions, PgPoolOptions, PgSslMode},
};
use std::collections::{BTreeMap, HashMap};
use std::str::FromStr;
use std::sync::Arc;

const MIGRATION_001: &str = include_str!("../../../migrations/001_init.sql");
const MIGRATION_002: &str = include_str!("../../../migrations/002_rag.sql");
const MIGRATION_003: &str = include_str!("../../../migrations/003_app_settings_and_rls.sql");
const MIGRATION_004: &str = include_str!("../../../migrations/004_lms_files.sql");
const SCHEMA_ADVISORY_LOCK_ID: i64 = 7_482_910_341;

#[derive(Clone)]
pub struct PostgresDatabase {
    pool: PgPool,
    secret_box: Arc<SecretBox>,
}

impl PostgresDatabase {
    pub async fn connect(
        database_url: &str,
        ssl_mode: &str,
        min_connections: u32,
        max_connections: u32,
        secret_box: Arc<SecretBox>,
    ) -> Result<Self> {
        let mut opts = PgConnectOptions::from_str(database_url)
            .map_err(|e| AppError::Config(format!("Invalid DATABASE_URL: {e}")))?
            .statement_cache_capacity(0);

        opts = match ssl_mode.trim().to_lowercase().as_str() {
            "disable" => opts.ssl_mode(PgSslMode::Disable),
            "prefer" => opts.ssl_mode(PgSslMode::Prefer),
            _ => opts.ssl_mode(PgSslMode::Require),
        };

        let pool = PgPoolOptions::new()
            .min_connections(min_connections)
            .max_connections(max_connections)
            .connect_with(opts)
            .await
            .map_err(|e| AppError::Storage(format!("PostgreSQL connection failed: {e}")))?;

        Ok(Self { pool, secret_box })
    }

    #[must_use]
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    pub async fn sync_schema(&self) -> Result<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| AppError::Storage(format!("Failed to start migration tx: {e}")))?;

        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(SCHEMA_ADVISORY_LOCK_ID)
            .execute(&mut *tx)
            .await
            .map_err(|e| AppError::Storage(format!("Failed to acquire migration lock: {e}")))?;

        for sql in [MIGRATION_001, MIGRATION_002, MIGRATION_003, MIGRATION_004] {
            sqlx::raw_sql(sql)
                .execute(&mut *tx)
                .await
                .map_err(|e| AppError::Storage(format!("Migration failed: {e}")))?;
        }

        tx.commit()
            .await
            .map_err(|e| AppError::Storage(format!("Failed to commit migration tx: {e}")))?;
        Ok(())
    }

    fn password_aad(user_id: i64) -> String {
        format!("mcp_users:{user_id}:lms_password")
    }

    fn session_aad(user_id: i64, db_origin: &str) -> String {
        format!("mcp_portal_sessions:{user_id}:{db_origin}")
    }

    fn setting_aad(key: &str) -> String {
        format!("mcp_app_settings:{key}")
    }

    fn db_origin_key(origin_key: Option<&str>) -> &str {
        origin_key.unwrap_or("lms")
    }
}

#[async_trait]
impl UserRepository for PostgresDatabase {
    async fn upsert_google_user(
        &self,
        oauth_email: &str,
        google_sub: Option<&str>,
        display_name: Option<&str>,
    ) -> Result<UserRecord> {
        let normalized_email = oauth_email.trim().to_lowercase();
        let row = sqlx::query(
            r#"
            INSERT INTO mcp_users (oauth_email, google_sub, display_name, last_login_at)
            VALUES ($1, $2, $3, now())
            ON CONFLICT ((LOWER(oauth_email))) DO UPDATE SET
                google_sub = COALESCE(EXCLUDED.google_sub, mcp_users.google_sub),
                display_name = COALESCE(EXCLUDED.display_name, mcp_users.display_name),
                last_login_at = now(),
                updated_at = now()
            RETURNING id, oauth_email, google_sub, display_name, lms_email,
                      (lms_password_enc IS NOT NULL) AS has_lms_password,
                      credentials_verified_at, created_at, updated_at, last_login_at
            "#,
        )
        .bind(&normalized_email)
        .bind(google_sub)
        .bind(display_name)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| AppError::Storage(format!("Failed to upsert Google user: {e}")))?;

        Ok(map_user_row(&row))
    }

    async fn ensure_local_owner(&self) -> Result<UserRecord> {
        self.upsert_google_user("owner@local.mcp", None, Some("Local Owner"))
            .await
    }

    async fn get_user_by_id(&self, user_id: i64) -> Result<Option<UserRecord>> {
        let row = sqlx::query(
            r#"
            SELECT id, oauth_email, google_sub, display_name, lms_email,
                   (lms_password_enc IS NOT NULL) AS has_lms_password,
                   credentials_verified_at, created_at, updated_at, last_login_at
            FROM mcp_users WHERE id = $1
            "#,
        )
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| AppError::Storage(format!("Failed to fetch user {user_id}: {e}")))?;

        Ok(row.as_ref().map(map_user_row))
    }

    async fn set_lms_credentials(
        &self,
        user_id: i64,
        lms_email: &str,
        lms_password: &str,
    ) -> Result<()> {
        let enc = self
            .secret_box
            .encrypt_text(lms_password, &Self::password_aad(user_id))?;
        sqlx::query(
            r#"
            UPDATE mcp_users
            SET lms_email = $2,
                lms_password_enc = $3,
                credentials_verified_at = now(),
                updated_at = now()
            WHERE id = $1
            "#,
        )
        .bind(user_id)
        .bind(lms_email.trim().to_lowercase())
        .bind(enc)
        .execute(&self.pool)
        .await
        .map_err(|e| AppError::Storage(format!("Failed to save LMS credentials: {e}")))?;
        Ok(())
    }

    async fn get_lms_credentials(&self, user_id: i64) -> Result<(Option<String>, Option<String>)> {
        let row = sqlx::query("SELECT lms_email, lms_password_enc FROM mcp_users WHERE id = $1")
            .bind(user_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| AppError::Storage(format!("Failed to read LMS credentials: {e}")))?;

        let Some(row) = row else {
            return Ok((None, None));
        };
        let email: Option<String> = row.get("lms_email");
        let enc: Option<String> = row.get("lms_password_enc");
        let password = match enc {
            Some(token) => Some(
                self.secret_box
                    .decrypt_text(&token, &Self::password_aad(user_id))?,
            ),
            None => None,
        };
        Ok((email, password))
    }

    async fn clear_lms_credentials(&self, user_id: i64) -> Result<()> {
        sqlx::query(
            r#"
            UPDATE mcp_users
            SET lms_password_enc = NULL,
                credentials_verified_at = NULL,
                updated_at = now()
            WHERE id = $1
            "#,
        )
        .bind(user_id)
        .execute(&self.pool)
        .await
        .map_err(|e| AppError::Storage(format!("Failed to clear LMS credentials: {e}")))?;
        Ok(())
    }
}

#[async_trait]
impl JtiReplayStore for PostgresDatabase {
    async fn consume_jti(&self, kind: &str, jti: &str, expires_at: DateTime<Utc>) -> Result<bool> {
        let res = sqlx::query(
            r#"
            INSERT INTO mcp_oauth_jti_events (kind, jti, expires_at)
            VALUES ($1, $2, $3)
            ON CONFLICT (kind, jti) DO NOTHING
            "#,
        )
        .bind(kind)
        .bind(jti)
        .bind(expires_at)
        .execute(&self.pool)
        .await
        .map_err(|e| AppError::Storage(format!("Failed to record JTI event: {e}")))?;
        Ok(res.rows_affected() > 0)
    }

    async fn is_jti_present(&self, kind: &str, jti: &str) -> Result<bool> {
        let row = sqlx::query(
            "SELECT 1 FROM mcp_oauth_jti_events WHERE kind = $1 AND jti = $2 AND expires_at > now()",
        )
        .bind(kind)
        .bind(jti)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| AppError::Storage(format!("Failed to check JTI event: {e}")))?;
        Ok(row.is_some())
    }

    async fn revoke_jti(&self, jti: &str, expires_at: DateTime<Utc>) -> Result<()> {
        let _ = self.consume_jti("revoked", jti, expires_at).await?;
        Ok(())
    }
}

#[async_trait]
impl SettingsRepository for PostgresDatabase {
    async fn load_runtime_settings(&self) -> Result<RuntimeSettings> {
        let rows =
            sqlx::query("SELECT key, value_text, value_enc, is_secret FROM mcp_app_settings")
                .fetch_all(&self.pool)
                .await
                .map_err(|e| AppError::Storage(format!("Failed to load mcp_app_settings: {e}")))?;

        let mut settings = RuntimeSettings::default();
        for row in rows {
            let key: String = row.get("key");
            let is_secret: bool = row.get("is_secret");
            let value = if is_secret {
                let enc: Option<String> = row.get("value_enc");
                match enc {
                    Some(tok) => self
                        .secret_box
                        .decrypt_text(&tok, &Self::setting_aad(&key))
                        .ok(),
                    None => None,
                }
            } else {
                row.get("value_text")
            };

            let Some(val) = value.filter(|s| !s.trim().is_empty()) else {
                continue;
            };
            match key.as_str() {
                "lms_base_url" => settings.lms_base_url = val,
                "siakad_base_url" => settings.siakad_base_url = val,
                "lms_allowed_domains" => {
                    settings.lms_allowed_domains = val
                        .split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned)
                        .collect();
                }
                "request_timeout_seconds" => {
                    if let Ok(v) = val.parse() {
                        settings.request_timeout_seconds = v;
                    }
                }
                "rag_embedding_provider" => settings.rag_embedding_provider = val,
                "gemini_api_key" => settings.gemini_api_key = Some(val),
                "openai_api_key" => settings.openai_api_key = Some(val),
                "rag_gemini_embedding_model" => settings.rag_gemini_embedding_model = val,
                "rag_openai_embedding_model" => settings.rag_openai_embedding_model = val,
                "rag_embedding_dimensions" => {
                    if let Ok(v) = val.parse() {
                        settings.rag_embedding_dimensions = v;
                    }
                }
                "rag_ocr_enabled" => settings.rag_ocr_enabled = val.eq_ignore_ascii_case("true"),
                "rag_gemini_ocr_model" => settings.rag_gemini_ocr_model = val,
                "rag_openai_ocr_model" => settings.rag_openai_ocr_model = val,
                "rag_max_file_bytes" => {
                    if let Ok(v) = val.parse() {
                        settings.rag_max_file_bytes = v;
                    }
                }
                "rag_max_docs_per_user" => {
                    if let Ok(v) = val.parse() {
                        settings.rag_max_docs_per_user = v;
                    }
                }
                "rag_max_chunks_per_user" => {
                    if let Ok(v) = val.parse() {
                        settings.rag_max_chunks_per_user = v;
                    }
                }
                _ => {}
            }
        }
        Ok(settings)
    }

    async fn list_settings_masked(
        &self,
    ) -> Result<Vec<(String, Option<String>, bool, Option<String>)>> {
        let rows = sqlx::query(
            "SELECT key, value_text, value_enc, is_secret, description FROM mcp_app_settings ORDER BY key",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| AppError::Storage(format!("Failed to list settings: {e}")))?;

        Ok(rows
            .into_iter()
            .map(|r| {
                let key: String = r.get("key");
                let is_secret: bool = r.get("is_secret");
                let desc: Option<String> = r.get("description");
                let display = if is_secret {
                    let has_enc: Option<String> = r.get("value_enc");
                    has_enc.map(|_| "<set>".to_owned())
                } else {
                    r.get("value_text")
                };
                (key, display, is_secret, desc)
            })
            .collect())
    }

    async fn set_setting(&self, key: &str, value: &str, is_secret: bool) -> Result<()> {
        if is_secret {
            let enc = self
                .secret_box
                .encrypt_text(value, &Self::setting_aad(key))?;
            sqlx::query(
                r#"
                INSERT INTO mcp_app_settings (key, value_text, value_enc, is_secret, updated_at)
                VALUES ($1, NULL, $2, true, now())
                ON CONFLICT (key) DO UPDATE SET
                    value_text = NULL,
                    value_enc = EXCLUDED.value_enc,
                    is_secret = true,
                    updated_at = now()
                "#,
            )
            .bind(key)
            .bind(enc)
            .execute(&self.pool)
            .await
            .map_err(|e| AppError::Storage(format!("Failed to set secret setting '{key}': {e}")))?;
        } else {
            sqlx::query(
                r#"
                INSERT INTO mcp_app_settings (key, value_text, value_enc, is_secret, updated_at)
                VALUES ($1, $2, NULL, false, now())
                ON CONFLICT (key) DO UPDATE SET
                    value_text = EXCLUDED.value_text,
                    value_enc = NULL,
                    is_secret = false,
                    updated_at = now()
                "#,
            )
            .bind(key)
            .bind(value)
            .execute(&self.pool)
            .await
            .map_err(|e| AppError::Storage(format!("Failed to set setting '{key}': {e}")))?;
        }
        Ok(())
    }
}

#[async_trait]
impl RagRepository for PostgresDatabase {
    async fn find_by_source_key(
        &self,
        user_id: i64,
        source_key: &str,
    ) -> Result<Option<RagDocument>> {
        let row =
            sqlx::query("SELECT * FROM mcp_rag_documents WHERE user_id = $1 AND source_key = $2")
                .bind(user_id)
                .bind(source_key)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| AppError::Storage(format!("Failed to query RAG document: {e}")))?;
        Ok(row.as_ref().map(map_rag_doc_row))
    }

    async fn upsert_document_with_chunks(
        &self,
        doc: NewRagDocument,
        chunks: Vec<NewRagChunk>,
    ) -> Result<RagDocument> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| AppError::Storage(format!("Failed to begin RAG tx: {e}")))?;

        let row = sqlx::query(
            r#"
            INSERT INTO mcp_rag_documents (
                user_id, source_key, kelas_id, course_name, sesi_number, source_kind,
                title, filename, source_url, content_sha256, mime_type, char_count,
                chunk_count, page_count, extraction_method, embedding_model, metadata
            )
            VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)
            ON CONFLICT (user_id, source_key) DO UPDATE SET
                kelas_id = EXCLUDED.kelas_id,
                course_name = EXCLUDED.course_name,
                sesi_number = EXCLUDED.sesi_number,
                source_kind = EXCLUDED.source_kind,
                title = EXCLUDED.title,
                filename = EXCLUDED.filename,
                source_url = EXCLUDED.source_url,
                content_sha256 = EXCLUDED.content_sha256,
                mime_type = EXCLUDED.mime_type,
                char_count = EXCLUDED.char_count,
                chunk_count = EXCLUDED.chunk_count,
                page_count = EXCLUDED.page_count,
                extraction_method = EXCLUDED.extraction_method,
                embedding_model = EXCLUDED.embedding_model,
                metadata = EXCLUDED.metadata,
                updated_at = now()
            RETURNING *
            "#,
        )
        .bind(doc.user_id)
        .bind(&doc.source_key)
        .bind(doc.kelas_id)
        .bind(&doc.course_name)
        .bind(doc.sesi_number)
        .bind(&doc.source_kind)
        .bind(&doc.title)
        .bind(&doc.filename)
        .bind(&doc.source_url)
        .bind(&doc.content_sha256)
        .bind(&doc.mime_type)
        .bind(doc.char_count)
        .bind(doc.chunk_count)
        .bind(doc.page_count)
        .bind(&doc.extraction_method)
        .bind(&doc.embedding_model)
        .bind(&doc.metadata)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| AppError::Storage(format!("Failed to upsert RAG document: {e}")))?;

        let saved_doc = map_rag_doc_row(&row);
        sqlx::query("DELETE FROM mcp_rag_chunks WHERE document_id = $1")
            .bind(saved_doc.id)
            .execute(&mut *tx)
            .await
            .map_err(|e| AppError::Storage(format!("Failed to clear old chunks: {e}")))?;

        for chunk in chunks {
            let vec_literal = chunk.embedding.as_ref().map(|v| format_pgvector(v));
            sqlx::query(
                r#"
                INSERT INTO mcp_rag_chunks (
                    document_id, user_id, chunk_index, page_label, content,
                    embedding, embedding_model, metadata
                )
                VALUES ($1, $2, $3, $4, $5, $6::vector, $7, $8)
                "#,
            )
            .bind(saved_doc.id)
            .bind(doc.user_id)
            .bind(chunk.chunk_index)
            .bind(&chunk.page_label)
            .bind(&chunk.content)
            .bind(vec_literal)
            .bind(&chunk.embedding_model)
            .bind(&chunk.metadata)
            .execute(&mut *tx)
            .await
            .map_err(|e| AppError::Storage(format!("Failed to insert RAG chunk: {e}")))?;
        }

        tx.commit()
            .await
            .map_err(|e| AppError::Storage(format!("Failed to commit RAG tx: {e}")))?;

        Ok(saved_doc)
    }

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
    ) -> Result<Vec<SearchHit>> {
        let candidate_limit = (limit * 4).max(20) as i64;
        let mut rrf_scores: HashMap<i64, f64> = HashMap::new();
        let mut rows_by_chunk: HashMap<i64, SearchHit> = HashMap::new();

        if matches!(mode, SearchMode::Hybrid | SearchMode::Vector) {
            if let Some(vec) = query_embedding {
                let vec_lit = format_pgvector(vec);
                let vec_rows = sqlx::query(
                    r#"
                    SELECT c.id AS chunk_id, c.document_id, c.chunk_index, c.page_label, c.content,
                           d.source_kind, d.title, d.filename, d.kelas_id, d.course_name, d.sesi_number
                    FROM mcp_rag_chunks c
                    JOIN mcp_rag_documents d ON d.id = c.document_id
                    WHERE c.user_id = $1
                      AND c.embedding IS NOT NULL
                      AND ($2::bigint IS NULL OR d.kelas_id = $2)
                      AND ($3::text IS NULL OR d.source_kind = $3)
                    ORDER BY c.embedding <=> $4::vector
                    LIMIT $5
                    "#,
                )
                .bind(user_id)
                .bind(kelas_id)
                .bind(source_kind)
                .bind(vec_lit)
                .bind(candidate_limit)
                .fetch_all(&self.pool)
                .await
                .map_err(|e| AppError::Storage(format!("Vector search failed: {e}")))?;

                for (rank, r) in vec_rows.iter().enumerate() {
                    let hit = map_search_hit(r);
                    let id = hit.chunk_id;
                    *rrf_scores.entry(id).or_default() += 0.6 / (60.0 + (rank + 1) as f64);
                    rows_by_chunk.entry(id).or_insert(hit);
                }
            }
        }

        if matches!(mode, SearchMode::Hybrid | SearchMode::Keyword) {
            let kw_rows = sqlx::query(
                r#"
                SELECT c.id AS chunk_id, c.document_id, c.chunk_index, c.page_label, c.content,
                       d.source_kind, d.title, d.filename, d.kelas_id, d.course_name, d.sesi_number
                FROM mcp_rag_chunks c
                JOIN mcp_rag_documents d ON d.id = c.document_id
                WHERE c.user_id = $1
                  AND ($2::bigint IS NULL OR d.kelas_id = $2)
                  AND ($3::text IS NULL OR d.source_kind = $3)
                  AND (
                      c.ts_content @@ websearch_to_tsquery('indonesian', $4)
                      OR c.ts_content @@ websearch_to_tsquery('simple', $4)
                      OR c.content ILIKE '%' || $4 || '%'
                  )
                ORDER BY ts_rank_cd(c.ts_content, websearch_to_tsquery('indonesian', $4)) DESC
                LIMIT $5
                "#,
            )
            .bind(user_id)
            .bind(kelas_id)
            .bind(source_kind)
            .bind(query)
            .bind(candidate_limit)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| AppError::Storage(format!("Keyword search failed: {e}")))?;

            for (rank, r) in kw_rows.iter().enumerate() {
                let hit = map_search_hit(r);
                let id = hit.chunk_id;
                *rrf_scores.entry(id).or_default() += 0.4 / (60.0 + (rank + 1) as f64);
                rows_by_chunk.entry(id).or_insert(hit);
            }
        }

        let mut ranked: Vec<SearchHit> = rows_by_chunk
            .into_iter()
            .map(|(id, mut hit)| {
                hit.score = rrf_scores.get(&id).copied().unwrap_or(0.0);
                hit
            })
            .collect();
        ranked.sort_by(|a, b| b.score.total_cmp(&a.score));
        ranked.truncate(limit);

        if include_neighbors {
            for hit in &mut ranked {
                let neighbor_rows = sqlx::query(
                    r#"
                    SELECT content FROM mcp_rag_chunks
                    WHERE document_id = $1 AND chunk_index IN ($2, $3)
                    ORDER BY chunk_index
                    "#,
                )
                .bind(hit.document_id)
                .bind(hit.chunk_index - 1)
                .bind(hit.chunk_index + 1)
                .fetch_all(&self.pool)
                .await
                .unwrap_or_default();
                hit.neighbors = neighbor_rows
                    .into_iter()
                    .map(|r| r.get::<String, _>("content"))
                    .collect();
            }
        }

        Ok(ranked)
    }

    async fn list_documents(&self, user_id: i64, limit: i64) -> Result<Vec<RagDocument>> {
        let rows = sqlx::query(
            "SELECT * FROM mcp_rag_documents WHERE user_id = $1 ORDER BY updated_at DESC LIMIT $2",
        )
        .bind(user_id)
        .bind(limit)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| AppError::Storage(format!("Failed to list RAG documents: {e}")))?;
        Ok(rows.iter().map(map_rag_doc_row).collect())
    }

    async fn count_user_usage(&self, user_id: i64) -> Result<(i64, i64)> {
        let row = sqlx::query(
            r#"
            SELECT
                (SELECT COUNT(*) FROM mcp_rag_documents WHERE user_id = $1) AS doc_count,
                (SELECT COUNT(*) FROM mcp_rag_chunks WHERE user_id = $1) AS chunk_count
            "#,
        )
        .bind(user_id)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| AppError::Storage(format!("Failed to count RAG usage: {e}")))?;
        Ok((row.get("doc_count"), row.get("chunk_count")))
    }

    async fn delete_document(&self, user_id: i64, document_id: i64) -> Result<u64> {
        let res = sqlx::query("DELETE FROM mcp_rag_documents WHERE user_id = $1 AND id = $2")
            .bind(user_id)
            .bind(document_id)
            .execute(&self.pool)
            .await
            .map_err(|e| AppError::Storage(format!("Failed to delete RAG document: {e}")))?;
        Ok(res.rows_affected())
    }

    async fn delete_by_kelas(&self, user_id: i64, kelas_id: i64) -> Result<u64> {
        let res = sqlx::query("DELETE FROM mcp_rag_documents WHERE user_id = $1 AND kelas_id = $2")
            .bind(user_id)
            .bind(kelas_id)
            .execute(&self.pool)
            .await
            .map_err(|e| AppError::Storage(format!("Failed to delete kelas RAG documents: {e}")))?;
        Ok(res.rows_affected())
    }

    async fn clear_all(&self, user_id: i64) -> Result<u64> {
        let res = sqlx::query("DELETE FROM mcp_rag_documents WHERE user_id = $1")
            .bind(user_id)
            .execute(&self.pool)
            .await
            .map_err(|e| AppError::Storage(format!("Failed to clear RAG documents: {e}")))?;
        Ok(res.rows_affected())
    }
}

pub struct PostgresSessionStore {
    db: PostgresDatabase,
    user_id: i64,
}

impl PostgresSessionStore {
    #[must_use]
    pub fn new(db: PostgresDatabase, user_id: i64) -> Self {
        Self { db, user_id }
    }
}

#[async_trait]
impl PortalSessionStore for PostgresSessionStore {
    async fn load(&self) -> Result<SessionData> {
        let rows = sqlx::query(
            "SELECT origin_key, cookies_enc, inertia_version FROM mcp_portal_sessions WHERE user_id = $1",
        )
        .bind(self.user_id)
        .fetch_all(&self.db.pool)
        .await
        .map_err(|e| AppError::Storage(format!("Failed to load portal sessions: {e}")))?;

        let mut data = SessionData::default();
        for row in rows {
            let db_origin: String = row.get("origin_key");
            let enc: String = row.get("cookies_enc");
            let version: Option<String> = row.get("inertia_version");
            let aad = PostgresDatabase::session_aad(self.user_id, &db_origin);
            let cookies: BTreeMap<String, String> = self
                .db
                .secret_box
                .decrypt_json(&enc, &aad)
                .unwrap_or_default();

            if db_origin == "lms" {
                data.cookies = cookies;
                data.inertia_version = version;
            } else {
                data.origins.insert(
                    db_origin,
                    OriginSession {
                        cookies,
                        inertia_version: version,
                    },
                );
            }
        }
        Ok(data)
    }

    async fn update_origin(
        &self,
        origin_key: Option<&str>,
        cookies: BTreeMap<String, String>,
        inertia_version: Option<String>,
    ) -> Result<SessionData> {
        let db_origin = PostgresDatabase::db_origin_key(origin_key);
        if cookies.is_empty() && inertia_version.is_none() {
            sqlx::query("DELETE FROM mcp_portal_sessions WHERE user_id = $1 AND origin_key = $2")
                .bind(self.user_id)
                .bind(db_origin)
                .execute(&self.db.pool)
                .await
                .map_err(|e| AppError::Storage(format!("Failed to delete portal session: {e}")))?;
        } else {
            let aad = PostgresDatabase::session_aad(self.user_id, db_origin);
            let enc = self.db.secret_box.encrypt_json(&cookies, &aad)?;
            sqlx::query(
                r#"
                INSERT INTO mcp_portal_sessions (user_id, origin_key, cookies_enc, inertia_version, updated_at)
                VALUES ($1, $2, $3, $4, now())
                ON CONFLICT (user_id, origin_key) DO UPDATE SET
                    cookies_enc = EXCLUDED.cookies_enc,
                    inertia_version = EXCLUDED.inertia_version,
                    updated_at = now()
                "#,
            )
            .bind(self.user_id)
            .bind(db_origin)
            .bind(enc)
            .bind(inertia_version)
            .execute(&self.db.pool)
            .await
            .map_err(|e| AppError::Storage(format!("Failed to save portal session: {e}")))?;
        }
        self.load().await
    }

    async fn clear(&self) -> Result<()> {
        sqlx::query("DELETE FROM mcp_portal_sessions WHERE user_id = $1")
            .bind(self.user_id)
            .execute(&self.db.pool)
            .await
            .map_err(|e| AppError::Storage(format!("Failed to clear portal sessions: {e}")))?;
        Ok(())
    }
}

pub struct PostgresCredentialProvider {
    db: PostgresDatabase,
    user_id: i64,
}

impl PostgresCredentialProvider {
    #[must_use]
    pub fn new(db: PostgresDatabase, user_id: i64) -> Self {
        Self { db, user_id }
    }
}

#[async_trait]
impl CredentialProvider for PostgresCredentialProvider {
    async fn default_email(&self) -> Result<Option<String>> {
        let (email, _) = self.db.get_lms_credentials(self.user_id).await?;
        Ok(email)
    }

    async fn has_credentials(&self) -> Result<bool> {
        let (email, password) = self.db.get_lms_credentials(self.user_id).await?;
        Ok(email.is_some() && password.is_some())
    }

    async fn get_credentials(&self) -> Result<(Option<String>, Option<String>)> {
        self.db.get_lms_credentials(self.user_id).await
    }

    async fn save_credentials(&self, email: &str, password: &str) -> Result<()> {
        self.db
            .set_lms_credentials(self.user_id, email, password)
            .await
    }

    async fn clear_credentials(&self) -> Result<()> {
        self.db.clear_lms_credentials(self.user_id).await
    }
}

fn format_pgvector(vec: &[f32]) -> String {
    let inner: Vec<String> = vec.iter().map(|v| format!("{v:.6}")).collect();
    format!("[{}]", inner.join(","))
}

fn map_user_row(row: &sqlx::postgres::PgRow) -> UserRecord {
    UserRecord {
        id: row.get("id"),
        oauth_email: row.get("oauth_email"),
        google_sub: row.get("google_sub"),
        display_name: row.get("display_name"),
        lms_email: row.get("lms_email"),
        has_lms_password: row.get("has_lms_password"),
        credentials_verified_at: row.get("credentials_verified_at"),
        created_at: row.get("created_at"),
        updated_at: row.get("updated_at"),
        last_login_at: row.get("last_login_at"),
    }
}

fn map_rag_doc_row(row: &sqlx::postgres::PgRow) -> RagDocument {
    RagDocument {
        id: row.get("id"),
        user_id: row.get("user_id"),
        source_key: row.get("source_key"),
        kelas_id: row.get("kelas_id"),
        course_name: row.get("course_name"),
        sesi_number: row.get("sesi_number"),
        source_kind: row.get("source_kind"),
        title: row.get("title"),
        filename: row.get("filename"),
        source_url: row.get("source_url"),
        content_sha256: row.get("content_sha256"),
        mime_type: row.get("mime_type"),
        char_count: row.get("char_count"),
        chunk_count: row.get("chunk_count"),
        page_count: row.get("page_count"),
        extraction_method: row.get("extraction_method"),
        embedding_model: row.get("embedding_model"),
        metadata: row.get::<Value, _>("metadata"),
        created_at: row.get("created_at"),
        updated_at: row.get("updated_at"),
    }
}

fn map_search_hit(row: &sqlx::postgres::PgRow) -> SearchHit {
    SearchHit {
        document_id: row.get("document_id"),
        chunk_id: row.get("chunk_id"),
        chunk_index: row.get("chunk_index"),
        source_kind: row.get("source_kind"),
        title: row.get("title"),
        filename: row.get("filename"),
        kelas_id: row.get("kelas_id"),
        course_name: row.get("course_name"),
        sesi_number: row.get("sesi_number"),
        page_label: row.get("page_label"),
        content: row.get("content"),
        score: 0.0,
        neighbors: Vec::new(),
    }
}

#[async_trait]
impl LmsFileRepository for PostgresDatabase {
    async fn save_file_url(
        &self,
        user_id: i64,
        file_url: &str,
        filename: &str,
        kelas_id: Option<i64>,
        sesi_number: Option<i32>,
        source_kind: Option<&str>,
        source_portal: &str,
    ) -> Result<LmsFileRecord> {
        let row = sqlx::query(
            r#"
            INSERT INTO mcp_lms_files (
                user_id, kelas_id, sesi_number, source_kind, source_portal, filename, file_url
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7)
            ON CONFLICT (user_id, file_url) DO UPDATE
            SET kelas_id = COALESCE(EXCLUDED.kelas_id, mcp_lms_files.kelas_id),
                sesi_number = COALESCE(EXCLUDED.sesi_number, mcp_lms_files.sesi_number),
                source_kind = COALESCE(EXCLUDED.source_kind, mcp_lms_files.source_kind),
                source_portal = EXCLUDED.source_portal,
                filename = EXCLUDED.filename,
                updated_at = now()
            RETURNING id, user_id, kelas_id, sesi_number, source_kind, source_portal, filename, file_url
            "#,
        )
        .bind(user_id)
        .bind(kelas_id)
        .bind(sesi_number)
        .bind(source_kind)
        .bind(source_portal)
        .bind(filename)
        .bind(file_url)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| AppError::Storage(format!("Failed to save LMS file URL: {e}")))?;

        Ok(LmsFileRecord {
            id: row.get("id"),
            user_id: row.get("user_id"),
            kelas_id: row.get("kelas_id"),
            sesi_number: row.get("sesi_number"),
            source_kind: row.get("source_kind"),
            source_portal: row.get("source_portal"),
            filename: row.get("filename"),
            file_url: row.get("file_url"),
        })
    }

    async fn list_file_urls(
        &self,
        user_id: i64,
        kelas_id: Option<i64>,
        limit: i64,
    ) -> Result<Vec<LmsFileRecord>> {
        let rows = if let Some(kid) = kelas_id {
            sqlx::query(
                r#"
                SELECT id, user_id, kelas_id, sesi_number, source_kind, source_portal, filename, file_url
                FROM mcp_lms_files
                WHERE user_id = $1 AND kelas_id = $2
                ORDER BY updated_at DESC
                LIMIT $3
                "#,
            )
            .bind(user_id)
            .bind(kid)
            .bind(limit)
            .fetch_all(&self.pool)
            .await
        } else {
            sqlx::query(
                r#"
                SELECT id, user_id, kelas_id, sesi_number, source_kind, source_portal, filename, file_url
                FROM mcp_lms_files
                WHERE user_id = $1
                ORDER BY updated_at DESC
                LIMIT $2
                "#,
            )
            .bind(user_id)
            .bind(limit)
            .fetch_all(&self.pool)
            .await
        }
        .map_err(|e| AppError::Storage(format!("Failed to list LMS file URLs: {e}")))?;

        Ok(rows
            .into_iter()
            .map(|r| LmsFileRecord {
                id: r.get("id"),
                user_id: r.get("user_id"),
                kelas_id: r.get("kelas_id"),
                sesi_number: r.get("sesi_number"),
                source_kind: r.get("source_kind"),
                source_portal: r.get("source_portal"),
                filename: r.get("filename"),
                file_url: r.get("file_url"),
            })
            .collect())
    }
}
