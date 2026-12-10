use async_trait::async_trait;
use chrono::Utc;
use domain::{
    AppError, CredentialProvider, LmsFileRecord, LmsFileRepository, NewRagChunk, NewRagDocument,
    PortalSessionStore, RagDocument, RagRepository, Result, SearchHit, SearchMode, SessionData,
};
use serde_json::Value;
use sqlx::{
    Row, SqlitePool,
    sqlite::{SqliteConnectOptions, SqlitePoolOptions},
};
use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use tokio::sync::Mutex;

pub struct FileSessionStore {
    path: PathBuf,
    lock: Mutex<()>,
}

impl FileSessionStore {
    #[must_use]
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            lock: Mutex::new(()),
        }
    }
}

#[async_trait]
impl PortalSessionStore for FileSessionStore {
    async fn load(&self) -> Result<SessionData> {
        let _guard = self.lock.lock().await;
        if !self.path.exists() {
            return Ok(SessionData::default());
        }
        let raw = std::fs::read_to_string(&self.path).unwrap_or_default();
        Ok(serde_json::from_str(&raw).unwrap_or_default())
    }

    async fn update_origin(
        &self,
        origin_key: Option<&str>,
        cookies: BTreeMap<String, String>,
        inertia_version: Option<String>,
    ) -> Result<SessionData> {
        let _guard = self.lock.lock().await;
        let current = if self.path.exists() {
            let raw = std::fs::read_to_string(&self.path).unwrap_or_default();
            serde_json::from_str(&raw).unwrap_or_default()
        } else {
            SessionData::default()
        };

        let mut updated = current.with_origin(origin_key, cookies, inertia_version);
        updated.updated_at = Utc::now().to_rfc3339();

        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| AppError::Storage(format!("Failed to create session dir: {e}")))?;
        }
        let serialized = serde_json::to_string_pretty(&updated)
            .map_err(|e| AppError::Storage(format!("Failed to serialize session: {e}")))?;

        let parent = self.path.parent().unwrap_or_else(|| Path::new("."));
        let mut tmp = tempfile::NamedTempFile::new_in(parent)
            .map_err(|e| AppError::Storage(format!("Failed to create temp session file: {e}")))?;
        tmp.write_all(serialized.as_bytes())
            .map_err(|e| AppError::Storage(format!("Failed to write temp session file: {e}")))?;
        tmp.persist(&self.path)
            .map_err(|e| AppError::Storage(format!("Failed to persist session file: {e}")))?;

        Ok(updated)
    }

    async fn clear(&self) -> Result<()> {
        let _guard = self.lock.lock().await;
        if self.path.exists() {
            std::fs::remove_file(&self.path)
                .map_err(|e| AppError::Storage(format!("Failed to remove session file: {e}")))?;
        }
        Ok(())
    }
}

#[derive(Default)]
pub struct InMemoryCredentialProvider {
    state: Mutex<(Option<String>, Option<String>)>,
}

impl InMemoryCredentialProvider {
    #[must_use]
    pub fn new(email: Option<String>, password: Option<String>) -> Self {
        let clean_email = email
            .map(|e| e.trim().to_lowercase())
            .filter(|e| !e.is_empty());
        let clean_pass = password.filter(|p| !p.is_empty());
        Self {
            state: Mutex::new((clean_email, clean_pass)),
        }
    }
}

#[async_trait]
impl CredentialProvider for InMemoryCredentialProvider {
    async fn default_email(&self) -> Result<Option<String>> {
        Ok(self.state.lock().await.0.clone())
    }

    async fn has_credentials(&self) -> Result<bool> {
        let guard = self.state.lock().await;
        Ok(guard.0.is_some() && guard.1.is_some())
    }

    async fn get_credentials(&self) -> Result<(Option<String>, Option<String>)> {
        Ok(self.state.lock().await.clone())
    }

    async fn save_credentials(&self, email: &str, password: &str) -> Result<()> {
        let mut guard = self.state.lock().await;
        *guard = (Some(email.trim().to_lowercase()), Some(password.to_owned()));
        Ok(())
    }

    async fn clear_credentials(&self) -> Result<()> {
        self.state.lock().await.1 = None;
        Ok(())
    }
}

#[derive(Clone)]
pub struct SqliteRagStore {
    pool: SqlitePool,
}

impl SqliteRagStore {
    pub async fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| AppError::Storage(format!("Failed to create SQLite dir: {e}")))?;
        }
        let opts = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true);
        let pool = SqlitePoolOptions::new()
            .max_connections(4)
            .connect_with(opts)
            .await
            .map_err(|e| AppError::Storage(format!("Failed to open SQLite RAG DB: {e}")))?;

        sqlx::raw_sql(
            r#"
            PRAGMA foreign_keys = ON;
            CREATE TABLE IF NOT EXISTS rag_documents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                source_key TEXT NOT NULL,
                kelas_id INTEGER,
                course_name TEXT,
                sesi_number INTEGER,
                source_kind TEXT NOT NULL,
                title TEXT NOT NULL,
                filename TEXT NOT NULL,
                source_url TEXT,
                content_sha256 TEXT NOT NULL,
                mime_type TEXT,
                char_count INTEGER NOT NULL,
                chunk_count INTEGER NOT NULL,
                page_count INTEGER,
                extraction_method TEXT NOT NULL,
                embedding_model TEXT,
                metadata TEXT NOT NULL DEFAULT '{}',
                created_at TEXT NOT NULL DEFAULT (datetime('now')),
                updated_at TEXT NOT NULL DEFAULT (datetime('now')),
                UNIQUE (user_id, source_key)
            );
            CREATE TABLE IF NOT EXISTS rag_chunks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                document_id INTEGER NOT NULL REFERENCES rag_documents(id) ON DELETE CASCADE,
                user_id INTEGER NOT NULL,
                chunk_index INTEGER NOT NULL,
                page_label TEXT,
                content TEXT NOT NULL,
                metadata TEXT NOT NULL DEFAULT '{}',
                UNIQUE (document_id, chunk_index)
            );
            CREATE VIRTUAL TABLE IF NOT EXISTS rag_chunks_fts USING fts5(
                content,
                content='rag_chunks',
                content_rowid='id'
            );
            CREATE TRIGGER IF NOT EXISTS rag_chunks_ai AFTER INSERT ON rag_chunks BEGIN
                INSERT INTO rag_chunks_fts(rowid, content) VALUES (new.id, new.content);
            END;
            CREATE TRIGGER IF NOT EXISTS rag_chunks_ad AFTER DELETE ON rag_chunks BEGIN
                INSERT INTO rag_chunks_fts(rag_chunks_fts, rowid, content) VALUES ('delete', old.id, old.content);
            END;
            CREATE TABLE IF NOT EXISTS mcp_lms_files (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                kelas_id INTEGER,
                sesi_number INTEGER,
                source_kind TEXT,
                source_portal TEXT NOT NULL DEFAULT 'lms',
                filename TEXT NOT NULL,
                file_url TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT (datetime('now')),
                updated_at TEXT NOT NULL DEFAULT (datetime('now')),
                UNIQUE (user_id, file_url)
            );
            "#,
        )
        .execute(&pool)
        .await
        .map_err(|e| AppError::Storage(format!("Failed to init SQLite RAG schema: {e}")))?;

        Ok(Self { pool })
    }
}

#[async_trait]
impl RagRepository for SqliteRagStore {
    async fn find_by_source_key(
        &self,
        user_id: i64,
        source_key: &str,
    ) -> Result<Option<RagDocument>> {
        let row = sqlx::query("SELECT * FROM rag_documents WHERE user_id = ?1 AND source_key = ?2")
            .bind(user_id)
            .bind(source_key)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| AppError::Storage(format!("SQLite query failed: {e}")))?;
        Ok(row.as_ref().map(map_sqlite_doc))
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
            .map_err(|e| AppError::Storage(format!("SQLite begin failed: {e}")))?;

        let meta_str = serde_json::to_string(&doc.metadata).unwrap_or_else(|_| "{}".to_owned());
        sqlx::query(
            r#"
            INSERT INTO rag_documents (
                user_id, source_key, kelas_id, course_name, sesi_number, source_kind,
                title, filename, source_url, content_sha256, mime_type, char_count,
                chunk_count, page_count, extraction_method, embedding_model, metadata
            )
            VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17)
            ON CONFLICT (user_id, source_key) DO UPDATE SET
                kelas_id = excluded.kelas_id,
                course_name = excluded.course_name,
                sesi_number = excluded.sesi_number,
                source_kind = excluded.source_kind,
                title = excluded.title,
                filename = excluded.filename,
                source_url = excluded.source_url,
                content_sha256 = excluded.content_sha256,
                mime_type = excluded.mime_type,
                char_count = excluded.char_count,
                chunk_count = excluded.chunk_count,
                page_count = excluded.page_count,
                extraction_method = excluded.extraction_method,
                embedding_model = excluded.embedding_model,
                metadata = excluded.metadata,
                updated_at = datetime('now')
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
        .bind(&meta_str)
        .execute(&mut *tx)
        .await
        .map_err(|e| AppError::Storage(format!("SQLite upsert failed: {e}")))?;

        let row = sqlx::query("SELECT * FROM rag_documents WHERE user_id = ?1 AND source_key = ?2")
            .bind(doc.user_id)
            .bind(&doc.source_key)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| AppError::Storage(format!("SQLite fetch failed: {e}")))?;
        let saved = map_sqlite_doc(&row);

        sqlx::query("DELETE FROM rag_chunks WHERE document_id = ?1")
            .bind(saved.id)
            .execute(&mut *tx)
            .await
            .map_err(|e| AppError::Storage(format!("SQLite clear chunks failed: {e}")))?;

        for chunk in chunks {
            let cmeta = serde_json::to_string(&chunk.metadata).unwrap_or_else(|_| "{}".to_owned());
            sqlx::query(
                "INSERT INTO rag_chunks (document_id, user_id, chunk_index, page_label, content, metadata) VALUES (?1,?2,?3,?4,?5,?6)",
            )
            .bind(saved.id)
            .bind(doc.user_id)
            .bind(chunk.chunk_index)
            .bind(&chunk.page_label)
            .bind(&chunk.content)
            .bind(cmeta)
            .execute(&mut *tx)
            .await
            .map_err(|e| AppError::Storage(format!("SQLite insert chunk failed: {e}")))?;
        }

        tx.commit()
            .await
            .map_err(|e| AppError::Storage(format!("SQLite commit failed: {e}")))?;
        Ok(saved)
    }

    async fn search(
        &self,
        user_id: i64,
        query: &str,
        _query_embedding: Option<&[f32]>,
        _mode: SearchMode,
        limit: usize,
        kelas_id: Option<i64>,
        source_kind: Option<&str>,
        include_neighbors: bool,
    ) -> Result<Vec<SearchHit>> {
        let safe_q = query.replace('"', "\"\"");
        let fts_query = format!("\"{safe_q}\"");
        let rows = sqlx::query(
            r#"
            SELECT c.id AS chunk_id, c.document_id, c.chunk_index, c.page_label, c.content,
                   d.source_kind, d.title, d.filename, d.kelas_id, d.course_name, d.sesi_number,
                   bm25(rag_chunks_fts) AS rank_score
            FROM rag_chunks_fts f
            JOIN rag_chunks c ON c.id = f.rowid
            JOIN rag_documents d ON d.id = c.document_id
            WHERE rag_chunks_fts MATCH ?1
              AND c.user_id = ?2
              AND (?3 IS NULL OR d.kelas_id = ?3)
              AND (?4 IS NULL OR d.source_kind = ?4)
            ORDER BY rank_score
            LIMIT ?5
            "#,
        )
        .bind(fts_query)
        .bind(user_id)
        .bind(kelas_id)
        .bind(source_kind)
        .bind(limit as i64)
        .fetch_all(&self.pool)
        .await
        .unwrap_or_default();

        let mut hits: Vec<SearchHit> = rows
            .into_iter()
            .map(|r| SearchHit {
                document_id: r.get("document_id"),
                chunk_id: r.get("chunk_id"),
                chunk_index: r.get("chunk_index"),
                source_kind: r.get("source_kind"),
                title: r.get("title"),
                filename: r.get("filename"),
                kelas_id: r.get("kelas_id"),
                course_name: r.get("course_name"),
                sesi_number: r.get("sesi_number"),
                page_label: r.get("page_label"),
                content: r.get("content"),
                score: -r.get::<f64, _>("rank_score"),
                neighbors: Vec::new(),
            })
            .collect();

        if include_neighbors {
            for hit in &mut hits {
                let n_rows = sqlx::query(
                    "SELECT content FROM rag_chunks WHERE document_id = ?1 AND chunk_index IN (?2, ?3) ORDER BY chunk_index",
                )
                .bind(hit.document_id)
                .bind(hit.chunk_index - 1)
                .bind(hit.chunk_index + 1)
                .fetch_all(&self.pool)
                .await
                .unwrap_or_default();
                hit.neighbors = n_rows.into_iter().map(|r| r.get("content")).collect();
            }
        }
        Ok(hits)
    }

    async fn list_documents(&self, user_id: i64, limit: i64) -> Result<Vec<RagDocument>> {
        let rows = sqlx::query(
            "SELECT * FROM rag_documents WHERE user_id = ?1 ORDER BY updated_at DESC LIMIT ?2",
        )
        .bind(user_id)
        .bind(limit)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| AppError::Storage(format!("SQLite list failed: {e}")))?;
        Ok(rows.iter().map(map_sqlite_doc).collect())
    }

    async fn count_user_usage(&self, user_id: i64) -> Result<(i64, i64)> {
        let row = sqlx::query(
            r#"
            SELECT
                (SELECT COUNT(*) FROM rag_documents WHERE user_id = ?1) AS doc_count,
                (SELECT COUNT(*) FROM rag_chunks WHERE user_id = ?1) AS chunk_count
            "#,
        )
        .bind(user_id)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| AppError::Storage(format!("SQLite count failed: {e}")))?;
        Ok((row.get("doc_count"), row.get("chunk_count")))
    }

    async fn delete_document(&self, user_id: i64, document_id: i64) -> Result<u64> {
        let res = sqlx::query("DELETE FROM rag_documents WHERE user_id = ?1 AND id = ?2")
            .bind(user_id)
            .bind(document_id)
            .execute(&self.pool)
            .await
            .map_err(|e| AppError::Storage(format!("SQLite delete failed: {e}")))?;
        Ok(res.rows_affected())
    }

    async fn delete_by_kelas(&self, user_id: i64, kelas_id: i64) -> Result<u64> {
        let res = sqlx::query("DELETE FROM rag_documents WHERE user_id = ?1 AND kelas_id = ?2")
            .bind(user_id)
            .bind(kelas_id)
            .execute(&self.pool)
            .await
            .map_err(|e| AppError::Storage(format!("SQLite delete_by_kelas failed: {e}")))?;
        Ok(res.rows_affected())
    }

    async fn clear_all(&self, user_id: i64) -> Result<u64> {
        let res = sqlx::query("DELETE FROM rag_documents WHERE user_id = ?1")
            .bind(user_id)
            .execute(&self.pool)
            .await
            .map_err(|e| AppError::Storage(format!("SQLite clear_all failed: {e}")))?;
        Ok(res.rows_affected())
    }
}

#[async_trait]
impl LmsFileRepository for SqliteRagStore {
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
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
            ON CONFLICT (user_id, file_url) DO UPDATE
            SET kelas_id = COALESCE(excluded.kelas_id, mcp_lms_files.kelas_id),
                sesi_number = COALESCE(excluded.sesi_number, mcp_lms_files.sesi_number),
                source_kind = COALESCE(excluded.source_kind, mcp_lms_files.source_kind),
                source_portal = excluded.source_portal,
                filename = excluded.filename,
                updated_at = datetime('now')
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
        .map_err(|e| AppError::Storage(format!("SQLite save_file_url failed: {e}")))?;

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
                WHERE user_id = ?1 AND kelas_id = ?2
                ORDER BY updated_at DESC
                LIMIT ?3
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
                WHERE user_id = ?1
                ORDER BY updated_at DESC
                LIMIT ?2
                "#,
            )
            .bind(user_id)
            .bind(limit)
            .fetch_all(&self.pool)
            .await
        }
        .map_err(|e| AppError::Storage(format!("SQLite list_file_urls failed: {e}")))?;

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

fn map_sqlite_doc(row: &sqlx::sqlite::SqliteRow) -> RagDocument {
    let meta_raw: String = row.get("metadata");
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
        metadata: serde_json::from_str(&meta_raw).unwrap_or(Value::Object(Default::default())),
        created_at: Utc::now(),
        updated_at: Utc::now(),
    }
}
