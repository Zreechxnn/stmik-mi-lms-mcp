"""Chunking, SQLite FTS5 + vector hybrid store, and RAG orchestration service."""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
import sqlite3
import threading
from array import array
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal, Protocol, Sequence, runtime_checkable

from pydantic import BaseModel, Field

from .config import Settings
from .doc_reader import ExtractedDocument, ExtractedPage
from .embeddings import EmbeddingAndVisionClient, ExternalAiError

RagSourceKind = Literal["materi", "tugas", "rps", "kuis", "ujian", "pengumuman", "dokumen"]
SearchMode = Literal["hybrid", "vector", "keyword"]

_STOPWORDS: frozenset[str] = frozenset(
    {
        "yang",
        "dan",
        "di",
        "ke",
        "dari",
        "untuk",
        "pada",
        "dengan",
        "atau",
        "ini",
        "itu",
        "adalah",
        "apa",
        "apakah",
        "saja",
        "bagaimana",
        "kapan",
        "dimana",
        "mana",
        "oleh",
        "the",
        "and",
        "for",
        "with",
        "that",
        "this",
        "what",
        "how",
    }
)


class RagChunkInput(BaseModel):
    """Single chunk payload ready to store in PostgreSQL or SQLite."""

    chunk_index: int
    page_label: str | None = None
    content: str
    embedding: list[float] | None = None
    embedding_model: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class RagDocumentInput(BaseModel):
    """Metadata and extraction summary for an indexed document."""

    source_key: str
    kelas_id: int | None = None
    course_name: str | None = None
    sesi_number: int | None = None
    source_kind: RagSourceKind = "dokumen"
    title: str
    filename: str
    source_url: str | None = None
    content_sha256: str
    mime_type: str | None = None
    char_count: int
    chunk_count: int
    page_count: int | None = None
    extraction_method: str
    embedding_model: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class RagDocumentSummary(BaseModel):
    """Stored document record returned by RAG listing and indexing operations."""

    id: int
    source_key: str
    kelas_id: int | None = None
    course_name: str | None = None
    sesi_number: int | None = None
    source_kind: str
    title: str
    filename: str
    source_url: str | None = None
    content_sha256: str
    char_count: int
    chunk_count: int
    page_count: int | None = None
    extraction_method: str
    embedding_model: str | None = None
    updated_at: datetime


class RagSearchHit(BaseModel):
    """Ranked RAG chunk result with citation and optional neighboring context."""

    document_id: int
    chunk_index: int
    page_label: str | None = None
    source_kind: str
    kelas_id: int | None = None
    course_name: str | None = None
    sesi_number: int | None = None
    title: str
    filename: str
    source_url: str | None = None
    content: str
    previous_chunk: str | None = None
    next_chunk: str | None = None
    score: float
    vector_score: float | None = None
    keyword_score: float | None = None


class RagQuotaExceededError(ValueError):
    """Raised when a user reaches configured RAG document or chunk storage limits."""


@runtime_checkable
class RagStore(Protocol):
    """Unified RAG persistence interface across PostgreSQL, InMemoryDB, and SQLite."""

    async def get_document_by_source_key(self, source_key: str) -> RagDocumentSummary | None: ...

    async def replace_document(
        self,
        doc: RagDocumentInput,
        chunks: Sequence[RagChunkInput],
        *,
        max_docs: int,
        max_chunks: int,
    ) -> RagDocumentSummary: ...

    async def list_documents(
        self,
        *,
        kelas_id: int | None = None,
        source_kind: str | None = None,
        limit: int = 50,
    ) -> dict[str, Any]: ...

    async def search_chunks(
        self,
        *,
        query: str,
        query_embedding: list[float] | None,
        embedding_model: str | None,
        kelas_id: int | None = None,
        source_kind: str | None = None,
        limit: int = 8,
        search_mode: SearchMode = "hybrid",
        include_neighbors: bool = True,
    ) -> list[RagSearchHit]: ...

    async def delete_documents(
        self,
        *,
        document_id: int | None = None,
        kelas_id: int | None = None,
        clear_all: bool = False,
    ) -> int: ...


def build_source_key(
    *,
    url_or_path: str | None = None,
    filename: str,
    kelas_id: int | None = None,
    source_kind: str = "dokumen",
) -> str:
    """Create a deterministic normalized source_key for document deduplication."""
    raw = (url_or_path or "").strip()
    if raw:
        digest = hashlib.sha256(f"{source_kind}:{raw}".encode("utf-8")).hexdigest()[:24]
        return f"src:{kelas_id or 0}:{source_kind}:{digest}"
    digest = hashlib.sha256(f"{source_kind}:{filename}".encode("utf-8")).hexdigest()[:24]
    return f"file:{kelas_id or 0}:{source_kind}:{digest}"


def _split_text_recursive(text: str, *, chunk_size: int = 900, overlap: int = 160) -> list[str]:
    clean = text.strip()
    if not clean:
        return []
    if len(clean) <= chunk_size:
        return [clean]

    separators = ("\n\n", "\n", ". ", " ")
    chunks: list[str] = []
    start = 0
    total = len(clean)
    while start < total:
        end = min(total, start + chunk_size)
        if end < total:
            split_pos = -1
            floor = start + max(200, chunk_size // 3)
            for sep in separators:
                found = clean.rfind(sep, floor, end)
                if found != -1:
                    split_pos = found + len(sep)
                    break
            if split_pos > start:
                end = split_pos
        piece = clean[start:end].strip()
        if piece:
            chunks.append(piece)
        if end >= total:
            break
        next_start = max(start + 1, end - overlap)
        start = next_start
    return chunks


def chunk_document_pages(
    pages: Sequence[ExtractedPage],
    *,
    title: str,
    course_name: str | None = None,
    sesi_number: int | None = None,
    chunk_size: int = 900,
    overlap: int = 160,
) -> list[RagChunkInput]:
    """Split extracted pages into context-enriched overlapping RAG chunks."""
    header_parts = [part for part in (course_name, f"Sesi {sesi_number}" if sesi_number else None, title) if part]
    base_header = " | ".join(header_parts)

    out: list[RagChunkInput] = []
    chunk_idx = 0
    for page in pages:
        raw_text = page.text.strip()
        if not raw_text:
            continue
        prefix = f"[{base_header} | {page.label}]" if base_header else f"[{page.label}]"
        body_budget = max(350, chunk_size - len(prefix) - 4)
        pieces = _split_text_recursive(raw_text, chunk_size=body_budget, overlap=overlap)
        for piece in pieces:
            out.append(
                RagChunkInput(
                    chunk_index=chunk_idx,
                    page_label=page.label,
                    content=f"{prefix}\n{piece}",
                    metadata={"page_label": page.label},
                )
            )
            chunk_idx += 1
    return out


def reciprocal_rank_fusion(
    vector_ranks: Sequence[tuple[int, float]],
    keyword_ranks: Sequence[tuple[int, float]],
    *,
    k: int = 60,
    vector_weight: float = 0.6,
) -> dict[int, float]:
    """Combine dense vector and sparse lexical ranks via RRF."""
    scores: dict[int, float] = defaultdict(float)
    kw_weight = 1.0 - vector_weight if vector_ranks else 1.0
    vec_weight = vector_weight if keyword_ranks else 1.0

    for rank, (row_id, _) in enumerate(vector_ranks, start=1):
        scores[row_id] += vec_weight * (1.0 / (k + rank))
    for rank, (row_id, _) in enumerate(keyword_ranks, start=1):
        scores[row_id] += kw_weight * (1.0 / (k + rank))
    return dict(scores)


def extract_query_terms(query: str) -> list[str]:
    """Normalize search terms for safe lexical and FTS5 matching."""
    tokens = [tok.lower() for tok in re.findall(r"[^\W_]+", query, re.UNICODE) if len(tok) >= 2]
    filtered = [tok for tok in tokens if tok not in _STOPWORDS]
    deduped: list[str] = []
    seen: set[str] = set()
    for tok in filtered or tokens:
        if tok not in seen:
            seen.add(tok)
            deduped.append(tok)
    return deduped[:16]


def _fts5_match_expr(query: str) -> str | None:
    terms = extract_query_terms(query)
    if not terms:
        return None
    escaped = ['"' + term.replace('"', "") + '"' for term in terms if term.replace('"', "")]
    return " OR ".join(escaped) if escaped else None


def _encode_vec_blob(vec: Sequence[float] | None) -> bytes | None:
    if vec is None:
        return None
    arr = array("f", vec)
    return arr.tobytes()


def _decode_vec_blob(blob: bytes | None) -> list[float] | None:
    if not blob:
        return None
    arr = array("f")
    arr.frombytes(blob)
    return list(arr)


def cosine_dot(a: Sequence[float], b: Sequence[float]) -> float:
    """Cosine similarity for already L2-normalized vectors of matching dimensionality."""
    if len(a) != len(b):
        return 0.0
    return float(sum(x * y for x, y in zip(a, b, strict=True)))


class SqliteRagStore:
    """Local persistent RAG store backed by SQLite FTS5 + float32 vector BLOBs."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self._lock = threading.RLock()
        self._initialized = False

    def _connect(self) -> sqlite3.Connection:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(self.db_path, timeout=15.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA journal_mode = WAL")
        return conn

    def _ensure_schema_sync(self, conn: sqlite3.Connection) -> None:
        if self._initialized:
            return
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS rag_documents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                source_key TEXT NOT NULL UNIQUE,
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
                metadata_json TEXT NOT NULL DEFAULT '{}',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS rag_documents_kelas_idx
                ON rag_documents (kelas_id, source_kind);

            CREATE TABLE IF NOT EXISTS rag_chunks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                document_id INTEGER NOT NULL REFERENCES rag_documents(id) ON DELETE CASCADE,
                chunk_index INTEGER NOT NULL,
                page_label TEXT,
                content TEXT NOT NULL,
                embedding_blob BLOB,
                embedding_model TEXT,
                metadata_json TEXT NOT NULL DEFAULT '{}',
                UNIQUE (document_id, chunk_index)
            );
            CREATE INDEX IF NOT EXISTS rag_chunks_doc_idx
                ON rag_chunks (document_id, chunk_index);

            CREATE VIRTUAL TABLE IF NOT EXISTS rag_chunks_fts USING fts5(
                content,
                tokenize = 'unicode61 remove_diacritics 2'
            );
            """
        )
        self._initialized = True

    @staticmethod
    def _row_to_summary(row: sqlite3.Row) -> RagDocumentSummary:
        return RagDocumentSummary(
            id=int(row["id"]),
            source_key=str(row["source_key"]),
            kelas_id=int(row["kelas_id"]) if row["kelas_id"] is not None else None,
            course_name=row["course_name"],
            sesi_number=int(row["sesi_number"]) if row["sesi_number"] is not None else None,
            source_kind=str(row["source_kind"]),
            title=str(row["title"]),
            filename=str(row["filename"]),
            source_url=row["source_url"],
            content_sha256=str(row["content_sha256"]),
            char_count=int(row["char_count"]),
            chunk_count=int(row["chunk_count"]),
            page_count=int(row["page_count"]) if row["page_count"] is not None else None,
            extraction_method=str(row["extraction_method"]),
            embedding_model=row["embedding_model"],
            updated_at=datetime.fromisoformat(str(row["updated_at"])),
        )

    def _get_doc_sync(self, source_key: str) -> RagDocumentSummary | None:
        with self._lock, self._connect() as conn:
            self._ensure_schema_sync(conn)
            row = conn.execute(
                "SELECT * FROM rag_documents WHERE source_key = ?",
                (source_key,),
            ).fetchone()
            return self._row_to_summary(row) if row is not None else None

    async def get_document_by_source_key(self, source_key: str) -> RagDocumentSummary | None:
        return await asyncio.to_thread(self._get_doc_sync, source_key)

    def _replace_doc_sync(
        self,
        doc: RagDocumentInput,
        chunks: Sequence[RagChunkInput],
        max_docs: int,
        max_chunks: int,
    ) -> RagDocumentSummary:
        now_iso = datetime.now(timezone.utc).isoformat()
        with self._lock, self._connect() as conn:
            self._ensure_schema_sync(conn)
            existing = conn.execute(
                "SELECT id FROM rag_documents WHERE source_key = ?",
                (doc.source_key,),
            ).fetchone()
            existing_id = int(existing["id"]) if existing is not None else None

            doc_count_row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM rag_documents WHERE source_key != ?",
                (doc.source_key,),
            ).fetchone()
            chunk_count_row = conn.execute(
                """
                SELECT COUNT(*) AS cnt
                FROM rag_chunks c
                JOIN rag_documents d ON d.id = c.document_id
                WHERE d.source_key != ?
                """,
                (doc.source_key,),
            ).fetchone()
            other_docs = int(doc_count_row["cnt"]) if doc_count_row else 0
            other_chunks = int(chunk_count_row["cnt"]) if chunk_count_row else 0

            if other_docs + 1 > max_docs:
                raise RagQuotaExceededError(
                    f"Kuota maksimum {max_docs} dokumen tercapai; hapus dokumen lama via lms_delete_indexed_materials."
                )
            if other_chunks + len(chunks) > max_chunks:
                raise RagQuotaExceededError(
                    f"Kuota maksimum {max_chunks} chunk tercapai; hapus dokumen lama via lms_delete_indexed_materials."
                )

            if existing_id is not None:
                old_chunk_ids = [
                    int(r["id"])
                    for r in conn.execute(
                        "SELECT id FROM rag_chunks WHERE document_id = ?", (existing_id,)
                    ).fetchall()
                ]
                for cid in old_chunk_ids:
                    conn.execute("DELETE FROM rag_chunks_fts WHERE rowid = ?", (cid,))
                conn.execute("DELETE FROM rag_chunks WHERE document_id = ?", (existing_id,))
                conn.execute(
                    """
                    UPDATE rag_documents
                    SET kelas_id = ?, course_name = ?, sesi_number = ?, source_kind = ?,
                        title = ?, filename = ?, source_url = ?, content_sha256 = ?,
                        mime_type = ?, char_count = ?, chunk_count = ?, page_count = ?,
                        extraction_method = ?, embedding_model = ?, metadata_json = ?, updated_at = ?
                    WHERE id = ?
                    """,
                    (
                        doc.kelas_id,
                        doc.course_name,
                        doc.sesi_number,
                        doc.source_kind,
                        doc.title,
                        doc.filename,
                        doc.source_url,
                        doc.content_sha256,
                        doc.mime_type,
                        doc.char_count,
                        len(chunks),
                        doc.page_count,
                        doc.extraction_method,
                        doc.embedding_model,
                        json.dumps(doc.metadata, ensure_ascii=False),
                        now_iso,
                        existing_id,
                    ),
                )
                doc_id = existing_id
            else:
                cur = conn.execute(
                    """
                    INSERT INTO rag_documents (
                        source_key, kelas_id, course_name, sesi_number, source_kind,
                        title, filename, source_url, content_sha256, mime_type,
                        char_count, chunk_count, page_count, extraction_method,
                        embedding_model, metadata_json, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        doc.source_key,
                        doc.kelas_id,
                        doc.course_name,
                        doc.sesi_number,
                        doc.source_kind,
                        doc.title,
                        doc.filename,
                        doc.source_url,
                        doc.content_sha256,
                        doc.mime_type,
                        doc.char_count,
                        len(chunks),
                        doc.page_count,
                        doc.extraction_method,
                        doc.embedding_model,
                        json.dumps(doc.metadata, ensure_ascii=False),
                        now_iso,
                        now_iso,
                    ),
                )
                doc_id = int(cur.lastrowid)

            for chunk in chunks:
                c_cur = conn.execute(
                    """
                    INSERT INTO rag_chunks (
                        document_id, chunk_index, page_label, content,
                        embedding_blob, embedding_model, metadata_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        doc_id,
                        chunk.chunk_index,
                        chunk.page_label,
                        chunk.content,
                        _encode_vec_blob(chunk.embedding),
                        chunk.embedding_model,
                        json.dumps(chunk.metadata, ensure_ascii=False),
                    ),
                )
                conn.execute(
                    "INSERT INTO rag_chunks_fts (rowid, content) VALUES (?, ?)",
                    (int(c_cur.lastrowid), chunk.content),
                )

            saved = conn.execute("SELECT * FROM rag_documents WHERE id = ?", (doc_id,)).fetchone()
            assert saved is not None
            return self._row_to_summary(saved)

    async def replace_document(
        self,
        doc: RagDocumentInput,
        chunks: Sequence[RagChunkInput],
        *,
        max_docs: int,
        max_chunks: int,
    ) -> RagDocumentSummary:
        return await asyncio.to_thread(self._replace_doc_sync, doc, list(chunks), max_docs, max_chunks)

    def _list_docs_sync(
        self,
        *,
        kelas_id: int | None,
        source_kind: str | None,
        limit: int,
    ) -> dict[str, Any]:
        with self._lock, self._connect() as conn:
            self._ensure_schema_sync(conn)
            where = ["1=1"]
            params: list[Any] = []
            if kelas_id is not None:
                where.append("kelas_id = ?")
                params.append(kelas_id)
            if source_kind:
                where.append("source_kind = ?")
                params.append(source_kind)
            sql = (
                f"SELECT * FROM rag_documents WHERE {' AND '.join(where)} "
                "ORDER BY updated_at DESC LIMIT ?"
            )
            params.append(limit)
            rows = conn.execute(sql, params).fetchall()
            totals = conn.execute(
                "SELECT COUNT(*) AS docs, COALESCE(SUM(chunk_count), 0) AS chunks FROM rag_documents"
            ).fetchone()
            return {
                "documents": [self._row_to_summary(row).model_dump(mode="json") for row in rows],
                "total_documents": int(totals["docs"]) if totals else 0,
                "total_chunks": int(totals["chunks"]) if totals else 0,
            }

    async def list_documents(
        self,
        *,
        kelas_id: int | None = None,
        source_kind: str | None = None,
        limit: int = 50,
    ) -> dict[str, Any]:
        return await asyncio.to_thread(
            self._list_docs_sync, kelas_id=kelas_id, source_kind=source_kind, limit=limit
        )

    def _search_chunks_sync(
        self,
        *,
        query: str,
        query_embedding: list[float] | None,
        embedding_model: str | None,
        kelas_id: int | None,
        source_kind: str | None,
        limit: int,
        search_mode: SearchMode,
        include_neighbors: bool,
    ) -> list[RagSearchHit]:
        candidate_limit = max(limit * 4, 24)
        with self._lock, self._connect() as conn:
            self._ensure_schema_sync(conn)
            filter_parts = ["1=1"]
            filter_params: list[Any] = []
            if kelas_id is not None:
                filter_parts.append("d.kelas_id = ?")
                filter_params.append(kelas_id)
            if source_kind:
                filter_parts.append("d.source_kind = ?")
                filter_params.append(source_kind)
            filter_sql = " AND ".join(filter_parts)

            vector_ranks: list[tuple[int, float]] = []
            vector_score_map: dict[int, float] = {}
            if search_mode != "keyword" and query_embedding is not None and embedding_model:
                vec_rows = conn.execute(
                    f"""
                    SELECT c.id, c.embedding_blob
                    FROM rag_chunks c
                    JOIN rag_documents d ON d.id = c.document_id
                    WHERE {filter_sql}
                      AND c.embedding_blob IS NOT NULL
                      AND c.embedding_model = ?
                    """,
                    [*filter_params, embedding_model],
                ).fetchall()
                scored_vecs: list[tuple[int, float]] = []
                for row in vec_rows:
                    vec = _decode_vec_blob(row["embedding_blob"])
                    if vec is None:
                        continue
                    sim = cosine_dot(query_embedding, vec)
                    scored_vecs.append((int(row["id"]), sim))
                scored_vecs.sort(key=lambda pair: pair[1], reverse=True)
                vector_ranks = scored_vecs[:candidate_limit]
                vector_score_map = dict(vector_ranks)

            keyword_ranks: list[tuple[int, float]] = []
            keyword_score_map: dict[int, float] = {}
            if search_mode != "vector":
                fts_expr = _fts5_match_expr(query)
                if fts_expr:
                    fts_rows = conn.execute(
                        f"""
                        SELECT c.id, -bm25(rag_chunks_fts) AS kw_score
                        FROM rag_chunks_fts
                        JOIN rag_chunks c ON c.id = rag_chunks_fts.rowid
                        JOIN rag_documents d ON d.id = c.document_id
                        WHERE rag_chunks_fts MATCH ? AND {filter_sql}
                        ORDER BY bm25(rag_chunks_fts) ASC
                        LIMIT ?
                        """,
                        [fts_expr, *filter_params, candidate_limit],
                    ).fetchall()
                    for row in fts_rows:
                        cid = int(row["id"])
                        score = float(row["kw_score"])
                        keyword_ranks.append((cid, score))
                        keyword_score_map[cid] = score

                if not keyword_ranks and query.strip():
                    like_rows = conn.execute(
                        f"""
                        SELECT c.id
                        FROM rag_chunks c
                        JOIN rag_documents d ON d.id = c.document_id
                        WHERE LOWER(c.content) LIKE ? AND {filter_sql}
                        LIMIT ?
                        """,
                        [f"%{query.strip().lower()}%", *filter_params, candidate_limit],
                    ).fetchall()
                    for idx, row in enumerate(like_rows, start=1):
                        cid = int(row["id"])
                        score = 1.0 / idx
                        keyword_ranks.append((cid, score))
                        keyword_score_map[cid] = score

            fused = reciprocal_rank_fusion(vector_ranks, keyword_ranks)
            if not fused:
                return []

            top_ids = [
                cid
                for cid, _ in sorted(fused.items(), key=lambda item: item[1], reverse=True)[:limit]
            ]
            placeholders = ",".join("?" for _ in top_ids)
            rows = conn.execute(
                f"""
                SELECT
                    c.id AS chunk_row_id,
                    c.document_id,
                    c.chunk_index,
                    c.page_label,
                    c.content,
                    d.source_kind,
                    d.kelas_id,
                    d.course_name,
                    d.sesi_number,
                    d.title,
                    d.filename,
                    d.source_url
                FROM rag_chunks c
                JOIN rag_documents d ON d.id = c.document_id
                WHERE c.id IN ({placeholders})
                """,
                top_ids,
            ).fetchall()
            by_id = {int(row["chunk_row_id"]): row for row in rows}

            hits: list[RagSearchHit] = []
            for cid in top_ids:
                row = by_id.get(cid)
                if row is None:
                    continue
                doc_id = int(row["document_id"])
                c_idx = int(row["chunk_index"])
                prev_txt: str | None = None
                next_txt: str | None = None
                if include_neighbors:
                    neighbors = conn.execute(
                        """
                        SELECT chunk_index, content
                        FROM rag_chunks
                        WHERE document_id = ? AND chunk_index IN (?, ?)
                        """,
                        (doc_id, c_idx - 1, c_idx + 1),
                    ).fetchall()
                    for nb in neighbors:
                        if int(nb["chunk_index"]) == c_idx - 1:
                            prev_txt = str(nb["content"])
                        elif int(nb["chunk_index"]) == c_idx + 1:
                            next_txt = str(nb["content"])

                hits.append(
                    RagSearchHit(
                        document_id=doc_id,
                        chunk_index=c_idx,
                        page_label=row["page_label"],
                        source_kind=str(row["source_kind"]),
                        kelas_id=int(row["kelas_id"]) if row["kelas_id"] is not None else None,
                        course_name=row["course_name"],
                        sesi_number=int(row["sesi_number"]) if row["sesi_number"] is not None else None,
                        title=str(row["title"]),
                        filename=str(row["filename"]),
                        source_url=row["source_url"],
                        content=str(row["content"]),
                        previous_chunk=prev_txt,
                        next_chunk=next_txt,
                        score=round(fused[cid], 6),
                        vector_score=round(vector_score_map[cid], 6)
                        if cid in vector_score_map
                        else None,
                        keyword_score=round(keyword_score_map[cid], 6)
                        if cid in keyword_score_map
                        else None,
                    )
                )
            return hits

    async def search_chunks(
        self,
        *,
        query: str,
        query_embedding: list[float] | None,
        embedding_model: str | None,
        kelas_id: int | None = None,
        source_kind: str | None = None,
        limit: int = 8,
        search_mode: SearchMode = "hybrid",
        include_neighbors: bool = True,
    ) -> list[RagSearchHit]:
        return await asyncio.to_thread(
            self._search_chunks_sync,
            query=query,
            query_embedding=query_embedding,
            embedding_model=embedding_model,
            kelas_id=kelas_id,
            source_kind=source_kind,
            limit=limit,
            search_mode=search_mode,
            include_neighbors=include_neighbors,
        )

    def _delete_docs_sync(
        self,
        *,
        document_id: int | None,
        kelas_id: int | None,
        clear_all: bool,
    ) -> int:
        with self._lock, self._connect() as conn:
            self._ensure_schema_sync(conn)
            if clear_all:
                doc_rows = conn.execute("SELECT id FROM rag_documents").fetchall()
            elif document_id is not None:
                doc_rows = conn.execute(
                    "SELECT id FROM rag_documents WHERE id = ?", (document_id,)
                ).fetchall()
            elif kelas_id is not None:
                doc_rows = conn.execute(
                    "SELECT id FROM rag_documents WHERE kelas_id = ?", (kelas_id,)
                ).fetchall()
            else:
                return 0

            doc_ids = [int(r["id"]) for r in doc_rows]
            if not doc_ids:
                return 0
            placeholders = ",".join("?" for _ in doc_ids)
            chunk_rows = conn.execute(
                f"SELECT id FROM rag_chunks WHERE document_id IN ({placeholders})",
                doc_ids,
            ).fetchall()
            for r in chunk_rows:
                conn.execute("DELETE FROM rag_chunks_fts WHERE rowid = ?", (int(r["id"]),))
            conn.execute(
                f"DELETE FROM rag_documents WHERE id IN ({placeholders})",
                doc_ids,
            )
            return len(doc_ids)

    async def delete_documents(
        self,
        *,
        document_id: int | None = None,
        kelas_id: int | None = None,
        clear_all: bool = False,
    ) -> int:
        return await asyncio.to_thread(
            self._delete_docs_sync,
            document_id=document_id,
            kelas_id=kelas_id,
            clear_all=clear_all,
        )


class RagService:
    """High-level indexing and hybrid retrieval service for LMS/SIAKAD documents."""

    def __init__(
        self,
        settings: Settings,
        store: RagStore,
        ai_client: EmbeddingAndVisionClient,
    ) -> None:
        self.settings = settings
        self.store = store
        self.ai_client = ai_client

    async def index_extracted_document(
        self,
        extracted: ExtractedDocument,
        *,
        title: str,
        source_kind: RagSourceKind = "dokumen",
        source_url: str | None = None,
        kelas_id: int | None = None,
        course_name: str | None = None,
        sesi_number: int | None = None,
        force_reindex: bool = False,
        extra_metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Chunk, embed (if configured), and upsert an extracted document into RAG store."""
        source_key = build_source_key(
            url_or_path=source_url,
            filename=extracted.filename,
            kelas_id=kelas_id,
            source_kind=source_kind,
        )
        model_key = self.ai_client.embedding_model_key

        if not force_reindex:
            existing = await self.store.get_document_by_source_key(source_key)
            if (
                existing is not None
                and existing.content_sha256 == extracted.content_sha256
                and (model_key is None or existing.embedding_model == model_key)
            ):
                return {
                    "indexed": False,
                    "skipped_unchanged": True,
                    "document": existing.model_dump(mode="json"),
                    "warnings": list(extracted.warnings),
                }

        chunks = chunk_document_pages(
            extracted.pages,
            title=title,
            course_name=course_name,
            sesi_number=sesi_number,
        )
        if not chunks:
            return {
                "indexed": False,
                "skipped_empty": True,
                "warnings": list(extracted.warnings)
                + ["Tidak ada teks yang dapat diindeks dari dokumen ini."],
            }

        warnings = list(extracted.warnings)
        used_model_key: str | None = None
        if model_key is not None:
            try:
                vectors = await self.ai_client.embed_documents([c.content for c in chunks])
                if vectors is not None and len(vectors) == len(chunks):
                    for chunk, vec in zip(chunks, vectors, strict=True):
                        chunk.embedding = vec
                        chunk.embedding_model = model_key
                    used_model_key = model_key
            except ExternalAiError as exc:
                warnings.append(
                    f"Embedding gagal ({exc}); dokumen tetap diindeks dalam mode FTS."
                )

        doc_input = RagDocumentInput(
            source_key=source_key,
            kelas_id=kelas_id,
            course_name=course_name,
            sesi_number=sesi_number,
            source_kind=source_kind,
            title=title,
            filename=extracted.filename,
            source_url=source_url,
            content_sha256=extracted.content_sha256,
            mime_type=extracted.mime_type,
            char_count=extracted.char_count,
            chunk_count=len(chunks),
            page_count=extracted.page_count,
            extraction_method=extracted.extraction_method,
            embedding_model=used_model_key,
            metadata=dict(extra_metadata or {}),
        )
        saved = await self.store.replace_document(
            doc_input,
            chunks,
            max_docs=self.settings.rag_max_docs_per_user,
            max_chunks=self.settings.rag_max_chunks_per_user,
        )
        return {
            "indexed": True,
            "skipped_unchanged": False,
            "embedding_mode": "hybrid_vector_fts" if used_model_key else "fts_only",
            "document": saved.model_dump(mode="json"),
            "warnings": warnings,
        }

    async def index_inline_text(
        self,
        *,
        source_key: str,
        title: str,
        text: str,
        source_kind: RagSourceKind,
        kelas_id: int | None = None,
        course_name: str | None = None,
        sesi_number: int | None = None,
        force_reindex: bool = False,
    ) -> dict[str, Any]:
        """Index inline LMS assignment prompt, material summary, or announcement."""
        clean = text.strip()
        if not clean:
            return {"indexed": False, "skipped_empty": True}

        sha = hashlib.sha256(clean.encode("utf-8")).hexdigest()
        model_key = self.ai_client.embedding_model_key
        if not force_reindex:
            existing = await self.store.get_document_by_source_key(source_key)
            if (
                existing is not None
                and existing.content_sha256 == sha
                and (model_key is None or existing.embedding_model == model_key)
            ):
                return {
                    "indexed": False,
                    "skipped_unchanged": True,
                    "document": existing.model_dump(mode="json"),
                }

        pages = [ExtractedPage(label="Konten LMS", text=clean, char_count=len(clean))]
        chunks = chunk_document_pages(
            pages,
            title=title,
            course_name=course_name,
            sesi_number=sesi_number,
        )
        warnings: list[str] = []
        used_model_key: str | None = None
        if model_key is not None and chunks:
            try:
                vectors = await self.ai_client.embed_documents([c.content for c in chunks])
                if vectors is not None and len(vectors) == len(chunks):
                    for chunk, vec in zip(chunks, vectors, strict=True):
                        chunk.embedding = vec
                        chunk.embedding_model = model_key
                    used_model_key = model_key
            except ExternalAiError as exc:
                warnings.append(f"Embedding gagal ({exc}); diindeks dalam mode FTS.")

        doc_input = RagDocumentInput(
            source_key=source_key,
            kelas_id=kelas_id,
            course_name=course_name,
            sesi_number=sesi_number,
            source_kind=source_kind,
            title=title,
            filename=f"{source_kind}_inline.txt",
            source_url=None,
            content_sha256=sha,
            mime_type="text/plain",
            char_count=len(clean),
            chunk_count=len(chunks),
            page_count=1,
            extraction_method="lms_inline",
            embedding_model=used_model_key,
        )
        saved = await self.store.replace_document(
            doc_input,
            chunks,
            max_docs=self.settings.rag_max_docs_per_user,
            max_chunks=self.settings.rag_max_chunks_per_user,
        )
        return {
            "indexed": True,
            "skipped_unchanged": False,
            "document": saved.model_dump(mode="json"),
            "warnings": warnings,
        }

    async def search(
        self,
        *,
        query: str,
        kelas_id: int | None = None,
        source_kind: str | None = None,
        limit: int = 8,
        search_mode: SearchMode = "hybrid",
        include_neighbors: bool = True,
    ) -> dict[str, Any]:
        """Run hybrid vector + keyword/FTS search with graceful FTS fallback."""
        cleaned_query = query.strip()
        if not cleaned_query:
            raise ValueError("Query pencarian tidak boleh kosong.")

        warnings: list[str] = []
        query_vec: list[float] | None = None
        model_key = self.ai_client.embedding_model_key
        if search_mode != "keyword" and model_key is not None:
            try:
                query_vec = await self.ai_client.embed_query(cleaned_query)
            except ExternalAiError as exc:
                warnings.append(
                    f"Embedding query gagal ({exc}); beralih ke pencarian keyword FTS."
                )

        if search_mode == "vector" and query_vec is None:
            raise ValueError(
                "Mode 'vector' memerlukan GEMINI_API_KEY atau OPENAI_API_KEY; gunakan 'hybrid' atau 'keyword'."
            )

        hits = await self.store.search_chunks(
            query=cleaned_query,
            query_embedding=query_vec,
            embedding_model=model_key,
            kelas_id=kelas_id,
            source_kind=source_kind,
            limit=limit,
            search_mode=search_mode,
            include_neighbors=include_neighbors,
        )
        mode_used = (
            "vector_only"
            if search_mode == "vector"
            else ("hybrid_rrf" if query_vec is not None else "keyword_fts")
        )
        return {
            "query": cleaned_query,
            "search_mode_used": mode_used,
            "embedding_provider": self.ai_client.embedding_provider,
            "embedding_model": model_key,
            "total_hits": len(hits),
            "results": [hit.model_dump(mode="json") for hit in hits],
            "warnings": warnings,
        }

    async def list_documents(
        self,
        *,
        kelas_id: int | None = None,
        source_kind: str | None = None,
        limit: int = 50,
    ) -> dict[str, Any]:
        res = await self.store.list_documents(
            kelas_id=kelas_id, source_kind=source_kind, limit=limit
        )
        return {
            **res,
            "documents_limit": self.settings.rag_max_docs_per_user,
            "chunks_limit": self.settings.rag_max_chunks_per_user,
            "embedding_provider": self.ai_client.embedding_provider,
            "embedding_model": self.ai_client.embedding_model_key,
        }

    async def delete_documents(
        self,
        *,
        document_id: int | None = None,
        kelas_id: int | None = None,
        clear_all: bool = False,
    ) -> int:
        return await self.store.delete_documents(
            document_id=document_id, kelas_id=kelas_id, clear_all=clear_all
        )


__all__ = [
    "RagChunkInput",
    "RagDocumentInput",
    "RagDocumentSummary",
    "RagQuotaExceededError",
    "RagSearchHit",
    "RagService",
    "RagSourceKind",
    "RagStore",
    "SearchMode",
    "SqliteRagStore",
    "build_source_key",
    "chunk_document_pages",
    "cosine_dot",
    "extract_query_terms",
    "reciprocal_rank_fusion",
]
