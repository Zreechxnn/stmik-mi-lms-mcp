"""Tests for lecturer document extraction, discovery, OCR fallback, and multi-tenant hybrid RAG."""

from __future__ import annotations

import base64
import io
import zipfile
from pathlib import Path
from typing import Any

import docx
import httpx
import openpyxl
import pptx
import pytest
import respx

from stmik_mi_lms_mcp.client import LmsValidationError
from stmik_mi_lms_mcp.config import Settings
from stmik_mi_lms_mcp.db import DatabaseRagStoreAdapter, InMemoryDatabase, PostgresDatabase
from stmik_mi_lms_mcp.doc_reader import DocumentExtractionError, extract_document_text
from stmik_mi_lms_mcp.embeddings import EmbeddingAndVisionClient
from stmik_mi_lms_mcp.lms_files import discover_class_documents
from stmik_mi_lms_mcp.rag import (
    RagChunkInput,
    RagDocumentInput,
    RagQuotaExceededError,
    SqliteRagStore,
)
from stmik_mi_lms_mcp.server import mcp
from stmik_mi_lms_mcp.session_store import SessionData
from stmik_mi_lms_mcp.toolkit import LmsToolkit


@pytest.fixture(autouse=True)
def _isolate_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for key in (
        "LMS_BASE_URL",
        "SIAKAD_BASE_URL",
        "GEMINI_API_KEY",
        "OPENAI_API_KEY",
        "RAG_EMBEDDING_PROVIDER",
        "RAG_OCR_ENABLED",
        "DATABASE_URL",
        "GoogleDrive__TokenJson",
        "GoogleDrive__FolderId",
        "GOOGLE_DRIVE_MAX_UPLOAD_BYTES",
    ):
        monkeypatch.delenv(key, raising=False)


def _make_text_pdf(page_texts: list[str]) -> bytes:
    """Build a valid pure-ASCII PDF containing extractable text on each page."""
    objs: list[bytes] = []
    kids: list[str] = []

    objs.append(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n")
    objs.append(b"")  # placeholder for /Pages 2 0 R
    objs.append(
        b"3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n"
    )

    next_id = 4
    for text in page_texts:
        safe = (
            text.replace("\\", "\\\\")
            .replace("(", "\\(")
            .replace(")", "\\)")
        )
        stream = f"BT\n/F1 12 Tf\n72 720 Td\n({safe}) Tj\nET\n".encode("latin-1")
        content_id = next_id
        page_id = next_id + 1
        next_id += 2
        kids.append(f"{page_id} 0 R")
        objs.append(
            f"{content_id} 0 obj\n<< /Length {len(stream)} >>\nstream\n".encode("ascii")
            + stream
            + b"endstream\nendobj\n"
        )
        objs.append(
            f"{page_id} 0 obj\n<< /Type /Page /Parent 2 0 R "
            f"/MediaBox [0 0 612 792] /Resources << /Font << /F1 3 0 R >> >> "
            f"/Contents {content_id} 0 R >>\nendobj\n".encode("ascii")
        )

    objs[1] = (
        f"2 0 obj\n<< /Type /Pages /Kids [{' '.join(kids)}] /Count {len(kids)} >>\nendobj\n"
    ).encode("ascii")

    out = bytearray(b"%PDF-1.4\n")
    offsets: list[int] = [0]
    for obj in objs:
        offsets.append(len(out))
        out.extend(obj)

    xref_pos = len(out)
    out.extend(f"xref\n0 {len(offsets)}\n".encode("ascii"))
    out.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        out.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    out.extend(
        f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode(
            "ascii"
        )
    )
    return bytes(out)


def _make_docx_bytes() -> bytes:
    doc = docx.Document()
    doc.add_heading("Tugas Pertemuan 3 Basis Data", level=1)
    doc.add_paragraph("Buatlah ERD untuk sistem informasi perpustakaan kampus.")
    tbl = doc.add_table(rows=2, cols=2)
    tbl.cell(0, 0).text = "Entitas"
    tbl.cell(0, 1).text = "Atribut"
    tbl.cell(1, 0).text = "Mahasiswa"
    tbl.cell(1, 1).text = "nim, nama"
    buf = io.BytesIO()
    doc.save(buf)
    return buf.getvalue()


def _make_pptx_bytes() -> bytes:
    prs = pptx.Presentation()
    slide = prs.slides.add_slide(prs.slide_layouts[1])
    slide.shapes.title.text = "Normalisasi Database 3NF"
    slide.placeholders[1].text = "Hilangkan ketergantungan transitif antar kolom."
    notes = slide.notes_slide.notes_text_frame
    notes.text = "Contoh kasus akan diujikan saat UTS."
    buf = io.BytesIO()
    prs.save(buf)
    return buf.getvalue()


def _make_xlsx_bytes() -> bytes:
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "Rubrik_Nilai"
    ws.append(["Komponen", "Bobot"])
    ws.append(["Tugas", "30%"])
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


def _make_zip_bomb_docx() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("word/document.xml", b"A" * (1024 * 1024))
    return buf.getvalue()


def _make_toolkit(
    tmp_path: Path,
    *,
    db: InMemoryDatabase | None = None,
    user_id: int | None = None,
    remote_http_mode: bool = False,
    settings_kwargs: dict[str, Any] | None = None,
) -> LmsToolkit:
    base_kwargs: dict[str, Any] = {
        "base_url": "https://lms.stmik-mi.ac.id",
        "siakad_base_url": "https://siakadmi.stmik-mi.ac.id",
        "session_path": tmp_path / "session.json",
        "download_dir": tmp_path / "downloads",
        **(settings_kwargs or {}),
    }
    settings = Settings(**base_kwargs)
    rag_store = DatabaseRagStoreAdapter(db, user_id) if (db and user_id is not None) else None
    allowed_dir = (tmp_path / "downloads") if remote_http_mode else None
    tk = LmsToolkit(
        settings,
        user_id=user_id,
        download_dir=tmp_path / "downloads",
        allowed_upload_dir=allowed_dir,
        remote_http_mode=remote_http_mode,
        rag_store=rag_store,
    )
    if db is None:
        tk.store.save(
            SessionData(
                cookies={"XSRF-TOKEN": "tok", "lms_mi_session": "sess"},
                inertia_version="v1",
            )
        )
        tk.client.reload_session_from_store()
    return tk


async def test_doc_reader_extracts_pdf_docx_pptx_xlsx_and_blocks_zip_bomb() -> None:
    pdf_doc = await extract_document_text(
        _make_text_pdf(["Pertemuan 1 Pengantar AI", "Pertemuan 2 Search Algorithm A Star"]),
        "materi_ai.pdf",
    )
    assert pdf_doc.format == "pdf"
    assert pdf_doc.page_count == 2
    assert "Pengantar AI" in pdf_doc.text
    assert "Halaman 2" in pdf_doc.text

    docx_doc = await extract_document_text(_make_docx_bytes(), "tugas3.docx")
    assert docx_doc.format == "docx"
    assert "Tugas Pertemuan 3 Basis Data" in docx_doc.text
    assert "| Entitas | Atribut |" in docx_doc.text

    pptx_doc = await extract_document_text(_make_pptx_bytes(), "slide3.pptx")
    assert pptx_doc.format == "pptx"
    assert "Normalisasi Database 3NF" in pptx_doc.text
    assert "[Catatan Slide] Contoh kasus akan diujikan saat UTS." in pptx_doc.text

    xlsx_doc = await extract_document_text(_make_xlsx_bytes(), "rubrik.xlsx")
    assert xlsx_doc.format == "xlsx"
    assert "[Sheet: Rubrik_Nilai]" in xlsx_doc.text
    assert "Komponen | Bobot" in xlsx_doc.text

    # Content-Type/magic detection when endpoint omits file extension
    magic_pdf = await extract_document_text(
        _make_text_pdf(["Tanpa Ekstensi PDF"]),
        "download_materi",
        content_type="application/octet-stream",
    )
    assert magic_pdf.format == "pdf"
    assert "Tanpa Ekstensi PDF" in magic_pdf.text

    with pytest.raises(DocumentExtractionError, match="compression-ratio"):
        await extract_document_text(_make_zip_bomb_docx(), "bomb.docx")


@respx.mock
async def test_doc_reader_vision_ocr_for_scanned_pdf_and_image() -> None:
    settings = Settings(
        gemini_api_key="test-gemini-key",
        rag_ocr_enabled=True,
    )
    ai = EmbeddingAndVisionClient(settings)
    ocr_route = respx.post(
        "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent"
    ).mock(
        return_value=httpx.Response(
            200,
            json={
                "candidates": [
                    {
                        "content": {
                            "parts": [{"text": "Soal 1: Jelaskan perbedaan ACID dan BASE."}]
                        }
                    }
                ]
            },
        )
    )

    scanned_pdf = _make_text_pdf([" "])
    doc = await extract_document_text(scanned_pdf, "soal_scan.pdf", ocr_client=ai)
    assert doc.used_ocr is True
    assert "ACID dan BASE" in doc.text
    assert ocr_route.call_count == 1
    assert ocr_route.calls[0].request.headers["x-goog-api-key"] == "test-gemini-key"

    png_doc = await extract_document_text(
        b"\x89PNG\r\n\x1a\nfakepng",
        "soal.png",
        ocr_client=ai,
    )
    assert png_doc.used_ocr is True
    assert "ACID dan BASE" in png_doc.text
    await ai.aclose()

    # Without API key, scanned PDF and image return explicit warnings without failing
    no_key_ai = EmbeddingAndVisionClient(Settings())
    warn_pdf = await extract_document_text(scanned_pdf, "scan_nokey.pdf", ocr_client=no_key_ai)
    assert warn_pdf.ocr_recommended is True
    assert warn_pdf.used_ocr is False
    await no_key_ai.aclose()


def test_discover_class_documents_classifies_safe_files_external_links_and_inline() -> None:
    settings = Settings(
        base_url="https://lms.stmik-mi.ac.id",
        siakad_base_url="https://siakadmi.stmik-mi.ac.id",
    )
    detail = {
        "kelas": {
            "id": 77,
            "nama_matakuliah": "Rekayasa Perangkat Lunak",
            "file_rps": "/storage/rps_rpl.pdf",
            "sesi": [
                {
                    "sesi": 1,
                    "sesi_id": 501,
                    "rencana_materi": "SDLC dan Agile",
                    "materi": [
                        {
                            "id": 10,
                            "judul": "Modul Agile",
                            "file_materi": "/download_materi/77/10",
                        },
                        {
                            "id": 11,
                            "judul": "Video Penjelasan",
                            "link": "https://drive.google.com/file/d/external-link",
                        },
                    ],
                    "tugas": [
                        {
                            "tugas_id": 20,
                            "judul": "Tugas Sprint Planning",
                            "deskripsi": "<p>Susun <b>Product Backlog</b> minimal 5 fitur.</p>",
                            "lampiran": "https://lms.stmik-mi.ac.id/akademik/download_lampiran_tugas/20",
                        }
                    ],
                }
            ],
        },
        "announcements": [
            {
                "id": 9,
                "judul": "Perubahan Jadwal Quiz",
                "isi": "<p>Quiz dipindahkan ke hari Jumat pukul 19:00 WIB.</p>",
            }
        ],
    }

    discovered = discover_class_documents(detail, settings)
    assert discovered.kelas_id == 77
    assert discovered.course_name == "Rekayasa Perangkat Lunak"
    urls = {f.url_or_path for f in discovered.files}
    assert "/storage/rps_rpl.pdf" in urls
    assert "/download_materi/77/10" in urls
    assert "https://lms.stmik-mi.ac.id/akademik/download_lampiran_tugas/20" in urls
    assert "https://drive.google.com/file/d/external-link" not in urls
    assert any(link["url"].startswith("https://drive.google.com/") for link in discovered.external_links)
    assert any("Product Backlog" in item.text for item in discovered.inline_texts)
    assert any("Jumat pukul 19:00" in item.text for item in discovered.inline_texts)


@respx.mock
async def test_toolkit_read_index_search_hybrid_and_delete(tmp_path: Path) -> None:
    vec_a = [1.0] + [0.0] * 767
    vec_b = [0.0, 1.0] + [0.0] * 766

    respx.post(
        "https://generativelanguage.googleapis.com/v1beta/models/gemini-embedding-001:batchEmbedContents"
    ).mock(
        side_effect=lambda req: httpx.Response(
            200,
            json={
                "embeddings": [
                    {"values": vec_a if b"Normalisasi" in req.content else vec_b}
                    for _ in req.read().decode("utf-8").split('"taskType"')[1:]
                ]
            },
        )
    )
    respx.post(
        "https://generativelanguage.googleapis.com/v1beta/models/gemini-embedding-001:embedContent"
    ).mock(return_value=httpx.Response(200, json={"embedding": {"values": vec_a}}))

    respx.get("https://lms.stmik-mi.ac.id/gate").mock(
        return_value=httpx.Response(200, json={"props": {"auth": {"user": {"id": 1}}, "mahasiswa": {}}})
    )
    respx.get("https://lms.stmik-mi.ac.id/kelas/77").mock(
        return_value=httpx.Response(
            200,
            json={
                "component": "Kelas/Show",
                "props": {
                    "kelas": {
                        "id": 77,
                        "nama_matakuliah": "Basis Data",
                        "sesi": [
                            {
                                "sesi": 3,
                                "sesi_id": 301,
                                "rencana_materi": "Normalisasi 3NF",
                                "materi": [
                                    {"judul": "Slide Normalisasi", "file": "/download_materi/77/301"}
                                ],
                                "tugas": [
                                    {
                                        "tugas_id": 88,
                                        "judul": "Tugas ERD Kampus",
                                        "deskripsi": "Kerjakan sesuai aturan 3NF dan kumpulkan sebelum Minggu.",
                                        "lampiran": "/akademik/download_lampiran_tugas/88",
                                    },
                                    {
                                        "tugas_id": 89,
                                        "judul": "Lampiran Rusak",
                                        "lampiran": "/akademik/download_lampiran_tugas/missing",
                                    },
                                ],
                            }
                        ],
                    }
                },
                "url": "/kelas/77",
                "version": "v1",
            },
        )
    )
    respx.get("https://lms.stmik-mi.ac.id/pengumuman_kelas/get_pengumuman_kelas_by_id/77").mock(
        return_value=httpx.Response(200, json=[])
    )
    respx.get("https://lms.stmik-mi.ac.id/download_materi/77/301").mock(
        return_value=httpx.Response(
            200,
            headers={"content-type": "application/vnd.openxmlformats-officedocument.presentationml.presentation"},
            content=_make_pptx_bytes(),
        )
    )
    respx.get("https://lms.stmik-mi.ac.id/akademik/download_lampiran_tugas/88").mock(
        return_value=httpx.Response(
            200,
            headers={"content-type": "application/vnd.openxmlformats-officedocument.wordprocessingml.document"},
            content=_make_docx_bytes(),
        )
    )
    respx.get("https://lms.stmik-mi.ac.id/akademik/download_lampiran_tugas/missing").mock(
        return_value=httpx.Response(404)
    )

    tk = _make_toolkit(
        tmp_path,
        remote_http_mode=True,
        settings_kwargs={"gemini_api_key": "test-gemini-key"},
    )

    # 1. list_class_files
    listed_files = await tk.list_class_files(kelas_id=77)
    assert listed_files["total_files"] == 3

    # 2. index_class_materials (tolerates 404 on missing file, indexes good ones + inline prompt)
    idx_res = await tk.index_class_materials(kelas_id=77)
    assert idx_res["indexed_count"] == 3  # 1 inline tugas prompt + 2 files
    assert idx_res["error_count"] == 1
    assert idx_res["embedding_provider"] == "gemini"

    # Re-indexing immediately skips unchanged SHA-256 docs
    idx_again = await tk.index_class_materials(kelas_id=77)
    assert idx_again["indexed_count"] == 0
    assert idx_again["skipped_unchanged_count"] == 3

    # 3. search_materials (hybrid RRF)
    search_res = await tk.search_materials(query="ketergantungan transitif Normalisasi 3NF", kelas_id=77)
    assert search_res["search_mode_used"] == "hybrid_rrf"
    assert search_res["total_hits"] >= 1
    assert any("Normalisasi" in h["content"] for h in search_res["results"])

    # 4. read_document via base64 + pagination + blocking arbitrary remote server file_path
    b64_pdf = base64.b64encode(_make_text_pdf(["A" * 600, "B" * 600])).decode("ascii")
    read_page1 = await tk.read_document(
        file_base64=b64_pdf,
        file_name="modul_panjang.pdf",
        kelas_id=77,
        source_kind="materi",
        max_chars=550,
    )
    assert read_page1["has_more"] is True
    assert read_page1["rag_status"]["indexed"] is True

    outside_file = tmp_path / "outside.txt"
    outside_file.write_text("rahasia server", encoding="utf-8")
    with pytest.raises(LmsValidationError, match="blocked in remote HTTP mode"):
        await tk.read_document(file_path=str(outside_file))

    # 5. list & delete guard
    listed_docs = await tk.list_indexed_materials(kelas_id=77)
    assert listed_docs["total_documents"] == 4

    guarded = await tk.delete_indexed_materials(kelas_id=77, confirm_delete=False)
    assert guarded["confirmation_required"] is True

    first_doc_id = listed_docs["documents"][0]["id"]
    del_one = await tk.delete_indexed_materials(document_id=first_doc_id)
    assert del_one["deleted"] is True

    del_all = await tk.delete_indexed_materials(clear_all=True, confirm_delete=True)
    assert del_all["deleted_count"] == 3
    await tk.aclose()


async def test_multi_tenant_inmemory_rag_isolation_and_quota(tmp_path: Path) -> None:
    db = InMemoryDatabase()
    alice = await db.upsert_oauth_user("alice@gmail.com")
    bob = await db.upsert_oauth_user("bob@gmail.com")

    tk_alice = _make_toolkit(
        tmp_path / "a",
        db=db,
        user_id=alice.id,
        remote_http_mode=True,
        settings_kwargs={"rag_max_docs_per_user": 1},
    )
    tk_bob = _make_toolkit(tmp_path / "b", db=db, user_id=bob.id, remote_http_mode=True)

    b64_alice = base64.b64encode(_make_text_pdf(["Rahasia Tugas Algoritma Alice"])).decode("ascii")
    b64_bob = base64.b64encode(_make_text_pdf(["Catatan Jaringan Komputer Bob"])).decode("ascii")

    res_a = await tk_alice.read_document(
        file_base64=b64_alice,
        file_name="alice_algoritma.pdf",
        source_kind="tugas",
    )
    assert res_a["rag_status"]["indexed"] is True

    # Exceeding per-user doc quota still returns extracted text safely with quota_exceeded flag
    res_a2 = await tk_alice.read_document(
        file_base64=b64_bob,
        file_name="alice_kedua.pdf",
        source_kind="materi",
    )
    assert "Jaringan Komputer Bob" in res_a2["text"]
    assert res_a2["rag_status"]["indexed"] is False
    assert res_a2["rag_status"]["quota_exceeded"] is True

    await tk_bob.read_document(
        file_base64=b64_bob,
        file_name="bob_jarkom.pdf",
        source_kind="materi",
    )

    alice_hits = await tk_alice.search_materials(query="Algoritma")
    assert alice_hits["total_hits"] == 1
    assert "Alice" in alice_hits["results"][0]["content"]

    bob_searching_alice = await tk_bob.search_materials(query="Alice Algoritma")
    assert bob_searching_alice["total_hits"] == 0

    await tk_alice.aclose()
    await tk_bob.aclose()


async def test_sqlite_rag_store_fts5_sanitizes_punctuation_and_neighbors(tmp_path: Path) -> None:
    store = SqliteRagStore(tmp_path / "rag.sqlite3")
    doc = RagDocumentInput(
        source_key="src:1:materi:abc",
        kelas_id=1,
        course_name="Pemrograman",
        sesi_number=2,
        source_kind="materi",
        title="Pointer C++",
        filename="pointer.txt",
        content_sha256="deadbeef",
        char_count=300,
        chunk_count=2,
        page_count=1,
        extraction_method="text",
    )
    chunks = [
        RagChunkInput(chunk_index=0, page_label="Halaman 1", content="Bagian awal definisi pointer C++ dan memori."),
        RagChunkInput(chunk_index=1, page_label="Halaman 1", content="Contoh implementasi dereference operator *ptr."),
    ]
    await store.replace_document(doc, chunks, max_docs=10, max_chunks=100)

    # Punctuation query must not fail SQLite FTS5 parser
    hits = await store.search_chunks(
        query='pointer C++ (*ptr) - "memori": bagaimana?',
        query_embedding=None,
        embedding_model=None,
        include_neighbors=True,
    )
    assert len(hits) >= 1
    assert hits[0].next_chunk is not None or hits[0].previous_chunk is not None


async def test_postgres_rag_schema_and_query_parameterization() -> None:
    migration = Path(r"D:\mcp\stmik-mi-lms-mcp\migrations\002_rag.sql").read_text(encoding="utf-8")
    assert "CREATE EXTENSION IF NOT EXISTS vector;" in migration
    assert "mcp_rag_documents" in migration
    assert "mcp_rag_chunks" in migration
    assert "vector_cosine_ops" in migration
    assert "to_tsvector('indonesian', content)" in migration
    assert hasattr(PostgresDatabase, "search_rag_chunks")

    tools = await mcp.list_tools()
    by_name = {t.name: t for t in tools}
    for name in (
        "lms_list_class_files",
        "lms_read_document",
        "lms_index_class_materials",
        "lms_search_materials",
        "lms_list_indexed_materials",
        "lms_delete_indexed_materials",
    ):
        assert name in by_name


def test_discover_class_documents_real_stmik_payload_shapes() -> None:
    settings = Settings(
        base_url="https://lms.stmik-mi.ac.id",
        siakad_base_url="https://siakadmi.stmik-mi.ac.id",
    )
    detail = {
        "siakad_app": "https://siakadmi.stmik-mi.ac.id",
        "kelas": {
            "id": 1808,
            "matakuliah": "Risk Assessment Manajamen System (RASM)",
            "matakuliah_id": 105,
            "rps": "RPS-Risk Assessment Manajamen System (RASM) (20261).pdf",
            "sesi": [
                {
                    "sesi_id": 42449,
                    "sesi": 7,
                    "rencana_materi": "Praktik membuat matriks risiko dan diskusi hasil",
                    "matakuliah_id": 105,
                    "materi": "Materi Pertemuan - 7 Risk Assessment Manajamen System (RASM).pptx",
                    "link_materi": [
                        "https://youtu.be/rasm-demo",
                        "/storage/panduan_matriks.pdf",
                    ],
                    "tugas": {
                        "tugas_id": 2646,
                        "nama_tugas": "Tugas Matriks Risiko",
                        "deskripsi_tugas": "Susun matriks kemungkinan x dampak 5x5 beserta penjelasannya.",
                        "lampiran_tugas": "Tugas Pertemuan 3.pptx",
                        "uploaded_file": None,
                        "path": "https://lms.stmik-mi.ac.id/storage/tugas/lampiran_tugas/20261/1808/jawaban/7",
                    },
                    "forum": {
                        "forum_id": 91,
                        "forum_title": "Diskusi Matriks",
                        "isi_forum": "Bahas kelebihan dan keterbatasan matriks risiko.",
                    },
                }
            ],
        },
        "announcements": [
            {
                "pengumuman_id": 12,
                "judul": "Jadwal Pengganti",
                "isi_pengumuman": "<p>Kuliah pengganti dilaksanakan hari Sabtu.</p>",
                "file_lampiran": "Jadwal Revisi.pdf",
            }
        ],
    }

    discovered = discover_class_documents(detail, settings)
    by_url = {f.url_or_path: f for f in discovered.files}
    assert "https://siakadmi.stmik-mi.ac.id/download_rps/105" in by_url
    assert by_url["https://siakadmi.stmik-mi.ac.id/download_rps/105"].portal == "siakad"
    assert (
        by_url["https://siakadmi.stmik-mi.ac.id/download_rps/105"].filename_hint
        == "RPS-Risk Assessment Manajamen System (RASM) (20261).pdf"
    )
    assert "https://siakadmi.stmik-mi.ac.id/download_materi/105/7" in by_url
    materi = by_url["https://siakadmi.stmik-mi.ac.id/download_materi/105/7"]
    assert materi.portal == "siakad"
    assert materi.sesi_number == 7
    assert materi.filename_hint == "Materi Pertemuan - 7 Risk Assessment Manajamen System (RASM).pptx"
    assert "/storage/panduan_matriks.pdf" in by_url
    assert "/akademik/download_lampiran_tugas/2646" in by_url
    assert by_url["/akademik/download_lampiran_tugas/2646"].filename_hint == "Tugas Pertemuan 3.pptx"
    assert "/pengumuman_kelas/download_lampiran_pengumuman/12" in by_url
    assert by_url["/pengumuman_kelas/download_lampiran_pengumuman/12"].filename_hint == "Jadwal Revisi.pdf"
    assert all("/jawaban/7" not in url for url in by_url)
    assert any(link["url"] == "https://youtu.be/rasm-demo" for link in discovered.external_links)
    inline_blob = "\n".join(item.text for item in discovered.inline_texts)
    assert "matriks kemungkinan x dampak" in inline_blob
    assert "keterbatasan matriks risiko" in inline_blob
    assert "Kuliah pengganti dilaksanakan" in inline_blob

    detail_untrusted = {**detail, "siakad_app": "https://evil.attacker.example"}
    safe_discovered = discover_class_documents(detail_untrusted, settings)
    safe_urls = {f.url_or_path for f in safe_discovered.files}
    assert "https://siakadmi.stmik-mi.ac.id/download_materi/105/7" in safe_urls
    assert all("attacker.example" not in u for u in safe_urls)
