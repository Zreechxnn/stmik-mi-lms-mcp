"""Document text extraction and OCR orchestration for lecturer materials and assignments."""

from __future__ import annotations

import asyncio
import hashlib
import io
import json
import re
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal, Protocol

from .lms_files import strip_html_to_text

OcrMode = Literal["auto", "always", "never"]

_MAX_ZIP_ENTRIES = 2000
_MAX_ZIP_UNCOMPRESSED_BYTES = 60 * 1024 * 1024
_MAX_ZIP_RATIO = 120
_MAX_PDF_PAGES = 250
_MAX_XLSX_ROWS_PER_SHEET = 2000
_MAX_DOCUMENT_CHARS = 300_000
_MIN_PDF_CHARS_PER_PAGE_FOR_TEXT = 40

_IMAGE_EXTENSIONS: dict[str, str] = {
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".png": "image/png",
    ".webp": "image/webp",
}

_CONTENT_TYPE_EXT_MAP: tuple[tuple[str, str], ...] = (
    ("application/pdf", ".pdf"),
    ("application/vnd.openxmlformats-officedocument.wordprocessingml.document", ".docx"),
    ("application/vnd.openxmlformats-officedocument.presentationml.presentation", ".pptx"),
    ("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", ".xlsx"),
    ("application/vnd.ms-excel.sheet.macroenabled", ".xlsm"),
    ("application/msword", ".doc"),
    ("application/vnd.ms-powerpoint", ".ppt"),
    ("application/vnd.ms-excel", ".xls"),
    ("text/html", ".html"),
    ("text/csv", ".csv"),
    ("text/markdown", ".md"),
    ("application/json", ".json"),
    ("text/plain", ".txt"),
    ("image/png", ".png"),
    ("image/jpeg", ".jpg"),
    ("image/webp", ".webp"),
)

_TEXT_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".txt",
        ".md",
        ".csv",
        ".tsv",
        ".json",
        ".html",
        ".htm",
        ".xml",
        ".sql",
        ".py",
        ".java",
        ".js",
        ".ts",
    }
)


class DocumentExtractionError(ValueError):
    """Raised when a document cannot be parsed safely or has an unsupported format."""


class VisionOcrClient(Protocol):
    """Protocol implemented by Gemini/OpenAI OCR clients."""

    @property
    def ocr_available(self) -> bool: ...

    @property
    def ocr_supports_pdf(self) -> bool: ...

    async def ocr_bytes(
        self,
        data: bytes,
        *,
        mime_type: str,
        filename: str,
    ) -> tuple[str, str]: ...


@dataclass(slots=True)
class ExtractedPage:
    """Single extracted logical unit (PDF page, PPTX slide, XLSX sheet, or section)."""

    label: str
    text: str
    char_count: int


@dataclass(slots=True)
class ExtractedDocument:
    """Normalized extracted representation of a lecturer or student document."""

    filename: str
    format: str
    mime_type: str
    size_bytes: int
    content_sha256: str
    page_count: int
    char_count: int
    extraction_method: str
    used_ocr: bool = False
    ocr_recommended: bool = False
    warnings: list[str] = field(default_factory=list)
    pages: list[ExtractedPage] = field(default_factory=list)
    text: str = ""


def _clean_extracted_text(text: str) -> str:
    if not text:
        return ""
    cleaned = text.replace("\r\n", "\n").replace("\r", "\n")
    cleaned = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", cleaned)
    lines = [line.rstrip() for line in cleaned.splitlines()]
    normalized: list[str] = []
    blank_count = 0
    for line in lines:
        if not line.strip():
            blank_count += 1
            if blank_count <= 1 and normalized:
                normalized.append("")
        else:
            blank_count = 0
            normalized.append(line)
    return "\n".join(normalized).strip()


def _detect_ooxml_extension(data: bytes) -> str | None:
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            names = set(zf.namelist())
            if any(name.startswith("word/") for name in names):
                return ".docx"
            if any(name.startswith("ppt/") for name in names):
                return ".pptx"
            if any(name.startswith("xl/") for name in names):
                return ".xlsx"
    except zipfile.BadZipFile:
        return None
    return None


def _detect_extension(filename: str, content_type: str, data: bytes) -> str:
    ext = Path(filename).suffix.lower()
    if ext:
        return ext

    lower_ct = content_type.split(";", 1)[0].strip().lower()
    for prefix, mapped in _CONTENT_TYPE_EXT_MAP:
        if lower_ct == prefix or (prefix in lower_ct and prefix):
            return mapped

    if data.startswith(b"%PDF-"):
        return ".pdf"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return ".png"
    if data.startswith(b"\xff\xd8\xff"):
        return ".jpg"
    if data.startswith(b"RIFF") and data[8:12] == b"WEBP":
        return ".webp"
    if data.startswith(b"\xd0\xcf\x11\xe0"):
        return ".doc"
    if data.startswith(b"PK\x03\x04"):
        ooxml = _detect_ooxml_extension(data)
        if ooxml:
            return ooxml
    return ".txt"


def _check_zip_safety(data: bytes, *, filename: str) -> None:
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            infos = zf.infolist()
            if len(infos) > _MAX_ZIP_ENTRIES:
                raise DocumentExtractionError(
                    f"Archive '{filename}' has too many entries ({len(infos)})."
                )
            total_uncompressed = 0
            for info in infos:
                if info.flag_bits & 0x1:
                    raise DocumentExtractionError(
                        f"File '{filename}' is encrypted/password-protected."
                    )
                total_uncompressed += info.file_size
                if total_uncompressed > _MAX_ZIP_UNCOMPRESSED_BYTES:
                    raise DocumentExtractionError(
                        f"Archive '{filename}' exceeds safe uncompressed size limit."
                    )
                if info.compress_size > 0 and (info.file_size / info.compress_size) > _MAX_ZIP_RATIO:
                    raise DocumentExtractionError(
                        f"Archive '{filename}' failed compression-ratio safety check."
                    )
    except zipfile.BadZipFile as exc:
        raise DocumentExtractionError(
            f"File '{filename}' is not a valid ZIP/Office document."
        ) from exc


def _extract_pdf_sync(data: bytes, *, filename: str) -> tuple[list[ExtractedPage], int, list[str]]:
    from pypdf import PdfReader

    try:
        reader = PdfReader(io.BytesIO(data))
    except Exception as exc:
        raise DocumentExtractionError(f"Failed to open PDF '{filename}': {exc}") from exc

    if reader.is_encrypted:
        try:
            decrypt_result = reader.decrypt("")
        except Exception as exc:
            raise DocumentExtractionError(
                f"PDF '{filename}' is password-protected."
            ) from exc
        if decrypt_result == 0:
            raise DocumentExtractionError(f"PDF '{filename}' is password-protected.")

    total_pages = len(reader.pages)
    warnings: list[str] = []
    limit = min(total_pages, _MAX_PDF_PAGES)
    if total_pages > _MAX_PDF_PAGES:
        warnings.append(
            f"PDF memiliki {total_pages} halaman; hanya {_MAX_PDF_PAGES} halaman pertama yang diekstrak."
        )

    pages: list[ExtractedPage] = []
    for idx in range(limit):
        try:
            raw_text = reader.pages[idx].extract_text() or ""
        except Exception as exc:
            warnings.append(f"Halaman {idx + 1} gagal dibaca ({exc}).")
            raw_text = ""
        cleaned = _clean_extracted_text(raw_text)
        pages.append(
            ExtractedPage(
                label=f"Halaman {idx + 1}",
                text=cleaned,
                char_count=len(cleaned),
            )
        )
    return pages, total_pages, warnings


def _format_docx_table(table: Any) -> str:
    rows_out: list[str] = []
    for r_idx, row in enumerate(table.rows):
        cells = [_clean_extracted_text(cell.text).replace("\n", " ") for cell in row.cells]
        if any(cells):
            rows_out.append("| " + " | ".join(cells) + " |")
            if r_idx == 0:
                rows_out.append("| " + " | ".join("---" for _ in cells) + " |")
    return "\n".join(rows_out)


def _extract_docx_sync(data: bytes, *, filename: str) -> tuple[list[ExtractedPage], list[str]]:
    import docx
    from docx.table import Table
    from docx.text.paragraph import Paragraph

    _check_zip_safety(data, filename=filename)
    try:
        document = docx.Document(io.BytesIO(data))
    except Exception as exc:
        raise DocumentExtractionError(f"Failed to read DOCX '{filename}': {exc}") from exc

    blocks: list[str] = []
    for block in document.iter_inner_content():
        if isinstance(block, Paragraph):
            text = _clean_extracted_text(block.text)
            if not text:
                continue
            style_name = (block.style.name or "").lower() if block.style else ""
            if style_name.startswith("heading"):
                blocks.append(f"## {text}")
            else:
                blocks.append(text)
        elif isinstance(block, Table):
            table_md = _format_docx_table(block)
            if table_md:
                blocks.append(table_md)

    combined = _clean_extracted_text("\n\n".join(blocks))
    return [ExtractedPage(label="Dokumen", text=combined, char_count=len(combined))], []


def _extract_pptx_sync(data: bytes, *, filename: str) -> tuple[list[ExtractedPage], list[str]]:
    from pptx import Presentation

    _check_zip_safety(data, filename=filename)
    try:
        prs = Presentation(io.BytesIO(data))
    except Exception as exc:
        raise DocumentExtractionError(f"Failed to read PPTX '{filename}': {exc}") from exc

    pages: list[ExtractedPage] = []
    for idx, slide in enumerate(prs.slides, start=1):
        parts: list[str] = []
        title_shape = slide.shapes.title
        if title_shape and getattr(title_shape, "text", "").strip():
            parts.append(f"# {title_shape.text.strip()}")

        for shape in slide.shapes:
            if shape is title_shape:
                continue
            if shape.has_text_frame:
                txt = _clean_extracted_text(shape.text_frame.text)
                if txt:
                    parts.append(txt)
            if shape.has_table:
                tbl_lines: list[str] = []
                for row in shape.table.rows:
                    cells = [_clean_extracted_text(c.text).replace("\n", " ") for c in row.cells]
                    if any(cells):
                        tbl_lines.append("| " + " | ".join(cells) + " |")
                if tbl_lines:
                    parts.append("\n".join(tbl_lines))

        if slide.has_notes_slide and slide.notes_slide.notes_text_frame:
            notes = _clean_extracted_text(slide.notes_slide.notes_text_frame.text)
            if notes:
                parts.append(f"[Catatan Slide] {notes}")

        slide_text = _clean_extracted_text("\n\n".join(parts))
        pages.append(
            ExtractedPage(
                label=f"Slide {idx}",
                text=slide_text,
                char_count=len(slide_text),
            )
        )
    return pages, []


def _extract_xlsx_sync(data: bytes, *, filename: str) -> tuple[list[ExtractedPage], list[str]]:
    import openpyxl

    _check_zip_safety(data, filename=filename)
    try:
        wb = openpyxl.load_workbook(io.BytesIO(data), read_only=True, data_only=True)
    except Exception as exc:
        raise DocumentExtractionError(f"Failed to read XLSX '{filename}': {exc}") from exc

    pages: list[ExtractedPage] = []
    warnings: list[str] = []
    try:
        for sheet_name in wb.sheetnames:
            ws = wb[sheet_name]
            rows_txt: list[str] = []
            row_count = 0
            for row in ws.iter_rows(values_only=True):
                row_count += 1
                if row_count > _MAX_XLSX_ROWS_PER_SHEET:
                    warnings.append(
                        f"Sheet '{sheet_name}' dipotong setelah {_MAX_XLSX_ROWS_PER_SHEET} baris."
                    )
                    break
                cells = [str(cell).strip() if cell is not None else "" for cell in row]
                if any(cells):
                    rows_txt.append(" | ".join(cells))
            sheet_text = _clean_extracted_text("\n".join(rows_txt))
            pages.append(
                ExtractedPage(
                    label=f"Sheet: {sheet_name}",
                    text=sheet_text,
                    char_count=len(sheet_text),
                )
            )
    finally:
        wb.close()
    return pages, warnings


def _decode_text_bytes(data: bytes, *, filename: str) -> str:
    if b"\x00" in data:
        raise DocumentExtractionError(
            f"File '{filename}' contains binary bytes and cannot be decoded as plain text."
        )
    for encoding in ("utf-8-sig", "utf-8", "cp1252", "latin-1"):
        try:
            return data.decode(encoding)
        except UnicodeDecodeError:
            continue
    return data.decode("utf-8", errors="replace")


def _extract_sync(
    data: bytes,
    *,
    filename: str,
    ext: str,
    content_type: str,
) -> tuple[list[ExtractedPage], int, str, list[str]]:
    if data.startswith(b"\xd0\xcf\x11\xe0") or ext in {".doc", ".ppt", ".xls"}:
        raise DocumentExtractionError(
            f"Format Office biner lama ('{ext}') tidak didukung langsung; "
            "unduh file lewat lms_download_file atau minta dosen mengunggah PDF/DOCX/PPTX."
        )

    if ext == ".pdf":
        pages, total_pages, warnings = _extract_pdf_sync(data, filename=filename)
        return pages, total_pages, "pypdf", warnings

    if ext == ".docx":
        pages, warnings = _extract_docx_sync(data, filename=filename)
        return pages, len(pages), "python-docx", warnings

    if ext == ".pptx":
        pages, warnings = _extract_pptx_sync(data, filename=filename)
        return pages, len(pages), "python-pptx", warnings

    if ext in {".xlsx", ".xlsm"}:
        pages, warnings = _extract_xlsx_sync(data, filename=filename)
        return pages, len(pages), "openpyxl", warnings

    if ext in {".html", ".htm"} or "text/html" in content_type.lower():
        raw_text = _decode_text_bytes(data, filename=filename)
        cleaned = strip_html_to_text(raw_text)
        return [ExtractedPage(label="Halaman HTML", text=cleaned, char_count=len(cleaned))], 1, "html", []

    if ext in _TEXT_EXTENSIONS or content_type.lower().startswith("text/"):
        raw_text = _decode_text_bytes(data, filename=filename)
        if ext == ".json":
            try:
                parsed = json.loads(raw_text)
                raw_text = json.dumps(parsed, indent=2, ensure_ascii=False)
            except ValueError:
                pass
        cleaned = _clean_extracted_text(raw_text)
        return [ExtractedPage(label="Teks", text=cleaned, char_count=len(cleaned))], 1, "text", []

    raise DocumentExtractionError(
        f"Format file '{ext}' pada '{filename}' belum didukung untuk pembacaan otomatis."
    )


def _join_pages(pages: list[ExtractedPage]) -> tuple[str, list[str]]:
    sections: list[str] = []
    for page in pages:
        if page.text:
            sections.append(f"[{page.label}]\n{page.text}")
    joined = "\n\n".join(sections).strip()
    warnings: list[str] = []
    if len(joined) > _MAX_DOCUMENT_CHARS:
        joined = joined[:_MAX_DOCUMENT_CHARS].rstrip()
        warnings.append(
            f"Teks dokumen dipotong pada {_MAX_DOCUMENT_CHARS} karakter pertama."
        )
    return joined, warnings


async def extract_document_text(
    data: bytes,
    filename: str,
    *,
    content_type: str = "",
    ocr_client: VisionOcrClient | None = None,
    ocr_mode: OcrMode = "auto",
    max_bytes: int = 15 * 1024 * 1024,
) -> ExtractedDocument:
    """Safely extract structured text from LMS/SIAKAD or local documents with optional OCR."""
    if not data:
        raise DocumentExtractionError(f"File '{filename}' kosong (0 bytes).")
    if len(data) > max_bytes:
        limit_mb = max_bytes / (1024 * 1024)
        raise DocumentExtractionError(
            f"Ukuran file '{filename}' ({len(data)} bytes) melebihi batas {limit_mb:.1f} MB."
        )

    sha256 = hashlib.sha256(data).hexdigest()
    ext = _detect_extension(filename, content_type, data)
    resolved_mime = content_type.split(";", 1)[0].strip().lower() or _IMAGE_EXTENSIONS.get(
        ext, "application/octet-stream"
    )

    if ext in _IMAGE_EXTENSIONS:
        image_mime = _IMAGE_EXTENSIONS[ext]
        if ocr_mode == "never":
            raise DocumentExtractionError(
                f"File gambar '{filename}' memerlukan OCR, tetapi ocr_mode='never'."
            )
        if ocr_client is None or not ocr_client.ocr_available:
            return ExtractedDocument(
                filename=filename,
                format=ext.lstrip("."),
                mime_type=image_mime,
                size_bytes=len(data),
                content_sha256=sha256,
                page_count=1,
                char_count=0,
                extraction_method="image_no_ocr_key",
                used_ocr=False,
                ocr_recommended=True,
                warnings=[
                    "File gambar membutuhkan Vision OCR. Atur GEMINI_API_KEY atau OPENAI_API_KEY di .env agar gambar tugas/materi dapat dibaca."
                ],
                pages=[],
                text="",
            )
        ocr_text, ocr_method = await ocr_client.ocr_bytes(
            data, mime_type=image_mime, filename=filename
        )
        cleaned = _clean_extracted_text(ocr_text)
        pages = [ExtractedPage(label="Gambar (OCR)", text=cleaned, char_count=len(cleaned))]
        joined, cap_warnings = _join_pages(pages)
        return ExtractedDocument(
            filename=filename,
            format=ext.lstrip("."),
            mime_type=image_mime,
            size_bytes=len(data),
            content_sha256=sha256,
            page_count=1,
            char_count=len(joined),
            extraction_method=ocr_method,
            used_ocr=True,
            ocr_recommended=False,
            warnings=cap_warnings,
            pages=pages,
            text=joined,
        )

    pages, page_count, method, warnings = await asyncio.to_thread(
        _extract_sync,
        data,
        filename=filename,
        ext=ext,
        content_type=resolved_mime,
    )
    joined, cap_warnings = _join_pages(pages)
    all_warnings = [*warnings, *cap_warnings]
    used_ocr = False
    ocr_recommended = False

    if ext == ".pdf":
        non_empty_chars = sum(p.char_count for p in pages)
        looks_scanned = non_empty_chars < (_MIN_PDF_CHARS_PER_PAGE_FOR_TEXT * max(1, page_count))
        should_ocr = (ocr_mode == "always") or (ocr_mode == "auto" and looks_scanned)
        if should_ocr:
            if ocr_client is not None and ocr_client.ocr_available and ocr_client.ocr_supports_pdf:
                try:
                    ocr_text, ocr_method = await ocr_client.ocr_bytes(
                        data, mime_type="application/pdf", filename=filename
                    )
                    cleaned_ocr = _clean_extracted_text(ocr_text)
                    if cleaned_ocr and len(cleaned_ocr) > non_empty_chars:
                        pages = [
                            ExtractedPage(
                                label="PDF (OCR)",
                                text=cleaned_ocr,
                                char_count=len(cleaned_ocr),
                            )
                        ]
                        joined, ocr_cap_warnings = _join_pages(pages)
                        all_warnings.extend(ocr_cap_warnings)
                        method = f"{method}+{ocr_method}"
                        used_ocr = True
                except Exception as exc:
                    all_warnings.append(f"Fallback Vision OCR gagal: {exc}")
                    ocr_recommended = looks_scanned
            elif looks_scanned:
                ocr_recommended = True
                all_warnings.append(
                    "PDF terindikasi hasil scan/berbasis gambar dengan sedikit teks. "
                    "Atur GEMINI_API_KEY di .env agar PDF scan terbaca otomatis via Vision OCR."
                )

    return ExtractedDocument(
        filename=filename,
        format=ext.lstrip("."),
        mime_type=resolved_mime,
        size_bytes=len(data),
        content_sha256=sha256,
        page_count=page_count,
        char_count=len(joined),
        extraction_method=method,
        used_ocr=used_ocr,
        ocr_recommended=ocr_recommended,
        warnings=all_warnings,
        pages=pages,
        text=joined,
    )


def paginate_extracted_text(
    text: str,
    *,
    offset_chars: int = 0,
    max_chars: int = 24000,
) -> dict[str, Any]:
    """Slice extracted document text safely for LLM context windows."""
    total_chars = len(text)
    safe_offset = max(0, min(offset_chars, total_chars))
    safe_max = max(500, min(max_chars, 100_000))
    slice_end = min(total_chars, safe_offset + safe_max)
    chunk = text[safe_offset:slice_end]
    return {
        "text": chunk,
        "offset_chars": safe_offset,
        "returned_chars": len(chunk),
        "total_chars": total_chars,
        "has_more": slice_end < total_chars,
        "next_offset": slice_end if slice_end < total_chars else None,
    }


__all__ = [
    "DocumentExtractionError",
    "ExtractedDocument",
    "ExtractedPage",
    "OcrMode",
    "VisionOcrClient",
    "extract_document_text",
    "paginate_extracted_text",
]
