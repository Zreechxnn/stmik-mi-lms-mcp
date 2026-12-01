"""LMS class attachment discovery, HTML text normalization, and URL classification."""

from __future__ import annotations

import html
import re
from dataclasses import dataclass, field
from html.parser import HTMLParser
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlparse

from .config import Settings, extract_hostname, is_valid_https_url

_DOCUMENT_EXTENSION_RE = re.compile(
    r"\.(pdf|docx?|pptx?|xlsx?|xlsm|txt|md|csv|tsv|json|html?|xml|sql|py|java|js|ts|jpe?g|png|webp)(?:$|[?#])",
    re.IGNORECASE,
)
_STORAGE_OR_DOWNLOAD_RE = re.compile(
    r"(?:download|lampiran|materi|rps|storage/|uploads/|files/|soal)",
    re.IGNORECASE,
)
_EXPLICIT_FILE_KEYS: frozenset[str] = frozenset(
    {
        "file",
        "file_url",
        "file_path",
        "file_materi",
        "file_tugas",
        "file_rps",
        "file_soal",
        "file_kuis",
        "lampiran",
        "dokumen",
        "attachment",
        "url_file",
        "download_url",
        "rps_url",
        "soal_url",
    }
)
_INLINE_TEXT_KEYS: tuple[str, ...] = (
    "deskripsi",
    "description",
    "instruksi",
    "instructions",
    "keterangan",
    "catatan",
    "isi",
    "konten",
    "content",
    "pengumuman",
    "detail",
    "soal",
    "rencana_materi",
)
_TITLE_KEYS: tuple[str, ...] = (
    "judul",
    "nama_materi",
    "nama_tugas",
    "nama_kuis",
    "nama_ujian",
    "nama_file",
    "nama",
    "title",
    "label",
    "topik",
    "rencana_materi",
)


class _TextHTMLParser(HTMLParser):
    """Lightweight HTML-to-readable-text converter using Python stdlib."""

    _BLOCK_TAGS = frozenset(
        {"p", "br", "div", "li", "tr", "h1", "h2", "h3", "h4", "h5", "h6", "section", "article"}
    )
    _SKIP_TAGS = frozenset({"script", "style", "noscript"})

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._parts: list[str] = []
        self._skip_depth = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        lower = tag.lower()
        if lower in self._SKIP_TAGS:
            self._skip_depth += 1
            return
        if self._skip_depth == 0:
            if lower == "li":
                self._parts.append("\n- ")
            elif lower in self._BLOCK_TAGS:
                self._parts.append("\n")

    def handle_endtag(self, tag: str) -> None:
        lower = tag.lower()
        if lower in self._SKIP_TAGS and self._skip_depth > 0:
            self._skip_depth -= 1
            return
        if self._skip_depth == 0 and lower in self._BLOCK_TAGS:
            self._parts.append("\n")

    def handle_data(self, data: str) -> None:
        if self._skip_depth == 0 and data:
            self._parts.append(data)

    def get_text(self) -> str:
        raw = html.unescape("".join(self._parts))
        lines = [re.sub(r"[ \t]+", " ", line).strip() for line in raw.splitlines()]
        cleaned: list[str] = []
        blank_run = 0
        for line in lines:
            if not line:
                blank_run += 1
                if blank_run <= 1 and cleaned:
                    cleaned.append("")
            else:
                blank_run = 0
                cleaned.append(line)
        return "\n".join(cleaned).strip()


def strip_html_to_text(raw: str) -> str:
    """Convert HTML markup cleanly to structured plain text."""
    if not raw:
        return ""
    if "<" not in raw or ">" not in raw:
        lines = [re.sub(r"[ \t]+", " ", line).strip() for line in raw.splitlines()]
        return "\n".join(line for line in lines if line).strip()
    parser = _TextHTMLParser()
    parser.feed(raw)
    parser.close()
    return parser.get_text()


@dataclass(slots=True)
class DiscoveredFile:
    """Normalized downloadable lecturer document discovered inside a class payload."""

    source_kind: str
    kelas_id: int | None
    course_name: str
    sesi_number: int | None
    sesi_id: int | None
    topic: str | None
    title: str
    url_or_path: str
    portal: str
    filename_hint: str
    inline_text: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_kind": self.source_kind,
            "kelas_id": self.kelas_id,
            "course_name": self.course_name,
            "sesi_number": self.sesi_number,
            "sesi_id": self.sesi_id,
            "topic": self.topic,
            "title": self.title,
            "url_or_path": self.url_or_path,
            "portal": self.portal,
            "filename_hint": self.filename_hint,
            "inline_text": self.inline_text,
        }


@dataclass(slots=True)
class DiscoveredInlineText:
    """Inline textual material, assignment prompt, or announcement from LMS."""

    source_kind: str
    source_key: str
    kelas_id: int | None
    course_name: str
    sesi_number: int | None
    sesi_id: int | None
    title: str
    text: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_kind": self.source_kind,
            "source_key": self.source_key,
            "kelas_id": self.kelas_id,
            "course_name": self.course_name,
            "sesi_number": self.sesi_number,
            "sesi_id": self.sesi_id,
            "title": self.title,
            "text": self.text,
        }


@dataclass(slots=True)
class ClassDiscoveryResult:
    """Inventory of lecturer files, inline prompts, and external links for a class."""

    kelas_id: int | None
    course_name: str
    files: list[DiscoveredFile] = field(default_factory=list)
    inline_texts: list[DiscoveredInlineText] = field(default_factory=list)
    external_links: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "kelas_id": self.kelas_id,
            "course_name": self.course_name,
            "total_files": len(self.files),
            "total_inline_texts": len(self.inline_texts),
            "total_external_links": len(self.external_links),
            "files": [item.to_dict() for item in self.files],
            "inline_texts": [item.to_dict() for item in self.inline_texts],
            "external_links": list(self.external_links),
        }


def _first_nonempty_str(mapping: dict[str, Any], keys: tuple[str, ...]) -> str | None:
    for key in keys:
        val = mapping.get(key)
        if isinstance(val, str) and val.strip():
            return strip_html_to_text(val.strip())
    return None


def _combine_inline_text(mapping: dict[str, Any], *, exclude: str | None = None) -> str | None:
    sections: list[str] = []
    seen: set[str] = set()
    if exclude:
        seen.add(exclude.strip())
    for key in _INLINE_TEXT_KEYS:
        raw = mapping.get(key)
        if isinstance(raw, str) and raw.strip():
            cleaned = strip_html_to_text(raw)
            if cleaned and cleaned not in seen:
                seen.add(cleaned)
                sections.append(cleaned)
    if not sections:
        return None
    return "\n\n".join(sections)


def _classify_ref(
    raw_value: str,
    *,
    key_name: str,
    settings: Settings,
) -> tuple[str, str, str] | None:
    """Return ('internal', normalized_url_or_path, portal) or ('external', url, 'external')."""
    candidate = raw_value.strip()
    if not candidate or len(candidate) > 2048:
        return None
    if candidate.startswith(("mailto:", "tel:", "javascript:", "data:")):
        return None

    lower_key = key_name.lower()
    if candidate.startswith(("http://", "https://")):
        if settings.is_allowed_url(candidate):
            siakad_host = extract_hostname(settings.siakad_base_url)
            target_host = (urlparse(candidate).hostname or "").lower()
            portal = "siakad" if target_host == siakad_host else "lms"
            return ("internal", candidate, portal)
        if is_valid_https_url(candidate):
            return ("external", candidate, "external")
        return None

    if candidate.startswith("//"):
        return None

    if candidate.startswith("/"):
        if _DOCUMENT_EXTENSION_RE.search(candidate) or _STORAGE_OR_DOWNLOAD_RE.search(candidate):
            return ("internal", candidate, "lms")
        if lower_key in _EXPLICIT_FILE_KEYS:
            return ("internal", candidate, "lms")
        return None

    if lower_key in _EXPLICIT_FILE_KEYS and not any(ch.isspace() for ch in candidate):
        rel = "/" + candidate.lstrip("./")
        if rel.startswith("/storage/") or _DOCUMENT_EXTENSION_RE.search(rel) or "/" in rel:
            return ("internal", rel, "lms")
        return ("internal", f"/storage/{candidate.lstrip('/')}", "lms")

    if _DOCUMENT_EXTENSION_RE.search(candidate) and "/" in candidate and " " not in candidate:
        return ("internal", "/" + candidate.lstrip("/"), "lms")

    return None


def _filename_from_ref(url_or_path: str, fallback_title: str) -> str:
    parsed_path = urlparse(url_or_path).path
    tail = Path(parsed_path).name.strip()
    if tail and "." in tail:
        return tail
    safe = re.sub(r"[^\w.\-]+", "_", fallback_title.strip()).strip("_") or "dokumen"
    return tail or safe


def _collect_refs_recursive(
    node: Any,
    *,
    settings: Settings,
    key_name: str = "",
    out_internal: list[tuple[str, str]],
    out_external: list[str],
) -> None:
    if isinstance(node, str):
        classified = _classify_ref(node, key_name=key_name, settings=settings)
        if classified is not None:
            kind, ref, portal = classified
            if kind == "internal":
                out_internal.append((ref, portal))
            else:
                out_external.append(ref)
        return

    if isinstance(node, list):
        for item in node:
            _collect_refs_recursive(
                item,
                settings=settings,
                key_name=key_name,
                out_internal=out_internal,
                out_external=out_external,
            )
        return

    if isinstance(node, dict):
        for sub_key, sub_val in node.items():
            _collect_refs_recursive(
                sub_val,
                settings=settings,
                key_name=str(sub_key),
                out_internal=out_internal,
                out_external=out_external,
            )


def _infer_source_kind(container_key: str, item: dict[str, Any], ref: str = "") -> str:
    joined = f"{container_key} {ref} {item.get('jenis', '')}".lower()
    if "rps" in joined:
        return "rps"
    if "tugas" in joined or "assignment" in joined:
        return "tugas"
    if "kuis" in joined or "quiz" in joined:
        return "kuis"
    if "ujian" in joined or "uts" in joined or "uas" in joined or "soal" in joined:
        return "ujian"
    if "pengumuman" in joined or "announcement" in joined:
        return "pengumuman"
    return "materi"


def discover_class_documents(
    class_detail: dict[str, Any],
    settings: Settings,
    *,
    include_inline_prompts: bool = True,
    include_announcements: bool = True,
) -> ClassDiscoveryResult:
    """Normalize lecturer files, inline prompts, and external links from get_class_detail output."""
    kelas = class_detail.get("kelas") if isinstance(class_detail.get("kelas"), dict) else {}
    raw_kelas_id = kelas.get("id") or kelas.get("kelas_id")
    kelas_id = int(raw_kelas_id) if isinstance(raw_kelas_id, (int, str)) and str(raw_kelas_id).isdigit() else None
    course_name = (
        _first_nonempty_str(
            kelas,
            ("nama_matakuliah", "matakuliah", "nama_mk", "nama_kelas", "nama"),
        )
        or (f"Kelas {kelas_id}" if kelas_id else "Kelas LMS")
    )

    result = ClassDiscoveryResult(kelas_id=kelas_id, course_name=course_name)
    seen_files: set[tuple[str, str]] = set()
    seen_ext: set[tuple[str, int | None]] = set()

    def _register_entry(
        *,
        container_key: str,
        item: dict[str, Any],
        sesi_number: int | None,
        sesi_id: int | None,
        topic: str | None,
        fallback_title: str,
        record_inline: bool = True,
    ) -> None:
        title = _first_nonempty_str(item, _TITLE_KEYS) or fallback_title
        inline_text = _combine_inline_text(item, exclude=title)
        source_kind = _infer_source_kind(container_key, item)

        internal_refs: list[tuple[str, str]] = []
        external_refs: list[str] = []
        _collect_refs_recursive(
            item,
            settings=settings,
            key_name=container_key,
            out_internal=internal_refs,
            out_external=external_refs,
        )

        for ref, portal in internal_refs:
            normalized_abs = urljoin(
                (settings.siakad_base_url if portal == "siakad" else settings.base_url) + "/",
                ref.lstrip("/") if not ref.startswith("/") else ref,
            ) if ref.startswith("/") else ref
            kind = _infer_source_kind(container_key, item, ref)
            dedup_key = (normalized_abs, kind)
            if dedup_key in seen_files:
                continue
            seen_files.add(dedup_key)
            result.files.append(
                DiscoveredFile(
                    source_kind=kind,
                    kelas_id=kelas_id,
                    course_name=course_name,
                    sesi_number=sesi_number,
                    sesi_id=sesi_id,
                    topic=topic,
                    title=title,
                    url_or_path=ref,
                    portal=portal,
                    filename_hint=_filename_from_ref(ref, title),
                    inline_text=inline_text,
                )
            )

        for ext_url in external_refs:
            if (ext_url, sesi_number) in seen_ext:
                continue
            seen_ext.add((ext_url, sesi_number))
            result.external_links.append(
                {
                    "source_kind": source_kind,
                    "sesi_number": sesi_number,
                    "sesi_id": sesi_id,
                    "title": title,
                    "url": ext_url,
                }
            )

        if include_inline_prompts and record_inline and inline_text and len(inline_text) >= 12:
            raw_item_id = item.get("id") or item.get("tugas_id") or item.get("materi_id") or item.get("kuis_id") or ""
            source_key = f"inline:{kelas_id or 0}:{source_kind}:{sesi_number or 0}:{raw_item_id}:{title[:48]}"
            result.inline_texts.append(
                DiscoveredInlineText(
                    source_kind=source_kind,
                    source_key=source_key,
                    kelas_id=kelas_id,
                    course_name=course_name,
                    sesi_number=sesi_number,
                    sesi_id=sesi_id,
                    title=title,
                    text=f"{title}\n\n{inline_text}" if title not in inline_text else inline_text,
                )
            )

    # 1. Top-level class files such as RPS / syllabus
    rps_keys = {k: v for k, v in kelas.items() if k != "sesi"}
    _register_entry(
        container_key="rps",
        item=rps_keys,
        sesi_number=None,
        sesi_id=None,
        topic="RPS / Info Kelas",
        fallback_title=f"RPS {course_name}",
        record_inline=False,
    )

    # 2. Meeting sessions (`sesi`)
    sessions = kelas.get("sesi")
    if isinstance(sessions, list):
        for idx, sesi_item in enumerate(sessions, start=1):
            if not isinstance(sesi_item, dict):
                continue
            raw_sesi = sesi_item.get("sesi")
            sesi_num = int(raw_sesi) if isinstance(raw_sesi, int) or (isinstance(raw_sesi, str) and raw_sesi.isdigit()) else idx
            raw_sid = sesi_item.get("sesi_id") or sesi_item.get("id")
            sesi_id = int(raw_sid) if isinstance(raw_sid, int) or (isinstance(raw_sid, str) and raw_sid.isdigit()) else None
            topic = _first_nonempty_str(sesi_item, ("rencana_materi", "topik", "judul", "materi_singkat"))

            # Direct attachment keys directly on sesi_item (e.g. file_materi, rps, etc.)
            scalar_sesi = {
                k: v
                for k, v in sesi_item.items()
                if not isinstance(v, list)
            }
            _register_entry(
                container_key="materi",
                item=scalar_sesi,
                sesi_number=sesi_num,
                sesi_id=sesi_id,
                topic=topic,
                fallback_title=topic or f"Pertemuan {sesi_num}",
                record_inline=bool(include_inline_prompts and len((_combine_inline_text(scalar_sesi) or "")) >= 20),
            )

            # Nested collections inside sesi (materi, tugas, kuis, ujian, lampiran, forum)
            for list_key in (
                "materi",
                "materis",
                "bahan_ajar",
                "tugas",
                "tugass",
                "assignments",
                "kuis",
                "quizzes",
                "ujian",
                "lampiran",
                "attachments",
                "files",
            ):
                nested = sesi_item.get(list_key)
                nested_items = nested if isinstance(nested, list) else ([nested] if isinstance(nested, dict) else [])
                for item_idx, sub_item in enumerate(nested_items, start=1):
                    if isinstance(sub_item, dict):
                        _register_entry(
                            container_key=list_key,
                            item=sub_item,
                            sesi_number=sesi_num,
                            sesi_id=sesi_id,
                            topic=topic,
                            fallback_title=f"{list_key.capitalize()} Pertemuan {sesi_num} #{item_idx}",
                        )

    # 3. Class announcements
    if include_announcements:
        raw_ann = class_detail.get("announcements")
        ann_items = (
            raw_ann
            if isinstance(raw_ann, list)
            else (raw_ann.get("data") if isinstance(raw_ann, dict) and isinstance(raw_ann.get("data"), list) else [])
        )
        for idx, ann in enumerate(ann_items, start=1):
            if isinstance(ann, dict):
                _register_entry(
                    container_key="pengumuman",
                    item=ann,
                    sesi_number=None,
                    sesi_id=None,
                    topic="Pengumuman Kelas",
                    fallback_title=f"Pengumuman #{idx}",
                )

    return result


__all__ = [
    "ClassDiscoveryResult",
    "DiscoveredFile",
    "DiscoveredInlineText",
    "discover_class_documents",
    "strip_html_to_text",
]
