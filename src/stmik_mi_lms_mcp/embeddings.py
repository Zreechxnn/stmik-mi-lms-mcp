"""Optional HTTP clients for Gemini / OpenAI embeddings and Vision OCR."""

from __future__ import annotations

import asyncio
import base64
import math
from typing import Any

import httpx

from .config import Settings

_GEMINI_API_BASE = "https://generativelanguage.googleapis.com/v1beta"
_OPENAI_API_BASE = "https://api.openai.com/v1"
_OCR_PROMPT = (
    "Transkrip seluruh teks, judul, soal, tabel (format Markdown), dan instruksi penting "
    "dari dokumen atau gambar materi/tugas perkuliahan ini secara akurat dan lengkap. "
    "Jangan menambahkan opini atau teks di luar isi dokumen."
)
_MAX_EMBED_BATCH_SIZE = 32
_MAX_OCR_BYTES = 15 * 1024 * 1024


def l2_normalize(vector: list[float]) -> list[float]:
    """Return L2-normalized copy of a vector."""
    norm = math.sqrt(sum(v * v for v in vector))
    if norm <= 0.0:
        return vector
    return [v / norm for v in vector]


class ExternalAiError(RuntimeError):
    """Raised when an external embedding or Vision OCR HTTP call fails."""


class EmbeddingAndVisionClient:
    """Async HTTP client wrapping Gemini and OpenAI embedding & Vision OCR endpoints."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self._http: httpx.AsyncClient | None = None

    def _client(self) -> httpx.AsyncClient:
        if self._http is None or self._http.is_closed:
            self._http = httpx.AsyncClient(
                timeout=httpx.Timeout(30.0, connect=10.0),
            )
        return self._http

    async def aclose(self) -> None:
        """Close underlying HTTP connection pool."""
        if self._http is not None and not self._http.is_closed:
            await self._http.aclose()
            self._http = None

    @property
    def embedding_provider(self) -> str | None:
        provider, _ = self.settings.effective_embedding_backend()
        return provider

    @property
    def embedding_model(self) -> str | None:
        _, model = self.settings.effective_embedding_backend()
        return model

    @property
    def embedding_model_key(self) -> str | None:
        provider, model = self.settings.effective_embedding_backend()
        if not provider or not model:
            return None
        return f"{provider}:{model}:{self.settings.rag_embedding_dimensions}"

    @property
    def ocr_available(self) -> bool:
        return bool(
            self.settings.rag_ocr_enabled
            and (self.settings.gemini_api_key or self.settings.openai_api_key)
        )

    @property
    def ocr_supports_pdf(self) -> bool:
        return bool(self.settings.rag_ocr_enabled and self.settings.gemini_api_key)

    async def _post_json_with_retry(
        self,
        url: str,
        *,
        headers: dict[str, str],
        payload: dict[str, Any],
        provider_label: str,
    ) -> dict[str, Any]:
        client = self._client()
        last_exc: Exception | None = None
        for attempt in range(3):
            try:
                resp = await client.post(url, headers=headers, json=payload)
            except httpx.HTTPError as exc:
                last_exc = exc
                if attempt < 2:
                    await asyncio.sleep(0.5 * (attempt + 1))
                    continue
                raise ExternalAiError(
                    f"Gagal menghubungi layanan {provider_label} ({type(exc).__name__})."
                ) from exc

            if resp.status_code in {429, 500, 502, 503, 504} and attempt < 2:
                await asyncio.sleep(0.8 * (attempt + 1))
                continue

            if resp.status_code >= 400:
                detail = ""
                try:
                    err_body = resp.json()
                    if isinstance(err_body, dict):
                        err_obj = err_body.get("error")
                        if isinstance(err_obj, dict) and err_obj.get("message"):
                            detail = str(err_obj["message"])[:200]
                except ValueError:
                    detail = ""
                raise ExternalAiError(
                    f"{provider_label} API HTTP {resp.status_code}"
                    + (f": {detail}" if detail else "")
                )

            try:
                parsed = resp.json()
            except ValueError as exc:
                raise ExternalAiError(f"Respons JSON dari {provider_label} tidak valid.") from exc
            if not isinstance(parsed, dict):
                raise ExternalAiError(f"Format respons {provider_label} tidak terduga.")
            return parsed

        raise ExternalAiError(f"Gagal memanggil {provider_label}: {last_exc}")

    async def embed_query(self, text: str) -> list[float] | None:
        """Compute L2-normalized embedding for a search query, or None if unavailable."""
        provider, model = self.settings.effective_embedding_backend()
        if not provider or not model:
            return None
        cleaned = text.strip()
        if not cleaned:
            return None

        if provider == "gemini":
            model_id = model.removeprefix("models/")
            url = f"{_GEMINI_API_BASE}/models/{model_id}:embedContent"
            data = await self._post_json_with_retry(
                url,
                headers={"x-goog-api-key": self.settings.gemini_api_key or ""},
                payload={
                    "model": f"models/{model_id}",
                    "content": {"parts": [{"text": cleaned}]},
                    "taskType": "RETRIEVAL_QUERY",
                    "outputDimensionality": self.settings.rag_embedding_dimensions,
                },
                provider_label="Gemini Embedding",
            )
            values = ((data.get("embedding") or {}).get("values")) or []
            if len(values) != self.settings.rag_embedding_dimensions:
                raise ExternalAiError("Dimensi embedding query Gemini tidak sesuai konfigurasi.")
            return l2_normalize([float(x) for x in values])

        vectors = await self._embed_openai([cleaned], model=model)
        return vectors[0]

    async def embed_documents(self, texts: list[str]) -> list[list[float]] | None:
        """Compute L2-normalized embeddings for document chunks, or None if disabled."""
        provider, model = self.settings.effective_embedding_backend()
        if not provider or not model:
            return None
        if not texts:
            return []

        results: list[list[float]] = []
        for start in range(0, len(texts), _MAX_EMBED_BATCH_SIZE):
            batch = texts[start : start + _MAX_EMBED_BATCH_SIZE]
            if provider == "gemini":
                results.extend(await self._embed_gemini_batch(batch, model=model))
            else:
                results.extend(await self._embed_openai(batch, model=model))
        return results

    async def _embed_gemini_batch(self, texts: list[str], *, model: str) -> list[list[float]]:
        model_id = model.removeprefix("models/")
        url = f"{_GEMINI_API_BASE}/models/{model_id}:batchEmbedContents"
        requests_payload = [
            {
                "model": f"models/{model_id}",
                "content": {"parts": [{"text": item}]},
                "taskType": "RETRIEVAL_DOCUMENT",
                "outputDimensionality": self.settings.rag_embedding_dimensions,
            }
            for item in texts
        ]
        data = await self._post_json_with_retry(
            url,
            headers={"x-goog-api-key": self.settings.gemini_api_key or ""},
            payload={"requests": requests_payload},
            provider_label="Gemini Embedding",
        )
        raw_embeddings = data.get("embeddings")
        if not isinstance(raw_embeddings, list) or len(raw_embeddings) != len(texts):
            raise ExternalAiError("Jumlah embedding Gemini tidak sesuai jumlah chunk.")
        vectors: list[list[float]] = []
        for item in raw_embeddings:
            values = item.get("values") if isinstance(item, dict) else None
            if not isinstance(values, list) or len(values) != self.settings.rag_embedding_dimensions:
                raise ExternalAiError("Dimensi embedding Gemini tidak sesuai konfigurasi.")
            vectors.append(l2_normalize([float(x) for x in values]))
        return vectors

    async def _embed_openai(self, texts: list[str], *, model: str) -> list[list[float]]:
        payload: dict[str, Any] = {"model": model, "input": texts}
        if model.startswith("text-embedding-3"):
            payload["dimensions"] = self.settings.rag_embedding_dimensions
        data = await self._post_json_with_retry(
            f"{_OPENAI_API_BASE}/embeddings",
            headers={"Authorization": f"Bearer {self.settings.openai_api_key or ''}"},
            payload=payload,
            provider_label="OpenAI Embedding",
        )
        raw_items = data.get("data")
        if not isinstance(raw_items, list) or len(raw_items) != len(texts):
            raise ExternalAiError("Jumlah embedding OpenAI tidak sesuai jumlah teks.")
        ordered = sorted(raw_items, key=lambda row: int(row.get("index", 0)))
        vectors: list[list[float]] = []
        for row in ordered:
            values = row.get("embedding") if isinstance(row, dict) else None
            if not isinstance(values, list) or not values:
                raise ExternalAiError("Vector embedding OpenAI kosong.")
            vectors.append(l2_normalize([float(x) for x in values]))
        return vectors

    async def ocr_bytes(
        self,
        data: bytes,
        *,
        mime_type: str,
        filename: str,
    ) -> tuple[str, str]:
        """Extract text from image or scanned PDF via Gemini or OpenAI Vision HTTP API."""
        if not self.settings.rag_ocr_enabled:
            raise ExternalAiError("Vision OCR dinonaktifkan melalui RAG_OCR_ENABLED=false.")
        if len(data) > _MAX_OCR_BYTES:
            raise ExternalAiError(
                f"File '{filename}' melebihi batas {_MAX_OCR_BYTES // (1024 * 1024)} MB untuk Vision OCR."
            )

        encoded = base64.b64encode(data).decode("ascii")
        if self.settings.gemini_api_key:
            model_id = self.settings.rag_gemini_ocr_model.removeprefix("models/")
            resp = await self._post_json_with_retry(
                f"{_GEMINI_API_BASE}/models/{model_id}:generateContent",
                headers={"x-goog-api-key": self.settings.gemini_api_key},
                payload={
                    "contents": [
                        {
                            "parts": [
                                {"text": _OCR_PROMPT},
                                {"inline_data": {"mime_type": mime_type, "data": encoded}},
                            ]
                        }
                    ]
                },
                provider_label="Gemini Vision OCR",
            )
            candidates = resp.get("candidates") or []
            parts = (((candidates[0] if candidates else {}).get("content") or {}).get("parts")) or []
            extracted = "\n".join(
                str(part.get("text") or "") for part in parts if isinstance(part, dict)
            ).strip()
            if not extracted:
                raise ExternalAiError("Gemini Vision OCR tidak menghasilkan teks.")
            return extracted, f"gemini-vision:{model_id}"

        if self.settings.openai_api_key and mime_type.startswith("image/"):
            model_id = self.settings.rag_openai_ocr_model
            resp = await self._post_json_with_retry(
                f"{_OPENAI_API_BASE}/chat/completions",
                headers={"Authorization": f"Bearer {self.settings.openai_api_key}"},
                payload={
                    "model": model_id,
                    "messages": [
                        {
                            "role": "user",
                            "content": [
                                {"type": "text", "text": _OCR_PROMPT},
                                {
                                    "type": "image_url",
                                    "image_url": {"url": f"data:{mime_type};base64,{encoded}"},
                                },
                            ],
                        }
                    ],
                },
                provider_label="OpenAI Vision OCR",
            )
            choices = resp.get("choices") or []
            msg = (choices[0] if choices else {}).get("message") or {}
            extracted = str(msg.get("content") or "").strip()
            if not extracted:
                raise ExternalAiError("OpenAI Vision OCR tidak menghasilkan teks.")
            return extracted, f"openai-vision:{model_id}"

        raise ExternalAiError(
            "Vision OCR tidak tersedia untuk tipe file ini tanpa GEMINI_API_KEY / OPENAI_API_KEY."
        )


__all__ = ["EmbeddingAndVisionClient", "ExternalAiError", "l2_normalize"]
