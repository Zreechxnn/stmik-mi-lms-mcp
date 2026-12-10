use async_trait::async_trait;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use domain::{AppError, EmbeddingProvider, OcrProvider, Result};
use reqwest::Client;
use serde_json::Value;

pub struct GeminiClient {
    http: Client,
    api_key: String,
    embed_model: String,
    ocr_model: String,
}

impl GeminiClient {
    pub fn new(api_key: String, embed_model: String, ocr_model: String) -> Result<Self> {
        let http = Client::builder()
            .build()
            .map_err(|e| AppError::Internal(format!("Failed to build Gemini client: {e}")))?;
        Ok(Self {
            http,
            api_key,
            embed_model,
            ocr_model,
        })
    }
}

#[async_trait]
impl EmbeddingProvider for GeminiClient {
    fn model_name(&self) -> &str {
        &self.embed_model
    }

    async fn embed_texts(&self, texts: &[String], dimensions: usize) -> Result<Vec<Vec<f32>>> {
        let url = format!(
            "https://generativelanguage.googleapis.com/v1beta/models/{}:batchEmbedContents?key={}",
            self.embed_model, self.api_key
        );
        let requests: Vec<Value> = texts
            .iter()
            .map(|t| {
                serde_json::json!({
                    "model": format!("models/{}", self.embed_model),
                    "content": { "parts": [{ "text": t }] },
                    "outputDimensionality": dimensions,
                })
            })
            .collect();

        let resp = self
            .http
            .post(url)
            .json(&serde_json::json!({ "requests": requests }))
            .send()
            .await
            .map_err(|e| AppError::Rag(format!("Gemini embedding request failed: {e}")))?;

        if !resp.status().is_success() {
            return Err(AppError::Rag(format!(
                "Gemini embedding HTTP {}",
                resp.status()
            )));
        }

        let body: Value = resp
            .json()
            .await
            .map_err(|e| AppError::Rag(format!("Invalid Gemini embedding JSON: {e}")))?;
        let embeddings = body
            .get("embeddings")
            .and_then(Value::as_array)
            .ok_or_else(|| {
                AppError::Rag("Missing embeddings array in Gemini response.".to_owned())
            })?;

        Ok(embeddings
            .iter()
            .map(|item| {
                item.get("values")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_f64)
                            .map(|f| f as f32)
                            .collect()
                    })
                    .unwrap_or_default()
            })
            .collect())
    }
}

#[async_trait]
impl OcrProvider for GeminiClient {
    async fn extract_text_from_image(&self, bytes: &[u8], mime_type: &str) -> Result<String> {
        let url = format!(
            "https://generativelanguage.googleapis.com/v1beta/models/{}:generateContent?key={}",
            self.ocr_model, self.api_key
        );
        let b64 = STANDARD.encode(bytes);
        let resp = self
            .http
            .post(url)
            .json(&serde_json::json!({
                "contents": [{
                    "parts": [
                        { "text": "Extract all visible text verbatim from this document or image. Return plain text only." },
                        { "inline_data": { "mime_type": mime_type, "data": b64 } }
                    ]
                }]
            }))
            .send()
            .await
            .map_err(|e| AppError::Rag(format!("Gemini OCR request failed: {e}")))?;

        if !resp.status().is_success() {
            return Err(AppError::Rag(format!("Gemini OCR HTTP {}", resp.status())));
        }

        let body: Value = resp
            .json()
            .await
            .map_err(|e| AppError::Rag(format!("Invalid Gemini OCR JSON: {e}")))?;

        Ok(body
            .pointer("/candidates/0/content/parts/0/text")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .trim()
            .to_owned())
    }
}

pub struct OpenAiClient {
    http: Client,
    api_key: String,
    embed_model: String,
    ocr_model: String,
}

impl OpenAiClient {
    pub fn new(api_key: String, embed_model: String, ocr_model: String) -> Result<Self> {
        let http = Client::builder()
            .build()
            .map_err(|e| AppError::Internal(format!("Failed to build OpenAI client: {e}")))?;
        Ok(Self {
            http,
            api_key,
            embed_model,
            ocr_model,
        })
    }
}

#[async_trait]
impl EmbeddingProvider for OpenAiClient {
    fn model_name(&self) -> &str {
        &self.embed_model
    }

    async fn embed_texts(&self, texts: &[String], dimensions: usize) -> Result<Vec<Vec<f32>>> {
        let resp = self
            .http
            .post("https://api.openai.com/v1/embeddings")
            .bearer_auth(&self.api_key)
            .json(&serde_json::json!({
                "model": self.embed_model,
                "input": texts,
                "dimensions": dimensions,
            }))
            .send()
            .await
            .map_err(|e| AppError::Rag(format!("OpenAI embedding request failed: {e}")))?;

        if !resp.status().is_success() {
            return Err(AppError::Rag(format!(
                "OpenAI embedding HTTP {}",
                resp.status()
            )));
        }

        let body: Value = resp
            .json()
            .await
            .map_err(|e| AppError::Rag(format!("Invalid OpenAI embedding JSON: {e}")))?;

        let data = body
            .get("data")
            .and_then(Value::as_array)
            .ok_or_else(|| AppError::Rag("Missing data array in OpenAI response.".to_owned()))?;

        Ok(data
            .iter()
            .map(|item| {
                item.get("embedding")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_f64)
                            .map(|f| f as f32)
                            .collect()
                    })
                    .unwrap_or_default()
            })
            .collect())
    }
}

#[async_trait]
impl OcrProvider for OpenAiClient {
    async fn extract_text_from_image(&self, bytes: &[u8], mime_type: &str) -> Result<String> {
        if mime_type == "application/pdf" {
            return Err(AppError::Rag(
                "OpenAI Vision OCR supports image MIME types only.".to_owned(),
            ));
        }
        let b64 = STANDARD.encode(bytes);
        let data_uri = format!("data:{mime_type};base64,{b64}");
        let resp = self
            .http
            .post("https://api.openai.com/v1/chat/completions")
            .bearer_auth(&self.api_key)
            .json(&serde_json::json!({
                "model": self.ocr_model,
                "messages": [{
                    "role": "user",
                    "content": [
                        { "type": "text", "text": "Extract all visible text verbatim from this image." },
                        { "type": "image_url", "image_url": { "url": data_uri } }
                    ]
                }]
            }))
            .send()
            .await
            .map_err(|e| AppError::Rag(format!("OpenAI OCR request failed: {e}")))?;

        if !resp.status().is_success() {
            return Err(AppError::Rag(format!("OpenAI OCR HTTP {}", resp.status())));
        }

        let body: Value = resp
            .json()
            .await
            .map_err(|e| AppError::Rag(format!("Invalid OpenAI OCR JSON: {e}")))?;

        Ok(body
            .pointer("/choices/0/message/content")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .trim()
            .to_owned())
    }
}
