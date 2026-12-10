use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::Utc;
use domain::{AppError, Result};
use flate2::{Compression, read::ZlibDecoder, write::ZlibEncoder};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::RngCore;
use serde::{Serialize, de::DeserializeOwned};
use sha2::Sha256;
use std::io::{Read, Write};
use subtle::ConstantTimeEq;

const TOKEN_VERSION: &str = "v1";
const NONCE_SIZE: usize = 12;
const HKDF_SALT: &[u8] = b"stmik-mi-lms-mcp:secretbox:v1";
const HKDF_INFO: &[u8] = b"aes-256-gcm";

type HmacSha256 = Hmac<Sha256>;

#[derive(Clone)]
pub struct SecretBox {
    cipher: Aes256Gcm,
}

impl std::fmt::Debug for SecretBox {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretBox").finish_non_exhaustive()
    }
}

impl SecretBox {
    pub fn new(secret: &str) -> Result<Self> {
        let cleaned = secret.trim();
        if cleaned.len() < 16 {
            return Err(AppError::Crypto(
                "Encryption secret must be at least 16 characters long.".to_owned(),
            ));
        }

        let hkdf = Hkdf::<Sha256>::new(Some(HKDF_SALT), cleaned.as_bytes());
        let mut key = [0u8; 32];
        hkdf.expand(HKDF_INFO, &mut key)
            .map_err(|_| AppError::Crypto("HKDF key derivation failed.".to_owned()))?;

        let cipher = Aes256Gcm::new_from_slice(&key)
            .map_err(|_| AppError::Crypto("Invalid AES-256-GCM key length.".to_owned()))?;

        Ok(Self { cipher })
    }

    pub fn encrypt_text(&self, plaintext: &str, aad: &str) -> Result<String> {
        self.encrypt_raw(plaintext.as_bytes(), aad.as_bytes())
    }

    pub fn decrypt_text(&self, token: &str, aad: &str) -> Result<String> {
        let bytes = self.decrypt_raw(token, aad.as_bytes())?;
        String::from_utf8(bytes)
            .map_err(|_| AppError::Crypto("Decrypted text is not valid UTF-8.".to_owned()))
    }

    pub fn encrypt_json<T: Serialize>(&self, payload: &T, aad: &str) -> Result<String> {
        let raw = serde_json::to_vec(payload)
            .map_err(|e| AppError::Crypto(format!("Failed to serialize JSON payload: {e}")))?;

        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::best());
        encoder
            .write_all(&raw)
            .map_err(|e| AppError::Crypto(format!("Failed to compress JSON payload: {e}")))?;
        let compressed = encoder
            .finish()
            .map_err(|e| AppError::Crypto(format!("Failed to finish zlib stream: {e}")))?;

        let framed = if compressed.len() + 1 < raw.len() {
            let mut out = Vec::with_capacity(compressed.len() + 1);
            out.push(0x01);
            out.extend_from_slice(&compressed);
            out
        } else {
            let mut out = Vec::with_capacity(raw.len() + 1);
            out.push(0x00);
            out.extend_from_slice(&raw);
            out
        };

        self.encrypt_raw(&framed, aad.as_bytes())
    }

    pub fn decrypt_json<T: DeserializeOwned>(&self, token: &str, aad: &str) -> Result<T> {
        let data = self.decrypt_raw(token, aad.as_bytes())?;
        let (&flag, rest) = data
            .split_first()
            .ok_or_else(|| AppError::Crypto("Empty decrypted JSON payload.".to_owned()))?;

        let raw_json = match flag {
            0x01 => {
                let mut decoder = ZlibDecoder::new(rest);
                let mut decompressed = Vec::new();
                decoder.read_to_end(&mut decompressed).map_err(|_| {
                    AppError::Crypto("Failed to decompress JSON payload.".to_owned())
                })?;
                decompressed
            }
            0x00 => rest.to_vec(),
            _ => data,
        };

        serde_json::from_slice(&raw_json)
            .map_err(|e| AppError::Crypto(format!("Failed to deserialize decrypted JSON: {e}")))
    }

    pub fn sign_download_token(
        &self,
        payload: &serde_json::Value,
        ttl_seconds: i64,
    ) -> Result<String> {
        self.sign_expiring_token(payload, "download-token:v1", ttl_seconds)
    }

    pub fn verify_download_token(&self, token: &str) -> Option<serde_json::Value> {
        self.verify_expiring_token(token, "download-token:v1")
    }

    pub fn sign_upload_token(
        &self,
        payload: &serde_json::Value,
        ttl_seconds: i64,
    ) -> Result<String> {
        self.sign_expiring_token(payload, "assignment-upload-token:v1", ttl_seconds)
    }

    pub fn verify_upload_token(&self, token: &str) -> Option<serde_json::Value> {
        self.verify_expiring_token(token, "assignment-upload-token:v1")
    }

    fn sign_expiring_token(
        &self,
        payload: &serde_json::Value,
        aad: &str,
        ttl_seconds: i64,
    ) -> Result<String> {
        let mut obj = payload
            .as_object()
            .cloned()
            .ok_or_else(|| AppError::Crypto("Token payload must be a JSON object.".to_owned()))?;
        let now = Utc::now().timestamp();
        obj.insert("iat".to_owned(), serde_json::json!(now));
        obj.insert("exp".to_owned(), serde_json::json!(now + ttl_seconds));
        self.encrypt_json(&obj, aad)
    }

    fn verify_expiring_token(&self, token: &str, aad: &str) -> Option<serde_json::Value> {
        let payload: serde_json::Value = self.decrypt_json(token, aad).ok()?;
        let exp = payload.get("exp").and_then(serde_json::Value::as_i64)?;
        if exp < Utc::now().timestamp() {
            return None;
        }
        Some(payload)
    }

    fn encrypt_raw(&self, plaintext: &[u8], aad: &[u8]) -> Result<String> {
        let mut nonce_bytes = [0u8; NONCE_SIZE];
        rand::thread_rng().fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);

        let ciphertext = self
            .cipher
            .encrypt(
                nonce,
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| AppError::Crypto("AES-256-GCM encryption failed.".to_owned()))?;

        let mut combined = Vec::with_capacity(NONCE_SIZE + ciphertext.len());
        combined.extend_from_slice(&nonce_bytes);
        combined.extend_from_slice(&ciphertext);

        Ok(format!(
            "{TOKEN_VERSION}.{}",
            URL_SAFE_NO_PAD.encode(&combined)
        ))
    }

    fn decrypt_raw(&self, token: &str, aad: &[u8]) -> Result<Vec<u8>> {
        let (version, body) = token
            .split_once('.')
            .ok_or_else(|| AppError::Crypto("Unsupported ciphertext format.".to_owned()))?;
        if version != TOKEN_VERSION || body.is_empty() {
            return Err(AppError::Crypto(
                "Unsupported ciphertext format.".to_owned(),
            ));
        }

        let raw = URL_SAFE_NO_PAD
            .decode(body)
            .map_err(|_| AppError::Crypto("Malformed ciphertext encoding.".to_owned()))?;
        if raw.len() <= NONCE_SIZE {
            return Err(AppError::Crypto("Truncated ciphertext payload.".to_owned()));
        }

        let (nonce_bytes, ciphertext) = raw.split_at(NONCE_SIZE);
        let nonce = Nonce::from_slice(nonce_bytes);
        self.cipher
            .decrypt(
                nonce,
                Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .map_err(|_| AppError::Crypto("Ciphertext authentication failed.".to_owned()))
    }
}

#[derive(Clone)]
pub struct HmacTokenSigner {
    key: Vec<u8>,
}

impl std::fmt::Debug for HmacTokenSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HmacTokenSigner").finish_non_exhaustive()
    }
}

impl HmacTokenSigner {
    pub fn new(secret: &str) -> Result<Self> {
        let cleaned = secret.trim();
        if cleaned.len() < 32 {
            return Err(AppError::Crypto(
                "OAuth signing secret must be at least 32 characters long.".to_owned(),
            ));
        }
        Ok(Self {
            key: cleaned.as_bytes().to_vec(),
        })
    }

    pub fn sign<T: Serialize>(&self, payload: &T) -> Result<String> {
        let raw = serde_json::to_vec(payload)
            .map_err(|e| AppError::Crypto(format!("Failed to serialize token payload: {e}")))?;
        let body = URL_SAFE_NO_PAD.encode(raw);
        let sig = self.compute_mac(body.as_bytes())?;
        Ok(format!(
            "{TOKEN_VERSION}.{body}.{}",
            URL_SAFE_NO_PAD.encode(sig)
        ))
    }

    pub fn verify<T: DeserializeOwned>(&self, token: &str) -> Result<T> {
        let mut parts = token.split('.');
        let version = parts
            .next()
            .ok_or_else(|| AppError::Auth("Malformed signed token.".to_owned()))?;
        let body = parts
            .next()
            .ok_or_else(|| AppError::Auth("Malformed signed token.".to_owned()))?;
        let sig_b64 = parts
            .next()
            .ok_or_else(|| AppError::Auth("Malformed signed token.".to_owned()))?;
        if version != TOKEN_VERSION || parts.next().is_some() {
            return Err(AppError::Auth(
                "Unsupported signed token format.".to_owned(),
            ));
        }

        let provided_sig = URL_SAFE_NO_PAD
            .decode(sig_b64)
            .map_err(|_| AppError::Auth("Malformed token signature.".to_owned()))?;
        let expected_sig = self.compute_mac(body.as_bytes())?;

        if provided_sig.len() != expected_sig.len()
            || provided_sig.ct_eq(&expected_sig).unwrap_u8() != 1
        {
            return Err(AppError::Auth("Invalid token signature.".to_owned()));
        }

        let raw = URL_SAFE_NO_PAD
            .decode(body)
            .map_err(|_| AppError::Auth("Malformed token payload.".to_owned()))?;
        serde_json::from_slice(&raw)
            .map_err(|_| AppError::Auth("Corrupt token JSON payload.".to_owned()))
    }

    pub fn derive_client_secret(&self, client_id: &str) -> Result<String> {
        let sig = self.compute_mac(format!("oauth-client-secret:{client_id}").as_bytes())?;
        Ok(URL_SAFE_NO_PAD.encode(sig))
    }

    fn compute_mac(&self, data: &[u8]) -> Result<Vec<u8>> {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&self.key)
            .map_err(|_| AppError::Crypto("Invalid HMAC key.".to_owned()))?;
        mac.update(data);
        Ok(mac.finalize().into_bytes().to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secretbox_rejects_short_secret() {
        assert!(SecretBox::new("short").is_err());
    }

    #[test]
    fn secretbox_roundtrip_text_and_aad_binding() {
        let sb = SecretBox::new("super-secret-key-at-least-32-chars").expect("valid key");
        let token = sb
            .encrypt_text("rahasia-mahasiswa", "user:1:pwd")
            .expect("encrypt");
        assert!(token.starts_with("v1."));
        let plain = sb.decrypt_text(&token, "user:1:pwd").expect("decrypt");
        assert_eq!(plain, "rahasia-mahasiswa");
        assert!(sb.decrypt_text(&token, "user:2:pwd").is_err());
    }

    #[test]
    fn secretbox_roundtrip_json_compressed_and_uncompressed() {
        let sb = SecretBox::new("super-secret-key-at-least-32-chars").expect("valid key");
        let small = serde_json::json!({"a": 1});
        let tok_small = sb.encrypt_json(&small, "ctx").expect("encrypt small");
        let dec_small: serde_json::Value =
            sb.decrypt_json(&tok_small, "ctx").expect("decrypt small");
        assert_eq!(dec_small, small);

        let large = serde_json::json!({"cookies": "x".repeat(500)});
        let tok_large = sb.encrypt_json(&large, "ctx").expect("encrypt large");
        let dec_large: serde_json::Value =
            sb.decrypt_json(&tok_large, "ctx").expect("decrypt large");
        assert_eq!(dec_large, large);
    }

    #[test]
    fn download_and_upload_tokens_enforce_expiry() {
        let sb = SecretBox::new("super-secret-key-at-least-32-chars").expect("valid key");
        let valid = sb
            .sign_download_token(&serde_json::json!({"uid": 42}), 60)
            .expect("sign");
        assert_eq!(
            sb.verify_download_token(&valid)
                .and_then(|v| v.get("uid").and_then(|u| u.as_i64())),
            Some(42)
        );

        let expired = sb
            .sign_upload_token(&serde_json::json!({"uid": 42}), -10)
            .expect("sign");
        assert!(sb.verify_upload_token(&expired).is_none());
    }

    #[test]
    fn hmac_signer_roundtrip_and_tamper_detection() {
        let signer = HmacTokenSigner::new("0123456789abcdef0123456789abcdef").expect("signer");
        let tok = signer
            .sign(&serde_json::json!({"sub": "user@example.com"}))
            .expect("sign");
        let decoded: serde_json::Value = signer.verify(&tok).expect("verify");
        assert_eq!(decoded["sub"], "user@example.com");

        let tampered = format!("{tok}x");
        assert!(signer.verify::<serde_json::Value>(&tampered).is_err());
    }
}
