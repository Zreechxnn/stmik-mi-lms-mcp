use sha2::{Digest, Sha256};

#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

#[must_use]
pub fn chunk_text(text: &str, chunk_size: usize, overlap: usize) -> Vec<String> {
    let normalized = text.trim();
    if normalized.is_empty() {
        return Vec::new();
    }
    let chars: Vec<char> = normalized.chars().collect();
    if chars.len() <= chunk_size {
        return vec![normalized.to_owned()];
    }

    let step = chunk_size.saturating_sub(overlap).max(1);
    let mut chunks = Vec::new();
    let mut start = 0;
    while start < chars.len() {
        let end = (start + chunk_size).min(chars.len());
        let slice: String = chars[start..end].iter().collect();
        let trimmed = slice.trim();
        if !trimmed.is_empty() {
            chunks.push(trimmed.to_owned());
        }
        if end == chars.len() {
            break;
        }
        start += step;
    }
    chunks
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunker_preserves_overlap_and_handles_short_text() {
        assert!(chunk_text("   ", 900, 160).is_empty());
        assert_eq!(chunk_text("hello", 900, 160), vec!["hello"]);

        let long = "a".repeat(2000);
        let chunks = chunk_text(&long, 900, 160);
        assert_eq!(chunks.len(), 3);
        assert_eq!(chunks[0].len(), 900);
    }
}
