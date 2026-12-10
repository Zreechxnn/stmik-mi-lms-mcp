use base64::{Engine as _, engine::general_purpose::STANDARD};
use domain::{AppError, Result};
use std::path::Path;

#[must_use]
pub fn sanitize_upload_filename(raw_name: &str) -> String {
    let base = Path::new(raw_name.trim())
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("upload.bin");

    let cleaned: String = base
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();

    if cleaned.is_empty() || cleaned.starts_with('.') {
        format!("upload{cleaned}")
    } else {
        cleaned
    }
}

pub fn validate_upload_bytes(
    filename: &str,
    data: &[u8],
    allowed_extensions: &[&str],
    max_bytes: usize,
) -> Result<(String, String)> {
    if data.is_empty() {
        return Err(AppError::Validation(
            "Uploaded file cannot be empty.".to_owned(),
        ));
    }
    if data.len() > max_bytes {
        return Err(AppError::Validation(format!(
            "Uploaded file exceeds maximum allowed size of {max_bytes} bytes (got {} bytes).",
            data.len()
        )));
    }

    let safe_name = sanitize_upload_filename(filename);
    let ext = Path::new(&safe_name)
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| format!(".{}", e.to_lowercase()))
        .unwrap_or_default();

    if !allowed_extensions.is_empty()
        && !allowed_extensions
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(&ext))
    {
        return Err(AppError::Validation(format!(
            "Unsupported file extension '{ext}'. Allowed: {}",
            allowed_extensions.join(", ")
        )));
    }

    Ok((safe_name, ext))
}

pub fn decode_base64_upload(
    file_base64: &str,
    file_name: &str,
    allowed_extensions: &[&str],
    max_bytes: usize,
) -> Result<(String, Vec<u8>)> {
    let payload = file_base64
        .trim()
        .split_once(";base64,")
        .map_or(file_base64.trim(), |(_, rest)| rest);

    let decoded = STANDARD
        .decode(payload)
        .map_err(|e| AppError::Validation(format!("Invalid base64 file payload: {e}")))?;

    let (safe_name, _) = validate_upload_bytes(file_name, &decoded, allowed_extensions, max_bytes)?;
    Ok((safe_name, decoded))
}

pub fn validate_upload_file(
    path: &Path,
    allowed_extensions: &[&str],
    max_bytes: usize,
    sandbox_root: Option<&Path>,
) -> Result<(String, Vec<u8>)> {
    let canonical = path.canonicalize().map_err(|e| {
        AppError::Validation(format!(
            "Upload file '{}' not accessible: {e}",
            path.display()
        ))
    })?;

    if let Some(root) = sandbox_root {
        let canonical_root = root.canonicalize().map_err(|e| {
            AppError::Validation(format!(
                "Workspace root '{}' not accessible: {e}",
                root.display()
            ))
        })?;
        if !canonical.starts_with(&canonical_root) {
            return Err(AppError::Validation(
                "File path outside user workspace is not permitted in HTTP mode. Pass file_base64 + file_name instead.".to_owned(),
            ));
        }
    }

    let data = std::fs::read(&canonical).map_err(|e| {
        AppError::Validation(format!(
            "Failed to read file '{}': {e}",
            canonical.display()
        ))
    })?;

    let raw_name = canonical
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("upload.bin");

    let (safe_name, _) = validate_upload_bytes(raw_name, &data, allowed_extensions, max_bytes)?;
    Ok((safe_name, data))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_and_validate_upload() {
        assert_eq!(
            sanitize_upload_filename("../../etc/passwd.pdf"),
            "passwd.pdf"
        );
        let (name, bytes) = decode_base64_upload(
            "data:application/pdf;base64,JVBERi0=",
            "tugas 1.pdf",
            &[".pdf"],
            1024,
        )
        .expect("valid pdf");
        assert_eq!(name, "tugas_1.pdf");
        assert_eq!(bytes, b"%PDF-");
    }

    #[test]
    fn reject_disallowed_extension_or_oversize() {
        assert!(validate_upload_bytes("run.exe", b"mz", &[".pdf"], 1024).is_err());
        assert!(validate_upload_bytes("big.pdf", &[0u8; 20], &[".pdf"], 10).is_err());
    }
}
