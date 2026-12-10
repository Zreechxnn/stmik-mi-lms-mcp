use crate::inertia::{InertiaClient, RequestBody, UploadPart, validate_safe_segment};
use bytes::Bytes;
use config::{decode_base64_upload, validate_upload_file};
use domain::{AppError, ExamOptionAnswer, Result};
use serde_json::Value;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

const ALLOWED_EXAM_EXTS: &[&str] = &[".pdf"];
const MAX_EXAM_BYTES: usize = 5 * 1024 * 1024;
const ALLOWED_ASSIGNMENT_EXTS: &[&str] =
    &[".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx"];
const MAX_ASSIGNMENT_BYTES: usize = 3 * 1024 * 1024;
const MAX_QUIZ_BYTES: usize = 10 * 1024 * 1024;
const EXAM_BATCH_CHUNK_SIZE: usize = 5;

#[derive(Debug, Clone)]
pub enum UploadInput<'a> {
    Path(&'a Path),
    Base64 { data: &'a str, name: &'a str },
    Bytes { data: &'a [u8], name: &'a str },
}

pub fn resolve_upload_part(
    field_name: &str,
    input: UploadInput<'_>,
    allowed_exts: &[&str],
    max_bytes: usize,
    sandbox_root: Option<&Path>,
) -> Result<UploadPart> {
    let (filename, bytes) = match input {
        UploadInput::Path(p) => validate_upload_file(p, allowed_exts, max_bytes, sandbox_root)?,
        UploadInput::Base64 { data, name } => {
            decode_base64_upload(data, name, allowed_exts, max_bytes)?
        }
        UploadInput::Bytes { data, name } => {
            let (safe, _) = config::validate_upload_bytes(name, data, allowed_exts, max_bytes)?;
            (safe, data.to_vec())
        }
    };
    let mime_type = mime_guess::from_path(&filename)
        .first_or_octet_stream()
        .essence_str()
        .to_owned();

    Ok(UploadPart {
        field_name: field_name.to_owned(),
        filename,
        mime_type,
        bytes: Bytes::from(bytes),
    })
}

pub struct LmsClient {
    inner: Arc<InertiaClient>,
}

impl LmsClient {
    #[must_use]
    pub fn new(inner: Arc<InertiaClient>) -> Self {
        Self { inner }
    }

    #[must_use]
    pub fn inner(&self) -> &InertiaClient {
        &self.inner
    }

    pub async fn get_dashboard(&self) -> Result<Value> {
        self.inner.get_inertia("/gate", &[]).await
    }

    pub async fn get_weekly_schedule(&self) -> Result<Value> {
        self.inner.get_inertia("/jadwal", &[]).await
    }

    pub async fn list_classes(&self) -> Result<Value> {
        self.inner.get_inertia("/kelas", &[]).await
    }

    pub async fn get_class_detail(&self, kelas_id: i64) -> Result<Value> {
        let safe = validate_safe_segment(&kelas_id.to_string(), "kelas_id")?;
        self.inner.get_inertia(&format!("/kelas/{safe}"), &[]).await
    }

    pub async fn get_profile(&self) -> Result<Value> {
        self.inner.get_inertia("/gate", &[]).await
    }

    pub async fn get_exam_detail(&self, sesi_id: i64, jenis_pertemuan: &str) -> Result<Value> {
        let safe_sesi = validate_safe_segment(&sesi_id.to_string(), "sesi_id")?;
        let safe_jenis = validate_safe_segment(&jenis_pertemuan.to_lowercase(), "jenis_pertemuan")?;
        self.inner
            .get_json(&format!("/kelas/{safe_sesi}/{safe_jenis}/soal_ujian"), &[])
            .await
    }

    pub async fn get_exam_submission(&self, kelas_id: i64, nomor_ujian: &str) -> Result<Value> {
        let safe_kelas = validate_safe_segment(&kelas_id.to_string(), "kelas_id")?;
        let safe_nomor = validate_safe_segment(nomor_ujian, "nomor_ujian")?;
        self.inner
            .get_json(
                &format!("/ujian/{safe_kelas}/{safe_nomor}/get_jawaban"),
                &[],
            )
            .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn submit_exam_upload(
        &self,
        ujian: &str,
        sesi_id: i64,
        kelas_id: i64,
        kode_soal: &str,
        nomor_ujian: &str,
        media_ujian: &str,
        jawaban_link: Option<&str>,
        upload: Option<UploadInput<'_>>,
        sandbox_root: Option<&Path>,
    ) -> Result<Value> {
        let cleaned_ujian = ujian.trim().to_lowercase();
        let cleaned_kode = kode_soal.trim();
        let cleaned_nomor = nomor_ujian.trim();
        if cleaned_ujian.is_empty() || cleaned_kode.is_empty() || cleaned_nomor.is_empty() {
            return Err(AppError::Validation(
                "ujian, kode_soal, and nomor_ujian are required.".to_owned(),
            ));
        }

        let cleaned_link = jawaban_link.map(str::trim).unwrap_or_default();
        if cleaned_link.is_empty() && upload.is_none() {
            return Err(AppError::Validation(
                "Provide at least one of file upload (.pdf) or jawaban_link.".to_owned(),
            ));
        }

        let media = if media_ujian.trim().is_empty() {
            "upload"
        } else {
            media_ujian.trim()
        };

        if let Some(up) = upload {
            let part = resolve_upload_part(
                "jawaban_file",
                up,
                ALLOWED_EXAM_EXTS,
                MAX_EXAM_BYTES,
                sandbox_root,
            )?;
            return self
                .inner
                .post_inertia(
                    "/ujian/upload_jawaban_ujian",
                    RequestBody::Multipart {
                        fields: vec![
                            ("ujian".to_owned(), cleaned_ujian),
                            ("sesi_id".to_owned(), sesi_id.to_string()),
                            ("kelas_id".to_owned(), kelas_id.to_string()),
                            ("kode_soal".to_owned(), cleaned_kode.to_owned()),
                            ("media_ujian".to_owned(), media.to_owned()),
                            ("nomor_ujian".to_owned(), cleaned_nomor.to_owned()),
                            ("jawaban_link".to_owned(), cleaned_link.to_owned()),
                        ],
                        files: vec![part],
                    },
                )
                .await;
        }

        self.inner
            .post_inertia(
                "/ujian/upload_jawaban_ujian",
                RequestBody::Json(serde_json::json!({
                    "ujian": cleaned_ujian,
                    "sesi_id": sesi_id,
                    "kelas_id": kelas_id,
                    "kode_soal": cleaned_kode,
                    "media_ujian": media,
                    "nomor_ujian": cleaned_nomor,
                    "jawaban_file": "",
                    "jawaban_link": cleaned_link,
                })),
            )
            .await
    }

    pub async fn enter_exam_room(&self, nomor_ujian: &str, kelas_id: i64) -> Result<Value> {
        let safe_nomor = validate_safe_segment(nomor_ujian, "nomor_ujian")?;
        let safe_kelas = validate_safe_segment(&kelas_id.to_string(), "kelas_id")?;
        let page = self
            .inner
            .get_inertia(&format!("/room/{safe_nomor}/{safe_kelas}/room"), &[])
            .await?;
        let props = page.get("props").and_then(Value::as_object);
        let soal = props
            .and_then(|p| p.get("soal"))
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let answered = soal
            .iter()
            .filter(|q| q.get("saved_id_option").is_some_and(|v| !v.is_null()))
            .count();
        let total = soal.len();

        Ok(serde_json::json!({
            "component": page.get("component"),
            "url": page.get("url"),
            "ujian": props.and_then(|p| p.get("ujian")),
            "server_time": props.and_then(|p| p.get("server_time")),
            "start_at": props.and_then(|p| p.get("start_at")),
            "end_at": props.and_then(|p| p.get("end_at")),
            "total_questions": total,
            "answered_count": answered,
            "unanswered_count": total.saturating_sub(answered),
            "soal": soal,
        }))
    }

    pub async fn save_exam_option(
        &self,
        kelas_id: i64,
        nomor_ujian: &str,
        kode_soal: &str,
        id_soal: i64,
        id_option: i64,
        saved_id: Option<i64>,
    ) -> Result<Value> {
        let (clean_nomor, clean_kode) = validate_exam_ids(nomor_ujian, kode_soal)?;
        self.inner
            .post_inertia(
                "/room/save_option",
                RequestBody::Json(serde_json::json!({
                    "saved_id": saved_id,
                    "kelas_id": kelas_id,
                    "nomor_ujian": clean_nomor,
                    "id_soal": id_soal,
                    "id_option": id_option,
                    "kode_soal": clean_kode,
                })),
            )
            .await
    }

    pub async fn save_exam_options(
        &self,
        kelas_id: i64,
        nomor_ujian: &str,
        kode_soal: &str,
        answers: &[ExamOptionAnswer],
        continue_on_error: bool,
    ) -> Result<Value> {
        let (clean_nomor, clean_kode) = validate_exam_ids(nomor_ujian, kode_soal)?;
        if answers.is_empty() {
            return Err(AppError::Validation(
                "At least one answer is required.".to_owned(),
            ));
        }

        let mut results = Vec::with_capacity(answers.len());
        let mut saved_count = 0usize;
        let mut failed_count = 0usize;

        for (idx, item) in answers.iter().enumerate() {
            if idx > 0 && idx % EXAM_BATCH_CHUNK_SIZE == 0 {
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            match self
                .save_exam_option(
                    kelas_id,
                    &clean_nomor,
                    &clean_kode,
                    item.id_soal,
                    item.id_option,
                    item.saved_id,
                )
                .await
            {
                Ok(resp) => {
                    saved_count += 1;
                    results.push(serde_json::json!({
                        "id_soal": item.id_soal,
                        "id_option": item.id_option,
                        "ok": true,
                        "flash": resp.get("flash"),
                    }));
                }
                Err(e @ (AppError::SessionExpired(_) | AppError::Auth(_))) => return Err(e),
                Err(e) => {
                    if !continue_on_error {
                        return Err(e);
                    }
                    failed_count += 1;
                    results.push(serde_json::json!({
                        "id_soal": item.id_soal,
                        "id_option": item.id_option,
                        "ok": false,
                        "error": e.to_string(),
                    }));
                }
            }
        }

        Ok(serde_json::json!({
            "kelas_id": kelas_id,
            "nomor_ujian": clean_nomor,
            "kode_soal": clean_kode,
            "total": answers.len(),
            "saved_count": saved_count,
            "failed_count": failed_count,
            "all_saved": failed_count == 0,
            "results": results,
        }))
    }

    pub async fn submit_exam_room(
        &self,
        nomor_ujian: &str,
        kelas_id: i64,
        kode_soal: &str,
    ) -> Result<Value> {
        let (clean_nomor, clean_kode) = validate_exam_ids(nomor_ujian, kode_soal)?;
        self.inner
            .post_inertia(
                "/room/submit",
                RequestBody::Json(serde_json::json!({
                    "nomor_ujian": clean_nomor,
                    "kelas_id": kelas_id,
                    "kode_soal": clean_kode,
                })),
            )
            .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn submit_assignment(
        &self,
        tugas_id: i64,
        kelas_id: i64,
        sesi_id: i64,
        jenis_tugas: Option<&str>,
        link_tugas: Option<&str>,
        upload: Option<UploadInput<'_>>,
        sandbox_root: Option<&Path>,
    ) -> Result<Value> {
        let mode = match jenis_tugas.map(str::trim).filter(|s| !s.is_empty()) {
            Some(m) => m.to_lowercase(),
            None if upload.is_some() => "upload".to_owned(),
            None if link_tugas.is_some_and(|l| !l.trim().is_empty()) => "link".to_owned(),
            None => {
                return Err(AppError::Validation(
                    "jenis_tugas ('upload' or 'link') or a file/link payload is required."
                        .to_owned(),
                ));
            }
        };

        match mode.as_str() {
            "upload" => {
                let up = upload.ok_or_else(|| {
                    AppError::Validation(
                        "File payload is required when jenis_tugas is 'upload'.".to_owned(),
                    )
                })?;
                let part = resolve_upload_part(
                    "file_tugas",
                    up,
                    ALLOWED_ASSIGNMENT_EXTS,
                    MAX_ASSIGNMENT_BYTES,
                    sandbox_root,
                )?;
                self.inner
                    .post_inertia(
                        "/assignment_tugas",
                        RequestBody::Multipart {
                            fields: vec![
                                ("tugas_perkuliahan_id".to_owned(), tugas_id.to_string()),
                                ("kelas_id".to_owned(), kelas_id.to_string()),
                                ("sesi_id".to_owned(), sesi_id.to_string()),
                                ("jenis_tugas".to_owned(), "upload".to_owned()),
                                ("link_tugas".to_owned(), String::new()),
                            ],
                            files: vec![part],
                        },
                    )
                    .await
            }
            "link" => {
                let cleaned_link = link_tugas
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        AppError::Validation(
                            "link_tugas is required when jenis_tugas is 'link'.".to_owned(),
                        )
                    })?;
                self.inner
                    .post_inertia(
                        "/assignment_tugas",
                        RequestBody::Json(serde_json::json!({
                            "tugas_perkuliahan_id": tugas_id,
                            "kelas_id": kelas_id,
                            "sesi_id": sesi_id,
                            "jenis_tugas": "link",
                            "link_tugas": cleaned_link,
                            "file_tugas": null,
                        })),
                    )
                    .await
            }
            _ => Err(AppError::Validation(
                "jenis_tugas must be 'upload' or 'link'.".to_owned(),
            )),
        }
    }

    pub async fn submit_quiz(
        &self,
        kuis_id: i64,
        kelas_id: i64,
        sesi_id: i64,
        submitted_link: Option<&str>,
        upload: Option<UploadInput<'_>>,
        sandbox_root: Option<&Path>,
    ) -> Result<Value> {
        let has_link = submitted_link.is_some_and(|l| !l.trim().is_empty());
        if has_link == upload.is_some() {
            return Err(AppError::Validation(
                "Provide exactly one of submitted_link or file upload when submitting a quiz."
                    .to_owned(),
            ));
        }

        if let Some(up) = upload {
            let part =
                resolve_upload_part("submitted_file", up, &[], MAX_QUIZ_BYTES, sandbox_root)?;
            return self
                .inner
                .post_inertia(
                    "/assignment_kuis",
                    RequestBody::Multipart {
                        fields: vec![
                            ("kelas_id".to_owned(), kelas_id.to_string()),
                            ("sesi_id".to_owned(), sesi_id.to_string()),
                            ("kuis_id".to_owned(), kuis_id.to_string()),
                            ("submitted_link".to_owned(), String::new()),
                        ],
                        files: vec![part],
                    },
                )
                .await;
        }

        self.inner
            .post_inertia(
                "/assignment_kuis",
                RequestBody::Json(serde_json::json!({
                    "kelas_id": kelas_id,
                    "sesi_id": sesi_id,
                    "kuis_id": kuis_id,
                    "submitted_link": submitted_link.unwrap_or_default().trim(),
                    "submitted_file": null,
                })),
            )
            .await
    }

    pub async fn post_forum(
        &self,
        forum_id: i64,
        kelas_id: i64,
        sesi_id: i64,
        comment: &str,
    ) -> Result<Value> {
        let cleaned = comment.trim();
        if cleaned.is_empty() {
            return Err(AppError::Validation("comment cannot be empty.".to_owned()));
        }
        self.inner
            .post_inertia(
                "/post_forum",
                RequestBody::Json(serde_json::json!({
                    "forum_id": forum_id,
                    "kelas_id": kelas_id,
                    "sesi_id": sesi_id,
                    "comment": cleaned,
                })),
            )
            .await
    }

    pub async fn record_attendance(
        &self,
        kelas_id: i64,
        sesi_id: i64,
        qrcode: Option<&str>,
    ) -> Result<Value> {
        if let Some(qr) = qrcode.map(str::trim).filter(|s| !s.is_empty()) {
            let safe_kelas = validate_safe_segment(&kelas_id.to_string(), "kelas_id")?;
            let safe_sesi = validate_safe_segment(&sesi_id.to_string(), "sesi_id")?;
            return self
                .inner
                .get_inertia(
                    &format!("/qrcode_presensi/{safe_kelas}/{safe_sesi}"),
                    &[("qrcode", qr.to_owned())],
                )
                .await;
        }

        self.inner
            .post_inertia(
                "/akademik/mahasiswa/print_presensi",
                RequestBody::Json(serde_json::json!({
                    "kelas_id": kelas_id,
                    "sesi_id": sesi_id,
                })),
            )
            .await
    }

    pub async fn submit_exam_permit(
        &self,
        kelas_id: i64,
        keterangan: &str,
        signature_png_base64: &str,
        nim: Option<&str>,
        nama_mahasiswa: Option<&str>,
    ) -> Result<Value> {
        let cleaned_ket = keterangan.trim();
        let raw_sig = signature_png_base64.trim();
        if cleaned_ket.is_empty() || raw_sig.is_empty() {
            return Err(AppError::Validation(
                "keterangan and signature_png_base64 are required.".to_owned(),
            ));
        }

        let cleaned_sig = if raw_sig.starts_with("data:image/") {
            raw_sig.to_owned()
        } else {
            format!("data:image/png;base64,{raw_sig}")
        };

        let mut resolved_nim = nim.map(str::trim).unwrap_or_default().to_owned();
        let mut resolved_nama = nama_mahasiswa.map(str::trim).unwrap_or_default().to_owned();

        if resolved_nim.is_empty() || resolved_nama.is_empty() {
            let gate = self.inner.get_inertia("/gate", &[]).await?;
            let mhs = gate.pointer("/props/mahasiswa");
            if resolved_nim.is_empty() {
                resolved_nim = mhs
                    .and_then(|m| m.get("nim"))
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .trim()
                    .to_owned();
            }
            if resolved_nama.is_empty() {
                resolved_nama = mhs
                    .and_then(|m| m.get("nama_mahasiswa"))
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .trim()
                    .to_owned();
            }
        }

        if resolved_nim.is_empty() || resolved_nama.is_empty() {
            return Err(AppError::Validation(
                "Unable to resolve nim and nama_mahasiswa from LMS profile.".to_owned(),
            ));
        }

        self.inner
            .post_inertia(
                "/post/surat_izin_ujian",
                RequestBody::Json(serde_json::json!({
                    "nim": resolved_nim,
                    "nama_mahasiswa": resolved_nama,
                    "kelas_id": kelas_id,
                    "keterangan": cleaned_ket,
                    "tanda_tangan": cleaned_sig,
                })),
            )
            .await
    }
}

fn validate_exam_ids(nomor_ujian: &str, kode_soal: &str) -> Result<(String, String)> {
    let clean_nomor = nomor_ujian.trim();
    let clean_kode = kode_soal.trim();
    if clean_nomor.is_empty() || clean_kode.is_empty() {
        return Err(AppError::Validation(
            "nomor_ujian and kode_soal are required.".to_owned(),
        ));
    }
    Ok((clean_nomor.to_owned(), clean_kode.to_owned()))
}
