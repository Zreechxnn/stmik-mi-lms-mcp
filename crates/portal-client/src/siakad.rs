use crate::inertia::{InertiaClient, RequestBody, validate_safe_segment};
use crate::lms::{UploadInput, resolve_upload_part};
use domain::{
    AppError, EdomAnswerItem, EdomSpecialAnswerItem, KrsCourseItem, PaymentAllocationItem, Result,
};
use http::Method;
use serde_json::{Map, Value};
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

const ALLOWED_IMAGE_EXTS: &[&str] = &[".jpg", ".jpeg", ".png", ".webp"];
const MAX_PHOTO_BYTES: usize = 2 * 1024 * 1024;
const ALLOWED_RESEARCH_EXTS: &[&str] = &[".pdf"];
const MAX_RESEARCH_BYTES: usize = 5 * 1024 * 1024;
const ALLOWED_PAYMENT_PROOF_EXTS: &[&str] = &[".jpg", ".jpeg", ".png", ".pdf"];
const MAX_PAYMENT_PROOF_BYTES: usize = 5 * 1024 * 1024;

struct ProfileSectionSpec {
    method: Method,
    endpoint: &'static str,
    profile_key: &'static str,
    fields: &'static [&'static str],
    aliases: &'static [(&'static str, &'static str)],
    extract_map: &'static [(&'static str, &'static str)],
    static_fields: &'static [(&'static str, bool)],
}

const PROFILE_SPECS: &[(&str, ProfileSectionSpec)] = &[
    (
        "informasi_umum",
        ProfileSectionSpec {
            method: Method::POST,
            endpoint: "/profile/informasi_umum_mahasiswa",
            profile_key: "informasi_umum",
            fields: &[
                "gender",
                "tempat_lahir",
                "tanggal_lahir",
                "agama_id",
                "agama",
                "suku",
                "berat_badan",
                "tinggi_badan",
                "golongan_darah",
            ],
            aliases: &[],
            extract_map: &[],
            static_fields: &[],
        },
    ),
    (
        "administrasi",
        ProfileSectionSpec {
            method: Method::PATCH,
            endpoint: "/profile/administrasi_mahasiswa",
            profile_key: "administrasi_mahasiswa",
            fields: &["kewarganegaraan", "nik", "no_kk", "status_menikah"],
            aliases: &[],
            extract_map: &[],
            static_fields: &[],
        },
    ),
    (
        "kontak",
        ProfileSectionSpec {
            method: Method::PATCH,
            endpoint: "/profile/kontak_mahasiswa",
            profile_key: "kontak",
            fields: &["phone_1", "phone_2", "whatsapp"],
            aliases: &[("phone1", "phone_1"), ("phone2", "phone_2")],
            extract_map: &[("phone_1", "phone1"), ("phone_2", "phone2")],
            static_fields: &[],
        },
    ),
    (
        "pekerjaan",
        ProfileSectionSpec {
            method: Method::PATCH,
            endpoint: "/profile/pekerjaan_mahasiswa",
            profile_key: "pekerjaan_mahasiswa",
            fields: &[
                "status_pekerjaan",
                "nama_perusahaan",
                "tahun_mulai_bekerja",
                "penghasilan_id",
            ],
            aliases: &[],
            extract_map: &[],
            static_fields: &[],
        },
    ),
    (
        "domisili",
        ProfileSectionSpec {
            method: Method::PATCH,
            endpoint: "/profile/domisili_ktp_mahasiswa",
            profile_key: "domisili",
            fields: &[
                "provinsi",
                "kota",
                "kecamatan",
                "kelurahan",
                "alamat",
                "rt",
                "rw",
                "kode_pos",
            ],
            aliases: &[],
            extract_map: &[],
            static_fields: &[("is_domisili", true)],
        },
    ),
    (
        "domisili_ktp",
        ProfileSectionSpec {
            method: Method::PATCH,
            endpoint: "/profile/domisili_ktp_mahasiswa",
            profile_key: "domisili_ktp",
            fields: &[
                "provinsi",
                "kota",
                "kecamatan",
                "kelurahan",
                "alamat",
                "rt",
                "rw",
                "kode_pos",
            ],
            aliases: &[],
            extract_map: &[],
            static_fields: &[],
        },
    ),
    (
        "ayah_kandung",
        ProfileSectionSpec {
            method: Method::PATCH,
            endpoint: "/profile/ayah_kandung_mahasiswa",
            profile_key: "ayah_kandung",
            fields: &[
                "nik",
                "nama_lengkap",
                "tanggal_lahir",
                "tempat_lahir",
                "agama_id",
                "status_hidup",
                "pekerjaan_id",
                "penghasilan_per_bulan_id",
                "alamat",
                "phone",
            ],
            aliases: &[],
            extract_map: &[],
            static_fields: &[],
        },
    ),
    (
        "ibu_kandung",
        ProfileSectionSpec {
            method: Method::PATCH,
            endpoint: "/profile/ibu_kandung_mahasiswa",
            profile_key: "ibu_kandung",
            fields: &[
                "nik",
                "nama_lengkap",
                "tanggal_lahir",
                "tempat_lahir",
                "agama_id",
                "status_hidup",
                "pekerjaan_id",
                "penghasilan_per_bulan_id",
                "alamat",
                "phone",
            ],
            aliases: &[],
            extract_map: &[],
            static_fields: &[],
        },
    ),
    (
        "sekolah_asal",
        ProfileSectionSpec {
            method: Method::PATCH,
            endpoint: "/profile/sekolah_asal_mahasiswa",
            profile_key: "sekolah_asal",
            fields: &[
                "nisn",
                "nomor_ijazah",
                "nama_sekolah",
                "tahun_lulus",
                "jurusan",
            ],
            aliases: &[],
            extract_map: &[],
            static_fields: &[],
        },
    ),
];

pub struct SiakadClient {
    inner: Arc<InertiaClient>,
}

impl SiakadClient {
    #[must_use]
    pub fn new(inner: Arc<InertiaClient>) -> Self {
        Self { inner }
    }

    #[must_use]
    pub fn inner(&self) -> &InertiaClient {
        &self.inner
    }

    pub async fn get_dashboard(&self) -> Result<Value> {
        let page = self.inner.get_inertia("/akademik/dashboard", &[]).await?;
        let props = page.get("props").and_then(Value::as_object);
        Ok(serde_json::json!({
            "component": page.get("component"),
            "mahasiswa": props.and_then(|p| p.get("mahasiswa")),
            "today": props.and_then(|p| p.get("today")),
            "is_banned": props.and_then(|p| p.get("isBanned")).and_then(Value::as_bool).unwrap_or(false),
            "sisa_tagihan": props.and_then(|p| p.get("sisaTagihan")),
            "total_tagihan": props.and_then(|p| p.get("totalTagihan")),
            "total_konfirmasi": props.and_then(|p| p.get("totalKonfirmasi")),
            "pengumuman": props.and_then(|p| p.get("pengumuman")).cloned().unwrap_or_else(|| Value::Array(vec![])),
        }))
    }

    pub async fn get_grades(&self) -> Result<Value> {
        let page = self
            .inner
            .get_inertia("/akademik/nilai_kuliah", &[])
            .await?;
        let props = page.get("props").and_then(Value::as_object);
        Ok(serde_json::json!({
            "component": page.get("component"),
            "nim": props.and_then(|p| p.get("nim")),
            "nilai_kuliah": props.and_then(|p| p.get("nilaiKuliah")).cloned().unwrap_or_else(|| Value::Array(vec![])),
            "khs": props.and_then(|p| p.get("khs")),
            "tahun_akademik": props.and_then(|p| p.get("tahunAkademik")),
            "validation": props.and_then(|p| p.get("validation")),
            "edom_checker": props.and_then(|p| p.get("edomChecker")),
            "can_view": props.and_then(|p| p.get("canView")),
            "bypass": props.and_then(|p| p.get("byPass")),
            "kontrak_kuliah": props.and_then(|p| p.get("kontrakKuliah")).cloned().unwrap_or_else(|| Value::Array(vec![])),
        }))
    }

    pub async fn get_krs_history(&self, periode_id: Option<i64>) -> Result<Value> {
        let query: Vec<(&str, String)> = periode_id
            .map(|id| vec![("periode", id.to_string())])
            .unwrap_or_default();
        let page = self
            .inner
            .get_inertia("/akademik/kartu_rencana_studi/riwayat_krs", &query)
            .await?;
        let props = page.get("props").and_then(Value::as_object);
        Ok(serde_json::json!({
            "source": "siakad",
            "url": page.get("url"),
            "query_params": props.and_then(|p| p.get("queryParams")),
            "data_mahasiswa": props.and_then(|p| p.get("dataMahasiswa")),
            "periode_akademik": props.and_then(|p| p.get("periodeAkademik")).cloned().unwrap_or_else(|| Value::Array(vec![])),
            "riwayat_krs": props.and_then(|p| p.get("riwayatKRS")),
            "history": props.and_then(|p| p.get("history")).cloned().unwrap_or_else(|| Value::Array(vec![])),
        }))
    }

    pub async fn get_krs_plan(&self) -> Result<Value> {
        let page = self
            .inner
            .get_inertia("/akademik/kartu_rencana_studi", &[])
            .await?;
        let props = page.get("props").and_then(Value::as_object);
        Ok(serde_json::json!({
            "component": page.get("component"),
            "mahasiswa": props.and_then(|p| p.get("mahasiswa")),
            "perwalian": props.and_then(|p| p.get("perwalian")),
            "data_perwalian": props.and_then(|p| p.get("dataPerwalian")),
            "enrolled": props.and_then(|p| p.get("enrolled")),
            "maksimal_sks_perwalian": props.and_then(|p| p.get("maksimal_sks_perwalian")),
            "valid": props.and_then(|p| p.get("valid")),
            "mata_kuliah": props.and_then(|p| p.get("mataKuliah")).cloned().unwrap_or_else(|| Value::Array(vec![])),
        }))
    }

    pub async fn get_schedule(&self) -> Result<Value> {
        let page = self.inner.get_inertia("/akademik/jadwal", &[]).await?;
        let props = page.get("props").and_then(Value::as_object);
        Ok(serde_json::json!({
            "component": page.get("component"),
            "kontrak": props.and_then(|p| p.get("kontrak")).cloned().unwrap_or_else(|| Value::Array(vec![])),
        }))
    }

    async fn get_paginated_keuangan(
        &self,
        path: &str,
        page: i64,
        per_page: i64,
        keyword: Option<&str>,
    ) -> Result<(Value, Value)> {
        if page < 1 {
            return Err(AppError::Validation("page must be >= 1.".to_owned()));
        }
        if !(1..=100).contains(&per_page) {
            return Err(AppError::Validation(
                "per_page must be between 1 and 100.".to_owned(),
            ));
        }
        let mut query = vec![
            ("page", page.to_string()),
            ("per_page", per_page.to_string()),
        ];
        if let Some(kw) = keyword.map(str::trim).filter(|s| !s.is_empty()) {
            query.push(("keyword", kw.to_owned()));
        }
        let inertia = self.inner.get_inertia(path, &query).await?;
        let props = inertia.get("props").cloned().unwrap_or(Value::Null);
        let transaksi = props.get("transaksiKeuangan");
        let payload = serde_json::json!({
            "query_params": props.get("queryParams"),
            "data": transaksi.and_then(|t| t.get("data")).cloned().unwrap_or_else(|| Value::Array(vec![])),
            "meta": transaksi.and_then(|t| t.get("meta")),
            "links": transaksi.and_then(|t| t.get("links")),
        });
        Ok((props, payload))
    }

    pub async fn get_bills(
        &self,
        page: i64,
        per_page: i64,
        keyword: Option<&str>,
    ) -> Result<Value> {
        let (_, payload) = self
            .get_paginated_keuangan("/akademik/tagihan", page, per_page, keyword)
            .await?;
        Ok(payload)
    }

    pub async fn get_bill_detail(&self, tagihan_id: i64) -> Result<Value> {
        let safe = validate_safe_segment(&tagihan_id.to_string(), "tagihan_id")?;
        let page = self
            .inner
            .get_inertia(&format!("/akademik/tagihan/{safe}"), &[])
            .await?;
        let payments = match self
            .inner
            .get_json(
                &format!("/sik/transaksi/pembayaran/{safe}/floating_data"),
                &[],
            )
            .await
        {
            Ok(Value::Array(arr)) => Value::Array(arr),
            Err(e @ AppError::SessionExpired(_)) => return Err(e),
            _ => Value::Array(vec![]),
        };
        Ok(serde_json::json!({
            "transaksi_keuangan": page.pointer("/props/transaksiKeuangan"),
            "pembayaran": payments,
        }))
    }

    pub async fn get_payment_history(
        &self,
        page: i64,
        per_page: i64,
        keyword: Option<&str>,
    ) -> Result<Value> {
        let (props, mut payload) = self
            .get_paginated_keuangan("/akademik/riwayat_pembayaran", page, per_page, keyword)
            .await?;
        if let Some(obj) = payload.as_object_mut() {
            obj.insert(
                "hari_ini".to_owned(),
                props.get("hariIni").cloned().unwrap_or(Value::Null),
            );
        }
        Ok(payload)
    }

    pub async fn get_payment_detail(&self, payment_id: i64) -> Result<Value> {
        let safe = validate_safe_segment(&payment_id.to_string(), "payment_id")?;
        let page = self
            .inner
            .get_inertia(&format!("/akademik/riwayat_pembayaran/{safe}"), &[])
            .await?;
        let props = page.get("props").and_then(Value::as_object);
        Ok(serde_json::json!({
            "transaksi_keuangan": props.and_then(|p| p.get("transaksiKeuangan")),
            "detail": props.and_then(|p| p.get("detail")).cloned().unwrap_or_else(|| Value::Array(vec![])),
            "deposit": props.and_then(|p| p.get("deposit")).cloned().unwrap_or_else(|| Value::Array(vec![])),
            "pay_deposit": props.and_then(|p| p.get("payDeposit")),
        }))
    }

    pub async fn get_exam_card_options(&self) -> Result<Value> {
        let page = self.inner.get_inertia("/akademik/kartu_ujian", &[]).await?;
        let props = page.get("props").and_then(Value::as_object);
        Ok(serde_json::json!({
            "periode_akademik": props.and_then(|p| p.get("periodeAkademik")).cloned().unwrap_or_else(|| Value::Array(vec![])),
            "is_banned": props.and_then(|p| p.get("isBanned")).and_then(Value::as_bool).unwrap_or(false),
            "prodi_id": props.and_then(|p| p.get("prodiId")),
            "mahasiswa_id": props.and_then(|p| p.get("mahasiswaId")),
        }))
    }

    pub async fn get_profile(&self) -> Result<Value> {
        let page = self
            .inner
            .get_inertia("/profile/profile_mahasiswa", &[])
            .await?;
        let props = page.get("props").and_then(Value::as_object);
        Ok(serde_json::json!({
            "mahasiswa": props.and_then(|p| p.get("mahasiswa")),
            "link_back": props.and_then(|p| p.get("linkBack")),
        }))
    }

    pub async fn get_research(&self) -> Result<Value> {
        let page = self.inner.get_inertia("/akademik/penelitian", &[]).await?;
        Ok(serde_json::json!({
            "penelitian": page.pointer("/props/penelitian").cloned().unwrap_or_else(|| Value::Array(vec![])),
        }))
    }

    pub async fn update_profile_section(
        &self,
        section: &str,
        updates: &Map<String, Value>,
    ) -> Result<Value> {
        let section_key = section.trim().to_lowercase();
        let spec = PROFILE_SPECS
            .iter()
            .find(|(k, _)| *k == section_key)
            .map(|(_, s)| s)
            .ok_or_else(|| {
                let allowed: Vec<_> = PROFILE_SPECS.iter().map(|(k, _)| *k).collect();
                AppError::Validation(format!(
                    "Unknown profile section '{section}'. Allowed: {}",
                    allowed.join(", ")
                ))
            })?;

        if updates.is_empty() {
            return Err(AppError::Validation("updates cannot be empty.".to_owned()));
        }

        let mut normalized: HashMap<&str, Value> = HashMap::new();
        for (raw_key, val) in updates {
            let canonical = spec
                .aliases
                .iter()
                .find(|(a, _)| *a == raw_key.as_str())
                .map_or(raw_key.as_str(), |(_, c)| *c);
            let Some(&field_ref) = spec.fields.iter().find(|&&f| f == canonical) else {
                return Err(AppError::Validation(format!(
                    "Unsupported field '{raw_key}' for section '{section_key}'. Allowed: {}",
                    spec.fields.join(", ")
                )));
            };
            normalized.insert(
                field_ref,
                if val.is_null() {
                    Value::String(String::new())
                } else {
                    val.clone()
                },
            );
        }

        let page = self
            .inner
            .get_inertia("/profile/profile_mahasiswa", &[])
            .await?;
        let props = page.get("props").and_then(Value::as_object);
        let mahasiswa = props
            .and_then(|p| p.get("mahasiswa"))
            .and_then(Value::as_object);
        let section_data = mahasiswa
            .and_then(|m| m.get(spec.profile_key))
            .and_then(Value::as_object);

        let mut payload = Map::new();
        for (k, v) in spec.static_fields {
            payload.insert((*k).to_owned(), Value::Bool(*v));
        }

        let record_id = section_data
            .and_then(|s| s.get("id"))
            .or_else(|| mahasiswa.and_then(|m| m.get("id")))
            .cloned()
            .unwrap_or_else(|| Value::String(String::new()));
        payload.insert("id".to_owned(), record_id);

        for &field in spec.fields {
            if let Some(val) = normalized.get(field) {
                payload.insert(field.to_owned(), val.clone());
            } else {
                let source_key = spec
                    .extract_map
                    .iter()
                    .find(|(k, _)| *k == field)
                    .map_or(field, |(_, s)| *s);
                let existing = section_data
                    .and_then(|s| s.get(source_key))
                    .filter(|v| !v.is_null())
                    .cloned()
                    .unwrap_or_else(|| Value::String(String::new()));
                payload.insert(field.to_owned(), existing);
            }
        }

        if section_key == "informasi_umum"
            && normalized.contains_key("agama_id")
            && !normalized.contains_key("agama")
        {
            if let Some(agamas) = props
                .and_then(|p| p.get("agamas"))
                .and_then(Value::as_array)
            {
                let target_id = payload
                    .get("agama_id")
                    .map(ToString::to_string)
                    .unwrap_or_default();
                for item in agamas {
                    let id_str = item.get("id").map(ToString::to_string).unwrap_or_default();
                    if id_str == target_id {
                        if let Some(agama_name) = item.get("agama").filter(|v| !v.is_null()) {
                            payload.insert("agama".to_owned(), agama_name.clone());
                        }
                        break;
                    }
                }
            }
        }

        let result = self
            .inner
            .request_inertia(
                spec.method.clone(),
                spec.endpoint,
                RequestBody::Json(Value::Object(payload)),
                false,
            )
            .await?;

        let mut updated_fields: Vec<&str> = normalized.keys().copied().collect();
        updated_fields.sort_unstable();

        Ok(serde_json::json!({
            "section": section_key,
            "endpoint": spec.endpoint,
            "updated_fields": updated_fields,
            "result": result,
        }))
    }

    pub async fn upload_profile_photo(
        &self,
        upload: UploadInput<'_>,
        sandbox_root: Option<&Path>,
    ) -> Result<Value> {
        let part = resolve_upload_part(
            "foto_mahasiswa",
            upload,
            ALLOWED_IMAGE_EXTS,
            MAX_PHOTO_BYTES,
            sandbox_root,
        )?;
        let profile = self.get_profile().await?;
        let mahasiswa_id = profile
            .pointer("/mahasiswa/id")
            .and_then(Value::as_i64)
            .ok_or_else(|| {
                AppError::Validation(
                    "Unable to resolve mahasiswa.id from SIAKAD profile.".to_owned(),
                )
            })?;

        self.inner
            .post_inertia(
                "/profile/upload_foto",
                RequestBody::Multipart {
                    fields: vec![("id".to_owned(), mahasiswa_id.to_string())],
                    files: vec![part],
                },
            )
            .await
    }

    pub async fn get_edom_detail(&self, kelas_id: i64) -> Result<Value> {
        let safe = validate_safe_segment(&kelas_id.to_string(), "kelas_id")?;
        let page = self
            .inner
            .get_inertia(&format!("/akademik/edom/{safe}"), &[])
            .await?;
        let props = page.get("props").and_then(Value::as_object);
        Ok(serde_json::json!({
            "component": page.get("component"),
            "kelas_id": kelas_id,
            "kelas": props.and_then(|p| p.get("kelas")),
            "edom": props.and_then(|p| p.get("edom")).cloned().unwrap_or_else(|| Value::Array(vec![])),
            "skala": props.and_then(|p| p.get("skala")).cloned().unwrap_or_else(|| Value::Array(vec![])),
            "pertanyaan_khusus": props.and_then(|p| p.get("pertanyaanKhusus")).cloned().unwrap_or_else(|| Value::Array(vec![])),
        }))
    }

    pub async fn submit_edom(
        &self,
        kelas_id: i64,
        answers: &[EdomAnswerItem],
        saran: &str,
        special_answers: &[EdomSpecialAnswerItem],
    ) -> Result<Value> {
        let cleaned_saran = saran.trim();
        if cleaned_saran.is_empty() {
            return Err(AppError::Validation("saran cannot be empty.".to_owned()));
        }

        let detail = self.get_edom_detail(kelas_id).await?;
        let questions = detail
            .get("edom")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let scales = detail
            .get("skala")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let special_questions = detail
            .get("pertanyaan_khusus")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();

        let scale_by_id: HashMap<i64, &Value> = scales
            .iter()
            .filter_map(|s| s.get("id").and_then(Value::as_i64).map(|id| (id, s)))
            .collect();

        let mut tanggapan = Map::new();
        for ans in answers {
            let Some(q) = questions.get(ans.question_index) else {
                return Err(AppError::Validation(format!(
                    "question_index {} out of range (0..{}).",
                    ans.question_index,
                    questions.len().saturating_sub(1)
                )));
            };
            let scale = scale_by_id.get(&ans.skala_id).ok_or_else(|| {
                AppError::Validation(format!("Unknown skala_id: {}", ans.skala_id))
            })?;
            tanggapan.insert(
                ans.question_index.to_string(),
                serde_json::json!({
                    "pertanyaan": q.get("pertanyaan"),
                    "indikator": q.get("indikator"),
                    "keterangan": scale.get("keterangan"),
                    "skalaId": scale.get("id"),
                    "skalaNilai": scale.get("nilai"),
                }),
            );
        }

        if tanggapan.len() != questions.len() {
            return Err(AppError::Validation(format!(
                "Expected answers for all {} EDOM questions, got {}.",
                questions.len(),
                tanggapan.len()
            )));
        }

        if !special_questions.is_empty() && special_answers.len() < special_questions.len() {
            return Err(AppError::Validation(format!(
                "Expected {} special_answers for pertanyaan_khusus.",
                special_questions.len()
            )));
        }

        self.inner
            .post_inertia(
                "/akademik/edom",
                RequestBody::Json(serde_json::json!({
                    "kelas_id": kelas_id.to_string(),
                    "tanggapan": tanggapan,
                    "saran": cleaned_saran,
                    "pertanyaanKhusus": special_answers,
                })),
            )
            .await
    }

    pub async fn prepare_krs_submission(&self, mata_kuliah: &[KrsCourseItem]) -> Result<Value> {
        if mata_kuliah.is_empty() {
            return Err(AppError::Validation(
                "At least one course must be selected for KRS.".to_owned(),
            ));
        }

        let plan = self.get_krs_plan().await?;
        let valid_status = plan
            .pointer("/valid/status")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if !valid_status {
            let msg = plan
                .pointer("/valid/message")
                .and_then(Value::as_str)
                .unwrap_or("KRS registration period is currently closed.");
            return Err(AppError::Validation(msg.to_owned()));
        }

        if let Some(perwalian) = plan.get("perwalian").and_then(Value::as_object) {
            let status = perwalian
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let ajukan_ulang = perwalian.get("ajukan_ulang").and_then(Value::as_i64);
            if status != "ditolak" && ajukan_ulang == Some(0) {
                return Err(AppError::Validation(format!(
                    "KRS already submitted with status '{status}' and cannot be resubmitted."
                )));
            }
        }

        let mahasiswa_id = plan
            .pointer("/mahasiswa/id")
            .and_then(Value::as_i64)
            .ok_or_else(|| {
                AppError::Validation(
                    "Unable to resolve mahasiswa.id from SIAKAD KRS plan.".to_owned(),
                )
            })?;

        let mut catalog: HashMap<i64, (String, i64)> = HashMap::new();
        if let Some(groups) = plan.get("mata_kuliah").and_then(Value::as_array) {
            for group in groups {
                if let Some(mks) = group.get("mata_kuliah").and_then(Value::as_array) {
                    for mk in mks {
                        if let Some(id) = mk.get("mata_kuliah_id").and_then(Value::as_i64) {
                            let name = mk
                                .get("nama_mata_kuliah")
                                .and_then(Value::as_str)
                                .unwrap_or_default()
                                .to_owned();
                            let sks = mk.get("sks").and_then(Value::as_i64).unwrap_or(0);
                            catalog.insert(id, (name, sks));
                        }
                    }
                }
            }
        }

        let mut total_sks = 0i64;
        let mut resolved = Vec::with_capacity(mata_kuliah.len());
        for item in mata_kuliah {
            if !catalog.is_empty() && !catalog.contains_key(&item.mata_kuliah_id) {
                return Err(AppError::Validation(format!(
                    "mata_kuliah_id {} is not in the available KRS catalog.",
                    item.mata_kuliah_id
                )));
            }
            let (name, sks) = catalog
                .get(&item.mata_kuliah_id)
                .cloned()
                .unwrap_or_default();
            total_sks += sks;
            resolved.push(serde_json::json!({
                "mata_kuliah_id": item.mata_kuliah_id,
                "semester": item.semester,
                "nama_mata_kuliah": name,
                "sks": sks,
            }));
        }

        let max_sks = plan
            .get("maksimal_sks_perwalian")
            .and_then(Value::as_i64)
            .unwrap_or(24);
        if total_sks > max_sks {
            return Err(AppError::Validation(format!(
                "Selected total {total_sks} SKS exceeds maksimal_sks_perwalian ({max_sks} SKS)."
            )));
        }

        Ok(serde_json::json!({
            "mahasiswa_id": mahasiswa_id,
            "total_sks": total_sks,
            "maksimal_sks": max_sks,
            "mata_kuliah": mata_kuliah,
            "resolved_courses": resolved,
        }))
    }

    pub async fn submit_krs(
        &self,
        mata_kuliah: &[KrsCourseItem],
        keterangan: &str,
    ) -> Result<Value> {
        let prepared = self.prepare_krs_submission(mata_kuliah).await?;
        self.inner
            .post_inertia(
                "/akademik/kartu_rencana_studi",
                RequestBody::Json(serde_json::json!({
                    "mahasiswa_id": prepared["mahasiswa_id"],
                    "mata_kuliah": prepared["mata_kuliah"],
                    "keterangan": keterangan.trim(),
                })),
            )
            .await
    }

    pub async fn get_research_form(&self) -> Result<Value> {
        let page = self
            .inner
            .get_inertia("/akademik/penelitian/pengajuan", &[])
            .await?;
        let comp = page
            .get("component")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let url = page.get("url").and_then(Value::as_str).unwrap_or_default();
        if comp == "HomeGate/Index" || url == "/gate" {
            return Ok(serde_json::json!({
                "open": false,
                "message": "Research proposal submission is currently closed or unavailable.",
            }));
        }
        Ok(serde_json::json!({
            "open": true,
            "component": comp,
            "kategori": page.pointer("/props/kategori"),
            "pengaturan": page.pointer("/props/pengaturan"),
        }))
    }

    pub async fn submit_research(
        &self,
        judul_penelitian: &str,
        kategori: &str,
        upload: UploadInput<'_>,
        sandbox_root: Option<&Path>,
    ) -> Result<Value> {
        let title = judul_penelitian.trim();
        let cat = kategori.trim();
        if title.is_empty() || cat.is_empty() {
            return Err(AppError::Validation(
                "judul_penelitian and kategori are required.".to_owned(),
            ));
        }
        let part = resolve_upload_part(
            "proposal",
            upload,
            ALLOWED_RESEARCH_EXTS,
            MAX_RESEARCH_BYTES,
            sandbox_root,
        )?;
        self.inner
            .post_inertia(
                "/akademik/penelitian/pengajuan",
                RequestBody::Multipart {
                    fields: vec![
                        ("judul_penelitian".to_owned(), title.to_owned()),
                        ("kategori".to_owned(), cat.to_owned()),
                    ],
                    files: vec![part],
                },
            )
            .await
    }

    pub async fn get_exam_card(
        &self,
        periode_akademik_id: i64,
        jenis_kartu: &str,
    ) -> Result<Value> {
        let normalized = jenis_kartu.trim().to_uppercase();
        if normalized != "UTS" && normalized != "UAS" {
            return Err(AppError::Validation(
                "jenis_kartu must be 'UTS' or 'UAS'.".to_owned(),
            ));
        }
        let options = self.get_exam_card_options().await?;
        if options
            .get("is_banned")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            return Err(AppError::Validation(
                "Student is currently restricted from printing exam cards (isBanned=True); contact PUSLIA.".to_owned(),
            ));
        }

        let mut res = self
            .inner
            .post_inertia_with_props(
                "/akademik/kartu_ujian/cetak_kartu_ujian",
                RequestBody::Json(serde_json::json!({
                    "is_all": false,
                    "periode_akademik_id": periode_akademik_id.to_string(),
                    "jenis_kartu": normalized,
                    "prodi_id": options.get("prodi_id"),
                    "mahasiswa_id": options.get("mahasiswa_id"),
                })),
            )
            .await?;

        let props = res
            .as_object_mut()
            .and_then(|o| o.remove("props"))
            .unwrap_or(Value::Null);
        Ok(serde_json::json!({
            "ok": true,
            "periode_akademik_id": periode_akademik_id,
            "jenis_kartu": normalized,
            "data": props.get("data"),
            "pengaturan": props.get("pengaturan"),
        }))
    }

    pub async fn fetch_dhs_bytes(
        &self,
        semesters: Option<&[i32]>,
        max_bytes: usize,
        target_filename: Option<&str>,
    ) -> Result<(Vec<u8>, String, String)> {
        let grades = self.get_grades().await?;
        let khs = grades.get("khs").unwrap_or(&Value::Null);
        let nim = khs
            .get("nim")
            .or_else(|| grades.get("nim"))
            .and_then(Value::as_str)
            .ok_or_else(|| {
                AppError::Validation("Unable to resolve nim from SIAKAD KHS.".to_owned())
            })?;
        let rows = khs
            .get("khs")
            .and_then(Value::as_array)
            .ok_or_else(|| AppError::Validation("Unable to resolve KHS rows.".to_owned()))?;

        let selected: Vec<Value> = rows
            .iter()
            .filter_map(|row| {
                let sem = row.get("semester")?.as_i64()? as i32;
                let ta = row.get("tahun_akademik")?;
                if let Some(wanted) = semesters {
                    if !wanted.contains(&sem) {
                        return None;
                    }
                }
                Some(serde_json::json!({
                    "semester": sem,
                    "tahun_akademik": ta,
                }))
            })
            .collect();

        if selected.is_empty() {
            return Err(AppError::Validation(
                "No matching semesters found in KHS data.".to_owned(),
            ));
        }

        self.inner
            .post_download_bytes(
                "/admin/laporan/khs/download_dhs",
                serde_json::json!({
                    "nim": nim,
                    "semester": selected,
                    "from_mhs": true,
                }),
                max_bytes,
                target_filename,
                "DHS.pdf",
            )
            .await
    }

    pub async fn get_payment_form(&self, tagihan_id: i64) -> Result<Value> {
        let safe = validate_safe_segment(&tagihan_id.to_string(), "tagihan_id")?;
        let page = self
            .inner
            .get_inertia(&format!("/akademik/tagihan/bayar/{safe}"), &[])
            .await?;
        let props = page.get("props").and_then(Value::as_object);
        Ok(serde_json::json!({
            "component": page.get("component"),
            "bank": props.and_then(|p| p.get("bank")).cloned().unwrap_or_else(|| Value::Array(vec![])),
            "metode_pembayaran": props.and_then(|p| p.get("metodePembayaran")).cloned().unwrap_or_else(|| Value::Array(vec![])),
            "mahasiswa": props.and_then(|p| p.get("mahasiswa")),
            "transaksi_keuangan": props.and_then(|p| p.get("transaksiKeuangan")).cloned().unwrap_or_else(|| Value::Array(vec![])),
            "deposit": props.and_then(|p| p.get("deposit")),
        }))
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn prepare_payment(
        &self,
        allocations: &[PaymentAllocationItem],
        metode_pembayaran_id: i64,
        tanggal_bayar: &str,
        upload: UploadInput<'_>,
        total_bayar: Option<i64>,
        deposit_amount: i64,
        bank_id: Option<i64>,
        no_ref: &str,
        sandbox_root: Option<&Path>,
    ) -> Result<(Value, crate::inertia::UploadPart)> {
        if allocations.is_empty() {
            return Err(AppError::Validation(
                "At least one tagihan payment allocation is required.".to_owned(),
            ));
        }
        let cleaned_date = tanggal_bayar.trim();
        if cleaned_date.is_empty() {
            return Err(AppError::Validation(
                "tanggal_bayar (YYYY-MM-DD) is required.".to_owned(),
            ));
        }
        if deposit_amount < 0 {
            return Err(AppError::Validation(
                "deposit_amount cannot be negative.".to_owned(),
            ));
        }

        let part = resolve_upload_part(
            "file_bukti",
            upload,
            ALLOWED_PAYMENT_PROOF_EXTS,
            MAX_PAYMENT_PROOF_BYTES,
            sandbox_root,
        )?;

        let form = self.get_payment_form(allocations[0].tagihan_id).await?;
        let mahasiswa_id = form
            .pointer("/mahasiswa/id")
            .and_then(Value::as_i64)
            .ok_or_else(|| {
                AppError::Validation("Unable to resolve mahasiswa.id from payment form.".to_owned())
            })?;

        let available_deposit = form
            .pointer("/deposit/nominal_deposit")
            .and_then(Value::as_f64)
            .unwrap_or(0.0) as i64;
        if deposit_amount > available_deposit {
            return Err(AppError::Validation(format!(
                "deposit_amount ({deposit_amount}) exceeds available deposit ({available_deposit})."
            )));
        }

        let bill_rows: HashMap<i64, &Value> = form
            .get("transaksi_keuangan")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|r| r.get("id").and_then(Value::as_i64).map(|id| (id, r)))
                    .collect()
            })
            .unwrap_or_default();

        let mut periode_id = String::new();
        let mut total_tagihan = 0i64;
        for alloc in allocations {
            if let Some(row) = bill_rows.get(&alloc.tagihan_id) {
                let remaining = row.get("nominal").and_then(Value::as_f64).unwrap_or(0.0) as i64;
                if alloc.nominal > remaining {
                    return Err(AppError::Validation(format!(
                        "Allocation ({}) exceeds remaining balance ({remaining}) for tagihan_id {}.",
                        alloc.nominal, alloc.tagihan_id
                    )));
                }
                if periode_id.is_empty() {
                    if let Some(pid) = row.get("periode_akademik_id").and_then(Value::as_i64) {
                        periode_id = pid.to_string();
                    }
                }
            }
            total_tagihan += alloc.nominal;
        }

        let required_cash = (total_tagihan - deposit_amount).max(0);
        let resolved_total = total_bayar.unwrap_or(required_cash);
        if resolved_total < required_cash {
            return Err(AppError::Validation(format!(
                "total_bayar ({resolved_total}) must be >= total_tagihan - deposit_amount ({required_cash})."
            )));
        }
        let total_saldo = (resolved_total - required_cash).max(0);

        let prepared = serde_json::json!({
            "mahasiswa_id": mahasiswa_id,
            "periode_akademik_id": periode_id,
            "tanggal_bayar": cleaned_date,
            "metode_pembayaran_id": metode_pembayaran_id,
            "bank_id": bank_id.map_or_else(String::new, |id| id.to_string()),
            "allocations": allocations,
            "total_tagihan": total_tagihan,
            "total_bayar": resolved_total,
            "total_bayar_deposit": deposit_amount,
            "total_deposit": available_deposit,
            "total_saldo": total_saldo,
            "no_ref": no_ref.trim(),
            "proof_filename": part.filename,
        });
        Ok((prepared, part))
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn submit_payment(
        &self,
        allocations: &[PaymentAllocationItem],
        metode_pembayaran_id: i64,
        tanggal_bayar: &str,
        upload: UploadInput<'_>,
        total_bayar: Option<i64>,
        deposit_amount: i64,
        bank_id: Option<i64>,
        no_ref: &str,
        sandbox_root: Option<&Path>,
    ) -> Result<Value> {
        let (prepared, part) = self
            .prepare_payment(
                allocations,
                metode_pembayaran_id,
                tanggal_bayar,
                upload,
                total_bayar,
                deposit_amount,
                bank_id,
                no_ref,
                sandbox_root,
            )
            .await?;

        let mut fields = vec![
            (
                "mahasiswa_id".to_owned(),
                prepared["mahasiswa_id"].to_string(),
            ),
            ("penerima".to_owned(), "mahasiswa".to_owned()),
            (
                "periode_akademik_id".to_owned(),
                prepared["periode_akademik_id"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned(),
            ),
            (
                "tanggal_bayar".to_owned(),
                prepared["tanggal_bayar"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned(),
            ),
            (
                "metode_pembayaran_id".to_owned(),
                prepared["metode_pembayaran_id"].to_string(),
            ),
            (
                "bank_id".to_owned(),
                prepared["bank_id"].as_str().unwrap_or_default().to_owned(),
            ),
            (
                "total_tagihan".to_owned(),
                prepared["total_tagihan"].to_string(),
            ),
            (
                "total_bayar".to_owned(),
                prepared["total_bayar"].to_string(),
            ),
            (
                "total_saldo".to_owned(),
                prepared["total_saldo"].to_string(),
            ),
            (
                "total_bayar_deposit".to_owned(),
                prepared["total_bayar_deposit"].to_string(),
            ),
            (
                "total_deposit".to_owned(),
                prepared["total_deposit"].to_string(),
            ),
            (
                "no_ref".to_owned(),
                prepared["no_ref"].as_str().unwrap_or_default().to_owned(),
            ),
        ];

        for alloc in allocations {
            fields.push(("id_tagihan[]".to_owned(), alloc.tagihan_id.to_string()));
            fields.push(("nominal_pembayaran[]".to_owned(), alloc.nominal.to_string()));
        }

        self.inner
            .post_inertia(
                "/akademik/tagihan/bayar",
                RequestBody::Multipart {
                    fields,
                    files: vec![part],
                },
            )
            .await
    }

    pub async fn cancel_payment(&self, payment_id: i64) -> Result<Value> {
        let safe = validate_safe_segment(&payment_id.to_string(), "payment_id")?;
        self.inner
            .delete_inertia(&format!("/akademik/riwayat_pembayaran/{safe}"))
            .await
    }
}
