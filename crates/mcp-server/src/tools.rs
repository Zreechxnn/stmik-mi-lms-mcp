use crate::toolkit::{LmsToolkit, ToolkitManager};
use domain::{
    AppError, EdomAnswerItem, EdomSpecialAnswerItem, ExamOptionAnswer, KrsCourseItem, OcrMode,
    PaymentAllocationItem, SearchMode,
};
use rag::{extract_document_text, sha256_hex};
use rmcp::{
    ErrorData as McpError, ServerHandler,
    handler::server::{router::tool::ToolRouter, wrapper::Parameters},
    model::{CallToolResult, ContentBlock, ServerCapabilities, ServerConfig},
    tool, tool_handler, tool_router,
};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Map, Value};
use std::path::PathBuf;
use std::sync::Arc;

tokio::task_local! {
    pub static CURRENT_USER: (i64, String);
}

#[derive(Clone)]
pub struct StmikMcpServer {
    pub manager: Arc<ToolkitManager>,
    tool_router: ToolRouter<Self>,
}

impl StmikMcpServer {
    #[must_use]
    pub fn new(manager: Arc<ToolkitManager>) -> Self {
        Self {
            manager,
            tool_router: Self::tool_router(),
        }
    }

    async fn toolkit(&self) -> Result<Arc<LmsToolkit>, McpError> {
        let user = CURRENT_USER.try_with(Clone::clone).ok();
        let res = match user {
            Some((uid, email)) => self.manager.get_or_create_toolkit(uid, &email).await,
            None => self.manager.get_local_owner_toolkit().await,
        };
        res.map_err(map_app_err)
    }
}

fn map_app_err(err: AppError) -> McpError {
    match err {
        AppError::Validation(m) => McpError::invalid_params(m, None),
        AppError::Auth(m) | AppError::SessionExpired(m) => McpError::invalid_request(m, None),
        other => McpError::internal_error(other.to_string(), None),
    }
}

fn ok_json(res: domain::Result<Value>) -> Result<CallToolResult, McpError> {
    let val = res.map_err(map_app_err)?;
    let text = serde_json::to_string_pretty(&val)
        .map_err(|e| McpError::internal_error(e.to_string(), None))?;
    Ok(CallToolResult::success(vec![ContentBlock::text(text)]))
}

fn parse_ocr_mode(raw: Option<&str>) -> Result<OcrMode, McpError> {
    match raw.unwrap_or("auto").trim().to_lowercase().as_str() {
        "auto" => Ok(OcrMode::Auto),
        "always" => Ok(OcrMode::Always),
        "never" => Ok(OcrMode::Never),
        other => Err(McpError::invalid_params(
            format!("Unsupported ocr_mode '{other}'. Expected auto, always, or never."),
            None,
        )),
    }
}

fn parse_search_mode(raw: Option<&str>) -> Result<SearchMode, McpError> {
    match raw.unwrap_or("hybrid").trim().to_lowercase().as_str() {
        "hybrid" => Ok(SearchMode::Hybrid),
        "vector" => Ok(SearchMode::Vector),
        "keyword" => Ok(SearchMode::Keyword),
        other => Err(McpError::invalid_params(
            format!("Unsupported search_mode '{other}'. Expected hybrid, vector, or keyword."),
            None,
        )),
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct LoginGoogleArgs {
    pub auto_google: Option<bool>,
    pub timeout_seconds: Option<u64>,
    pub service: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct LoginCredentialsArgs {
    pub email: Option<String>,
    pub password: Option<String>,
    pub target: Option<String>,
    pub save_credentials: Option<bool>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct LogoutArgs {
    pub target: Option<String>,
    pub forget_credentials: Option<bool>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ClassDetailArgs {
    pub kelas_id: i64,
    pub sesi_number: Option<i32>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct KrsHistoryArgs {
    pub periode_id: Option<i64>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ExamDetailArgs {
    pub sesi_id: i64,
    pub jenis_pertemuan: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ExamSubmissionArgs {
    pub kelas_id: i64,
    pub nomor_ujian: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SubmitExamUploadArgs {
    pub ujian: String,
    pub sesi_id: i64,
    pub kelas_id: i64,
    pub kode_soal: String,
    pub nomor_ujian: String,
    pub media_ujian: Option<String>,
    pub jawaban_link: Option<String>,
    pub file_path: Option<PathBuf>,
    pub file_base64: Option<String>,
    pub file_name: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct EnterExamRoomArgs {
    pub nomor_ujian: String,
    pub kelas_id: i64,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SaveExamOptionArgs {
    pub kelas_id: i64,
    pub nomor_ujian: String,
    pub id_soal: i64,
    pub id_option: i64,
    pub kode_soal: String,
    pub saved_id: Option<i64>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SaveExamOptionsArgs {
    pub kelas_id: i64,
    pub nomor_ujian: String,
    pub kode_soal: String,
    pub answers: Vec<ExamOptionAnswer>,
    pub continue_on_error: Option<bool>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SubmitExamRoomArgs {
    pub nomor_ujian: String,
    pub kelas_id: i64,
    pub kode_soal: String,
    pub confirm_permanent_submit: Option<bool>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct DownloadFileArgs {
    pub url_or_path: Option<String>,
    pub kelas_id: Option<i64>,
    pub sesi_number: Option<i32>,
    pub kind: Option<String>,
    pub source: Option<String>,
    pub filename: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SubmitAssignmentArgs {
    pub tugas_id: i64,
    pub kelas_id: i64,
    pub sesi_id: i64,
    pub jenis_tugas: Option<String>,
    pub link_tugas: Option<String>,
    pub file_path: Option<PathBuf>,
    pub file_base64: Option<String>,
    pub file_name: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SubmitQuizArgs {
    pub kuis_id: i64,
    pub kelas_id: i64,
    pub sesi_id: i64,
    pub submitted_link: Option<String>,
    pub file_path: Option<PathBuf>,
    pub file_base64: Option<String>,
    pub file_name: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct PostForumArgs {
    pub forum_id: i64,
    pub kelas_id: i64,
    pub sesi_id: i64,
    pub comment: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct RecordAttendanceArgs {
    pub kelas_id: i64,
    pub sesi_id: i64,
    pub qrcode: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SubmitExamPermitArgs {
    pub kelas_id: i64,
    pub keterangan: String,
    pub signature_png_base64: String,
    pub nim: Option<String>,
    pub nama_mahasiswa: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct PaginatedQueryArgs {
    pub page: Option<i64>,
    pub per_page: Option<i64>,
    pub keyword: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct BillDetailArgs {
    pub tagihan_id: i64,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct PaymentHistoryArgs {
    pub page: Option<i64>,
    pub per_page: Option<i64>,
    pub keyword: Option<String>,
    pub payment_id: Option<i64>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct UpdateProfileArgs {
    pub section: String,
    pub updates: Map<String, Value>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct UploadProfilePhotoArgs {
    pub file_path: Option<PathBuf>,
    pub file_base64: Option<String>,
    pub file_name: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct GetEdomArgs {
    pub kelas_id: i64,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SubmitEdomArgs {
    pub kelas_id: i64,
    pub answers: Vec<EdomAnswerItem>,
    pub saran: String,
    pub special_answers: Option<Vec<EdomSpecialAnswerItem>>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SubmitKrsArgs {
    pub mata_kuliah: Vec<KrsCourseItem>,
    pub keterangan: Option<String>,
    pub confirm_submit: Option<bool>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SubmitResearchArgs {
    pub judul_penelitian: String,
    pub kategori: String,
    pub file_path: Option<PathBuf>,
    pub file_base64: Option<String>,
    pub file_name: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct GetExamCardArgs {
    pub periode_akademik_id: i64,
    pub jenis_kartu: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct DownloadDhsArgs {
    pub semesters: Option<Vec<i32>>,
    pub filename: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SubmitPaymentArgs {
    pub tagihan_payments: Vec<PaymentAllocationItem>,
    pub metode_pembayaran_id: i64,
    pub tanggal_bayar: String,
    pub file_path: Option<PathBuf>,
    pub file_base64: Option<String>,
    pub file_name: Option<String>,
    pub total_bayar: Option<i64>,
    pub deposit_amount: Option<i64>,
    pub bank_id: Option<i64>,
    pub no_ref: Option<String>,
    pub confirm_submit: Option<bool>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CancelPaymentArgs {
    pub payment_id: i64,
    pub confirm_cancel: Option<bool>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ListClassFilesArgs {
    pub kelas_id: i64,
    pub sesi_number: Option<i32>,
    pub include_inline_prompts: Option<bool>,
    pub include_announcements: Option<bool>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ReadDocumentArgs {
    pub url_or_path: Option<String>,
    pub file_path: Option<PathBuf>,
    pub file_base64: Option<String>,
    pub file_name: Option<String>,
    pub offset_chars: Option<usize>,
    pub max_chars: Option<usize>,
    pub ocr_mode: Option<String>,
    pub index_for_rag: Option<bool>,
    pub kelas_id: Option<i64>,
    pub source_kind: Option<String>,
    pub title: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct IndexClassMaterialsArgs {
    pub kelas_id: i64,
    pub max_files: Option<usize>,
    pub force_reindex: Option<bool>,
    pub ocr_mode: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SearchMaterialsArgs {
    pub query: String,
    pub search_mode: Option<String>,
    pub limit: Option<usize>,
    pub kelas_id: Option<i64>,
    pub source_kind: Option<String>,
    pub include_neighbors: Option<bool>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ListIndexedArgs {
    pub limit: Option<i64>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct DeleteIndexedArgs {
    pub document_id: Option<i64>,
    pub kelas_id: Option<i64>,
    pub clear_all: Option<bool>,
    pub confirm_delete: Option<bool>,
}

#[tool_router]
impl StmikMcpServer {
    #[tool(
        description = "Check LMS and SIAKAD login state, saved credentials, and student identity.",
        annotations(
            read_only_hint = true,
            idempotent_hint = true,
            destructive_hint = false
        )
    )]
    async fn lms_auth_status(&self) -> Result<CallToolResult, McpError> {
        let tk = self.toolkit().await?;
        ok_json(tk.auth_status().await)
    }

    #[tool(
        description = "Open interactive Mozilla Firefox Google SSO (local stdio mode only).",
        annotations(
            read_only_hint = false,
            idempotent_hint = false,
            destructive_hint = false
        )
    )]
    async fn lms_login_google(
        &self,
        Parameters(args): Parameters<LoginGoogleArgs>,
    ) -> Result<CallToolResult, McpError> {
        let tk = self.toolkit().await?;
        let Some(launcher) = &tk.browser_sso else {
            return Err(McpError::invalid_request(
                "Browser SSO is only available in local stdio mode.",
                None,
            ));
        };
        let rt = tk.runtime.read().await.clone();
        ok_json(
            launcher
                .login_via_firefox(
                    &rt.lms_base_url,
                    &rt.siakad_base_url,
                    args.service.as_deref().unwrap_or("both"),
                    args.auto_google.unwrap_or(true),
                    args.timeout_seconds.unwrap_or(180).clamp(30, 600),
                    tk.session_store.as_ref(),
                )
                .await,
        )
    }

    #[tool(
        description = "Log in to LMS/SIAKAD via Laravel Sanctum CSRF + Inertia.",
        annotations(
            read_only_hint = false,
            idempotent_hint = true,
            destructive_hint = false
        )
    )]
    async fn lms_login_credentials(
        &self,
        Parameters(args): Parameters<LoginCredentialsArgs>,
    ) -> Result<CallToolResult, McpError> {
        let tk = self.toolkit().await?;
        ok_json(
            tk.login_credentials(
                args.email.as_deref(),
                args.password.as_deref(),
                args.target.as_deref().unwrap_or("both"),
                args.save_credentials.unwrap_or(true),
            )
            .await,
        )
    }

    #[tool(
        description = "Log out of LMS/SIAKAD and clear persisted cookies.",
        annotations(
            read_only_hint = false,
            idempotent_hint = true,
            destructive_hint = false
        )
    )]
    async fn lms_logout(
        &self,
        Parameters(args): Parameters<LogoutArgs>,
    ) -> Result<CallToolResult, McpError> {
        let tk = self.toolkit().await?;
        ok_json(
            tk.logout(
                args.target.as_deref().unwrap_or("both"),
                args.forget_credentials.unwrap_or(false),
            )
            .await,
        )
    }

    #[tool(
        description = "Student dashboard summary: KRS status, active assignments, forums, and announcements.",
        annotations(
            read_only_hint = true,
            idempotent_hint = true,
            destructive_hint = false
        )
    )]
    async fn lms_get_dashboard(&self) -> Result<CallToolResult, McpError> {
        let tk = self.toolkit().await?;
        ok_json(tk.lms.get_dashboard().await)
    }

    #[tool(
        description = "Current week's lecture schedule, rooms, class status, and attendance status.",
        annotations(
            read_only_hint = true,
            idempotent_hint = true,
            destructive_hint = false
        )
    )]
    async fn lms_get_weekly_schedule(&self) -> Result<CallToolResult, McpError> {
        let tk = self.toolkit().await?;
        ok_json(tk.lms.get_weekly_schedule().await)
    }

    #[tool(
        description = "List all enrolled courses for the active semester.",
        annotations(
            read_only_hint = true,
            idempotent_hint = true,
            destructive_hint = false
        )
    )]
    async fn lms_list_classes(&self) -> Result<CallToolResult, McpError> {
        let tk = self.toolkit().await?;
        ok_json(tk.lms.list_classes().await)
    }

    #[tool(
        description = "Full class details: attendance recap, RPS, session materials/assignments/quizzes/forums.",
        annotations(
            read_only_hint = true,
            idempotent_hint = true,
            destructive_hint = false
        )
    )]
    async fn lms_get_class_detail(
        &self,
        Parameters(args): Parameters<ClassDetailArgs>,
    ) -> Result<CallToolResult, McpError> {
        let tk = self.toolkit().await?;
        let mut detail = tk
            .lms
            .get_class_detail(args.kelas_id)
            .await
            .map_err(map_app_err)?;
        if let Some(sesi) = args.sesi_number {
            if let Some(arr) = detail.pointer("/props/sesi").and_then(Value::as_array) {
                let filtered: Vec<Value> = arr
                    .iter()
                    .filter(|s| s.get("sesi").and_then(Value::as_i64) == Some(i64::from(sesi)))
                    .cloned()
                    .collect();
                detail["filtered_sesi"] = Value::Array(filtered);
            }
        }
        ok_json(Ok(detail))
    }

    #[tool(
        description = "Multi-semester KRS history via SIAKAD with LMS fallback.",
        annotations(
            read_only_hint = true,
            idempotent_hint = true,
            destructive_hint = false
        )
    )]
    async fn lms_get_krs_history(
        &self,
        Parameters(args): Parameters<KrsHistoryArgs>,
    ) -> Result<CallToolResult, McpError> {
        let tk = self.toolkit().await?;
        match tk.siakad.get_krs_history(args.periode_id).await {
            Ok(v) => ok_json(Ok(v)),
            Err(_) => ok_json(tk.lms.list_classes().await),
        }
    }

    #[tool(
        description = "Student profile details, perwalian summary, and Surat Izin Ujian records.",
        annotations(
            read_only_hint = true,
            idempotent_hint = true,
            destructive_hint = false
        )
    )]
    async fn lms_get_profile(&self) -> Result<CallToolResult, McpError> {
        let tk = self.toolkit().await?;
        ok_json(tk.lms.get_profile().await)
    }

    #[tool(
        description = "Fetch UTS/UAS metadata for sesi_id and jenis_pertemuan ('uts' or 'uas').",
        annotations(
            read_only_hint = true,
            idempotent_hint = true,
            destructive_hint = false
        )
    )]
    async fn lms_get_exam_detail(
        &self,
        Parameters(args): Parameters<ExamDetailArgs>,
    ) -> Result<CallToolResult, McpError> {
        let tk = self.toolkit().await?;
        ok_json(
            tk.lms
                .get_exam_detail(args.sesi_id, &args.jenis_pertemuan)
                .await,
        )
    }

    #[tool(
        description = "Check existing uploaded file, link, and score for an upload/link exam.",
        annotations(
            read_only_hint = true,
            idempotent_hint = true,
            destructive_hint = false
        )
    )]
    async fn lms_get_exam_submission(
        &self,
        Parameters(args): Parameters<ExamSubmissionArgs>,
    ) -> Result<CallToolResult, McpError> {
        let tk = self.toolkit().await?;
        ok_json(
            tk.lms
                .get_exam_submission(args.kelas_id, &args.nomor_ujian)
                .await,
        )
    }

    #[tool(
        description = "Submit/update an upload or link exam answer (.pdf max 5 MB).",
        annotations(
            read_only_hint = false,
            idempotent_hint = true,
            destructive_hint = false
        )
    )]
    async fn lms_submit_exam_upload(
        &self,
        Parameters(args): Parameters<SubmitExamUploadArgs>,
    ) -> Result<CallToolResult, McpError> {
        let tk = self.toolkit().await?;
        let upload = tk
            .upload_input(
                args.file_path.as_ref(),
                args.file_base64.as_deref(),
                args.file_name.as_deref(),
            )
            .map_err(map_app_err)?;
        ok_json(
            tk.lms
                .submit_exam_upload(
                    &args.ujian,
                    args.sesi_id,
                    args.kelas_id,
                    &args.kode_soal,
                    &args.nomor_ujian,
                    args.media_ujian.as_deref().unwrap_or("upload"),
                    args.jawaban_link.as_deref(),
                    upload,
                    tk.sandbox_upload_dir.as_deref(),
                )
                .await,
        )
    }

    #[tool(
        description = "Enter CBT Virtual Room to inspect questions, options, saved answers, and timer.",
        annotations(
            read_only_hint = true,
            idempotent_hint = true,
            destructive_hint = false
        )
    )]
    async fn lms_enter_exam_room(
        &self,
        Parameters(args): Parameters<EnterExamRoomArgs>,
    ) -> Result<CallToolResult, McpError> {
        let tk = self.toolkit().await?;
        ok_json(
            tk.lms
                .enter_exam_room(&args.nomor_ujian, args.kelas_id)
                .await,
        )
    }

    #[tool(
        description = "Save a single reversible draft multiple-choice answer in CBT Virtual Room.",
        annotations(
            read_only_hint = false,
            idempotent_hint = true,
            destructive_hint = false
        )
    )]
    async fn lms_save_exam_option(
        &self,
        Parameters(args): Parameters<SaveExamOptionArgs>,
    ) -> Result<CallToolResult, McpError> {
        let tk = self.toolkit().await?;
        ok_json(
            tk.lms
                .save_exam_option(
                    args.kelas_id,
                    &args.nomor_ujian,
                    &args.kode_soal,
                    args.id_soal,
                    args.id_option,
                    args.saved_id,
                )
                .await,
        )
    }

    #[tool(
        description = "Batch-save 1-200 reversible draft CBT answers sequentially.",
        annotations(
            read_only_hint = false,
            idempotent_hint = true,
            destructive_hint = false
        )
    )]
    async fn lms_save_exam_options(
        &self,
        Parameters(args): Parameters<SaveExamOptionsArgs>,
    ) -> Result<CallToolResult, McpError> {
        let tk = self.toolkit().await?;
        ok_json(
            tk.lms
                .save_exam_options(
                    args.kelas_id,
                    &args.nomor_ujian,
                    &args.kode_soal,
                    &args.answers,
                    args.continue_on_error.unwrap_or(true),
                )
                .await,
        )
    }

    #[tool(
        description = "Permanently finalize CBT Virtual Room answers. Requires confirm_permanent_submit=true.",
        annotations(
            read_only_hint = false,
            idempotent_hint = false,
            destructive_hint = true
        )
    )]
    async fn lms_submit_exam_room(
        &self,
        Parameters(args): Parameters<SubmitExamRoomArgs>,
    ) -> Result<CallToolResult, McpError> {
        let tk = self.toolkit().await?;
        if !args.confirm_permanent_submit.unwrap_or(false) {
            let room = tk
                .lms
                .enter_exam_room(&args.nomor_ujian, args.kelas_id)
                .await
                .map_err(map_app_err)?;
            return ok_json(Ok(serde_json::json!({
                "dry_run": true,
                "message": "Pass confirm_permanent_submit=true to permanently finalize exam answers.",
                "total_questions": room["total_questions"],
                "answered_count": room["answered_count"],
                "unanswered_count": room["unanswered_count"],
            })));
        }
        ok_json(
            tk.lms
                .submit_exam_room(&args.nomor_ujian, args.kelas_id, &args.kode_soal)
                .await,
        )
    }

    #[tool(
        description = "Download an LMS/SIAKAD file to Google Drive (HTTP mode) or local download dir.",
        annotations(
            read_only_hint = false,
            idempotent_hint = false,
            destructive_hint = false
        )
    )]
    async fn lms_download_file(
        &self,
        Parameters(args): Parameters<DownloadFileArgs>,
    ) -> Result<CallToolResult, McpError> {
        let tk = self.toolkit().await?;
        let url = args
            .url_or_path
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| McpError::invalid_params("url_or_path is required.", None))?;
        let max_bytes = tk.settings.google_drive_max_upload_bytes;
        let use_siakad = args.source.as_deref() == Some("siakad");
        let (bytes, fname, mime) = if use_siakad {
            tk.siakad
                .inner()
                .fetch_download_bytes(url, max_bytes, args.filename.as_deref())
                .await
                .map_err(map_app_err)?
        } else {
            tk.lms
                .inner()
                .fetch_download_bytes(url, max_bytes, args.filename.as_deref())
                .await
                .map_err(map_app_err)?
        };
        ok_json(tk.deliver_download(&bytes, &fname, &mime).await)
    }

    #[tool(
        description = "Submit an assignment via file upload (.pdf/.doc/.docx/.xls/.xlsx/.ppt/.pptx max 3 MB) or link.",
        annotations(
            read_only_hint = false,
            idempotent_hint = true,
            destructive_hint = false
        )
    )]
    async fn lms_submit_assignment(
        &self,
        Parameters(args): Parameters<SubmitAssignmentArgs>,
    ) -> Result<CallToolResult, McpError> {
        let tk = self.toolkit().await?;
        let upload = tk
            .upload_input(
                args.file_path.as_ref(),
                args.file_base64.as_deref(),
                args.file_name.as_deref(),
            )
            .map_err(map_app_err)?;
        ok_json(
            tk.lms
                .submit_assignment(
                    args.tugas_id,
                    args.kelas_id,
                    args.sesi_id,
                    args.jenis_tugas.as_deref(),
                    args.link_tugas.as_deref(),
                    upload,
                    tk.sandbox_upload_dir.as_deref(),
                )
                .await,
        )
    }

    #[tool(
        description = "Submit a quiz via link or file upload (max 10 MB).",
        annotations(
            read_only_hint = false,
            idempotent_hint = true,
            destructive_hint = false
        )
    )]
    async fn lms_submit_quiz(
        &self,
        Parameters(args): Parameters<SubmitQuizArgs>,
    ) -> Result<CallToolResult, McpError> {
        let tk = self.toolkit().await?;
        let upload = tk
            .upload_input(
                args.file_path.as_ref(),
                args.file_base64.as_deref(),
                args.file_name.as_deref(),
            )
            .map_err(map_app_err)?;
        ok_json(
            tk.lms
                .submit_quiz(
                    args.kuis_id,
                    args.kelas_id,
                    args.sesi_id,
                    args.submitted_link.as_deref(),
                    upload,
                    tk.sandbox_upload_dir.as_deref(),
                )
                .await,
        )
    }

    #[tool(
        description = "Post a reply to a class session forum.",
        annotations(
            read_only_hint = false,
            idempotent_hint = false,
            destructive_hint = false
        )
    )]
    async fn lms_post_forum(
        &self,
        Parameters(args): Parameters<PostForumArgs>,
    ) -> Result<CallToolResult, McpError> {
        let tk = self.toolkit().await?;
        ok_json(
            tk.lms
                .post_forum(args.forum_id, args.kelas_id, args.sesi_id, &args.comment)
                .await,
        )
    }

    #[tool(
        description = "Record self-attendance or QR-code attendance.",
        annotations(
            read_only_hint = false,
            idempotent_hint = true,
            destructive_hint = false
        )
    )]
    async fn lms_record_attendance(
        &self,
        Parameters(args): Parameters<RecordAttendanceArgs>,
    ) -> Result<CallToolResult, McpError> {
        let tk = self.toolkit().await?;
        ok_json(
            tk.lms
                .record_attendance(args.kelas_id, args.sesi_id, args.qrcode.as_deref())
                .await,
        )
    }

    #[tool(
        description = "Submit a Surat Izin Ujian request with PNG signature.",
        annotations(
            read_only_hint = false,
            idempotent_hint = false,
            destructive_hint = false
        )
    )]
    async fn lms_submit_exam_permit(
        &self,
        Parameters(args): Parameters<SubmitExamPermitArgs>,
    ) -> Result<CallToolResult, McpError> {
        let tk = self.toolkit().await?;
        ok_json(
            tk.lms
                .submit_exam_permit(
                    args.kelas_id,
                    &args.keterangan,
                    &args.signature_png_base64,
                    args.nim.as_deref(),
                    args.nama_mahasiswa.as_deref(),
                )
                .await,
        )
    }

    #[tool(
        description = "SIAKAD student dashboard: IPK, IPS history, bills, and announcements.",
        annotations(
            read_only_hint = true,
            idempotent_hint = true,
            destructive_hint = false
        )
    )]
    async fn siakad_get_dashboard(&self) -> Result<CallToolResult, McpError> {
        let tk = self.toolkit().await?;
        ok_json(tk.siakad.get_dashboard().await)
    }

    #[tool(
        description = "SIAKAD course grades, KHS per-semester summary, and EDOM status.",
        annotations(
            read_only_hint = true,
            idempotent_hint = true,
            destructive_hint = false
        )
    )]
    async fn siakad_get_grades(&self) -> Result<CallToolResult, McpError> {
        let tk = self.toolkit().await?;
        ok_json(tk.siakad.get_grades().await)
    }

    #[tool(
        description = "SIAKAD multi-semester KRS history.",
        annotations(
            read_only_hint = true,
            idempotent_hint = true,
            destructive_hint = false
        )
    )]
    async fn siakad_get_krs_history(
        &self,
        Parameters(args): Parameters<KrsHistoryArgs>,
    ) -> Result<CallToolResult, McpError> {
        let tk = self.toolkit().await?;
        ok_json(tk.siakad.get_krs_history(args.periode_id).await)
    }

    #[tool(
        description = "Current-semester KRS registration / Perwalian status and available courses.",
        annotations(
            read_only_hint = true,
            idempotent_hint = true,
            destructive_hint = false
        )
    )]
    async fn siakad_get_krs_plan(&self) -> Result<CallToolResult, McpError> {
        let tk = self.toolkit().await?;
        ok_json(tk.siakad.get_krs_plan().await)
    }

    #[tool(
        description = "SIAKAD enrolled semester class schedule cards.",
        annotations(
            read_only_hint = true,
            idempotent_hint = true,
            destructive_hint = false
        )
    )]
    async fn siakad_get_schedule(&self) -> Result<CallToolResult, McpError> {
        let tk = self.toolkit().await?;
        ok_json(tk.siakad.get_schedule().await)
    }

    #[tool(
        description = "Full student biodata profile from SIAKAD.",
        annotations(
            read_only_hint = true,
            idempotent_hint = true,
            destructive_hint = false
        )
    )]
    async fn siakad_get_profile(&self) -> Result<CallToolResult, McpError> {
        let tk = self.toolkit().await?;
        ok_json(tk.siakad.get_profile().await)
    }

    #[tool(
        description = "Student research / thesis records from SIAKAD.",
        annotations(
            read_only_hint = true,
            idempotent_hint = true,
            destructive_hint = false
        )
    )]
    async fn siakad_get_research(&self) -> Result<CallToolResult, McpError> {
        let tk = self.toolkit().await?;
        ok_json(tk.siakad.get_research().await)
    }

    #[tool(
        description = "Paginated tuition bills and unpaid balances.",
        annotations(
            read_only_hint = true,
            idempotent_hint = true,
            destructive_hint = false
        )
    )]
    async fn siakad_get_bills(
        &self,
        Parameters(args): Parameters<PaginatedQueryArgs>,
    ) -> Result<CallToolResult, McpError> {
        let tk = self.toolkit().await?;
        ok_json(
            tk.siakad
                .get_bills(
                    args.page.unwrap_or(1),
                    args.per_page.unwrap_or(30),
                    args.keyword.as_deref(),
                )
                .await,
        )
    }

    #[tool(
        description = "Detailed tuition invoice metadata and linked payments.",
        annotations(
            read_only_hint = true,
            idempotent_hint = true,
            destructive_hint = false
        )
    )]
    async fn siakad_get_bill_detail(
        &self,
        Parameters(args): Parameters<BillDetailArgs>,
    ) -> Result<CallToolResult, McpError> {
        let tk = self.toolkit().await?;
        ok_json(tk.siakad.get_bill_detail(args.tagihan_id).await)
    }

    #[tool(
        description = "Paginated payment history or full receipt details for payment_id.",
        annotations(
            read_only_hint = true,
            idempotent_hint = true,
            destructive_hint = false
        )
    )]
    async fn siakad_get_payment_history(
        &self,
        Parameters(args): Parameters<PaymentHistoryArgs>,
    ) -> Result<CallToolResult, McpError> {
        let tk = self.toolkit().await?;
        if let Some(pid) = args.payment_id {
            ok_json(tk.siakad.get_payment_detail(pid).await)
        } else {
            ok_json(
                tk.siakad
                    .get_payment_history(
                        args.page.unwrap_or(1),
                        args.per_page.unwrap_or(30),
                        args.keyword.as_deref(),
                    )
                    .await,
            )
        }
    }

    #[tool(
        description = "Fetch banks, payment methods, open invoices, and deposit balance for tagihan_id.",
        annotations(
            read_only_hint = true,
            idempotent_hint = true,
            destructive_hint = false
        )
    )]
    async fn siakad_get_payment_form(
        &self,
        Parameters(args): Parameters<BillDetailArgs>,
    ) -> Result<CallToolResult, McpError> {
        let tk = self.toolkit().await?;
        ok_json(tk.siakad.get_payment_form(args.tagihan_id).await)
    }

    #[tool(
        description = "Validate or submit tuition payment confirmation. Dry-run unless confirm_submit=true.",
        annotations(
            read_only_hint = false,
            idempotent_hint = false,
            destructive_hint = false
        )
    )]
    async fn siakad_submit_payment(
        &self,
        Parameters(args): Parameters<SubmitPaymentArgs>,
    ) -> Result<CallToolResult, McpError> {
        let tk = self.toolkit().await?;
        let upload = tk
            .upload_input(
                args.file_path.as_ref(),
                args.file_base64.as_deref(),
                args.file_name.as_deref(),
            )
            .map_err(map_app_err)?
            .ok_or_else(|| McpError::invalid_params("Payment proof file is required.", None))?;

        if !args.confirm_submit.unwrap_or(false) {
            let (prepared, _) = tk
                .siakad
                .prepare_payment(
                    &args.tagihan_payments,
                    args.metode_pembayaran_id,
                    &args.tanggal_bayar,
                    upload,
                    args.total_bayar,
                    args.deposit_amount.unwrap_or(0),
                    args.bank_id,
                    args.no_ref.as_deref().unwrap_or_default(),
                    tk.sandbox_upload_dir.as_deref(),
                )
                .await
                .map_err(map_app_err)?;
            return ok_json(Ok(serde_json::json!({
                "dry_run": true,
                "message": "Pass confirm_submit=true to submit payment confirmation.",
                "prepared": prepared,
            })));
        }

        ok_json(
            tk.siakad
                .submit_payment(
                    &args.tagihan_payments,
                    args.metode_pembayaran_id,
                    &args.tanggal_bayar,
                    upload,
                    args.total_bayar,
                    args.deposit_amount.unwrap_or(0),
                    args.bank_id,
                    args.no_ref.as_deref().unwrap_or_default(),
                    tk.sandbox_upload_dir.as_deref(),
                )
                .await,
        )
    }

    #[tool(
        description = "Inspect or delete an unconfirmed payment. Requires confirm_cancel=true.",
        annotations(
            read_only_hint = false,
            idempotent_hint = false,
            destructive_hint = true
        )
    )]
    async fn siakad_cancel_payment(
        &self,
        Parameters(args): Parameters<CancelPaymentArgs>,
    ) -> Result<CallToolResult, McpError> {
        let tk = self.toolkit().await?;
        if !args.confirm_cancel.unwrap_or(false) {
            let detail = tk
                .siakad
                .get_payment_detail(args.payment_id)
                .await
                .map_err(map_app_err)?;
            return ok_json(Ok(serde_json::json!({
                "dry_run": true,
                "message": "Pass confirm_cancel=true to permanently cancel this payment.",
                "payment": detail,
            })));
        }
        ok_json(tk.siakad.cancel_payment(args.payment_id).await)
    }

    #[tool(
        description = "Partial-merge update for any of the 9 SIAKAD student biodata tabs.",
        annotations(
            read_only_hint = false,
            idempotent_hint = true,
            destructive_hint = false
        )
    )]
    async fn siakad_update_profile(
        &self,
        Parameters(args): Parameters<UpdateProfileArgs>,
    ) -> Result<CallToolResult, McpError> {
        let tk = self.toolkit().await?;
        ok_json(
            tk.siakad
                .update_profile_section(&args.section, &args.updates)
                .await,
        )
    }

    #[tool(
        description = "Upload a student profile photo (.jpg/.jpeg/.png/.webp max 2 MB).",
        annotations(
            read_only_hint = false,
            idempotent_hint = true,
            destructive_hint = false
        )
    )]
    async fn siakad_upload_profile_photo(
        &self,
        Parameters(args): Parameters<UploadProfilePhotoArgs>,
    ) -> Result<CallToolResult, McpError> {
        let tk = self.toolkit().await?;
        let upload = tk
            .upload_input(
                args.file_path.as_ref(),
                args.file_base64.as_deref(),
                args.file_name.as_deref(),
            )
            .map_err(map_app_err)?
            .ok_or_else(|| McpError::invalid_params("Photo file is required.", None))?;
        ok_json(
            tk.siakad
                .upload_profile_photo(upload, tk.sandbox_upload_dir.as_deref())
                .await,
        )
    }

    #[tool(
        description = "Fetch EDOM lecturer evaluation questions, scales, and special questions.",
        annotations(
            read_only_hint = true,
            idempotent_hint = true,
            destructive_hint = false
        )
    )]
    async fn siakad_get_edom(
        &self,
        Parameters(args): Parameters<GetEdomArgs>,
    ) -> Result<CallToolResult, McpError> {
        let tk = self.toolkit().await?;
        ok_json(tk.siakad.get_edom_detail(args.kelas_id).await)
    }

    #[tool(
        description = "Submit EDOM lecturer evaluation ratings and saran.",
        annotations(
            read_only_hint = false,
            idempotent_hint = true,
            destructive_hint = false
        )
    )]
    async fn siakad_submit_edom(
        &self,
        Parameters(args): Parameters<SubmitEdomArgs>,
    ) -> Result<CallToolResult, McpError> {
        let tk = self.toolkit().await?;
        ok_json(
            tk.siakad
                .submit_edom(
                    args.kelas_id,
                    &args.answers,
                    &args.saran,
                    args.special_answers.as_deref().unwrap_or(&[]),
                )
                .await,
        )
    }

    #[tool(
        description = "Validate or submit a KRS course contract. Dry-run unless confirm_submit=true.",
        annotations(
            read_only_hint = false,
            idempotent_hint = false,
            destructive_hint = false
        )
    )]
    async fn siakad_submit_krs(
        &self,
        Parameters(args): Parameters<SubmitKrsArgs>,
    ) -> Result<CallToolResult, McpError> {
        let tk = self.toolkit().await?;
        if !args.confirm_submit.unwrap_or(false) {
            let prepared = tk
                .siakad
                .prepare_krs_submission(&args.mata_kuliah)
                .await
                .map_err(map_app_err)?;
            return ok_json(Ok(serde_json::json!({
                "dry_run": true,
                "message": "Pass confirm_submit=true to submit KRS.",
                "prepared": prepared,
            })));
        }
        ok_json(
            tk.siakad
                .submit_krs(
                    &args.mata_kuliah,
                    args.keterangan.as_deref().unwrap_or_default(),
                )
                .await,
        )
    }

    #[tool(
        description = "Check whether research proposal submission is open and list categories.",
        annotations(
            read_only_hint = true,
            idempotent_hint = true,
            destructive_hint = false
        )
    )]
    async fn siakad_get_research_form(&self) -> Result<CallToolResult, McpError> {
        let tk = self.toolkit().await?;
        ok_json(tk.siakad.get_research_form().await)
    }

    #[tool(
        description = "Submit a research/thesis proposal (.pdf max 5 MB).",
        annotations(
            read_only_hint = false,
            idempotent_hint = false,
            destructive_hint = false
        )
    )]
    async fn siakad_submit_research(
        &self,
        Parameters(args): Parameters<SubmitResearchArgs>,
    ) -> Result<CallToolResult, McpError> {
        let tk = self.toolkit().await?;
        let upload = tk
            .upload_input(
                args.file_path.as_ref(),
                args.file_base64.as_deref(),
                args.file_name.as_deref(),
            )
            .map_err(map_app_err)?
            .ok_or_else(|| McpError::invalid_params("Proposal PDF file is required.", None))?;
        ok_json(
            tk.siakad
                .submit_research(
                    &args.judul_penelitian,
                    &args.kategori,
                    upload,
                    tk.sandbox_upload_dir.as_deref(),
                )
                .await,
        )
    }

    #[tool(
        description = "Check UTS/UAS exam card printing eligibility and available periods.",
        annotations(
            read_only_hint = true,
            idempotent_hint = true,
            destructive_hint = false
        )
    )]
    async fn siakad_get_exam_card_options(&self) -> Result<CallToolResult, McpError> {
        let tk = self.toolkit().await?;
        ok_json(tk.siakad.get_exam_card_options().await)
    }

    #[tool(
        description = "Generate UTS/UAS exam card preview data.",
        annotations(
            read_only_hint = true,
            idempotent_hint = true,
            destructive_hint = false
        )
    )]
    async fn siakad_get_exam_card(
        &self,
        Parameters(args): Parameters<GetExamCardArgs>,
    ) -> Result<CallToolResult, McpError> {
        let tk = self.toolkit().await?;
        ok_json(
            tk.siakad
                .get_exam_card(args.periode_akademik_id, &args.jenis_kartu)
                .await,
        )
    }

    #[tool(
        description = "Download Daftar Hasil Studi (DHS) report to Google Drive or local download dir.",
        annotations(
            read_only_hint = false,
            idempotent_hint = false,
            destructive_hint = false
        )
    )]
    async fn siakad_download_dhs(
        &self,
        Parameters(args): Parameters<DownloadDhsArgs>,
    ) -> Result<CallToolResult, McpError> {
        let tk = self.toolkit().await?;
        let (bytes, fname, mime) = tk
            .siakad
            .fetch_dhs_bytes(
                args.semesters.as_deref(),
                tk.settings.google_drive_max_upload_bytes,
                args.filename.as_deref(),
            )
            .await
            .map_err(map_app_err)?;
        ok_json(tk.deliver_download(&bytes, &fname, &mime).await)
    }

    #[tool(
        description = "Discover and normalize class attachments, inline prompts, and announcements.",
        annotations(
            read_only_hint = true,
            idempotent_hint = true,
            destructive_hint = false
        )
    )]
    async fn lms_list_class_files(
        &self,
        Parameters(args): Parameters<ListClassFilesArgs>,
    ) -> Result<CallToolResult, McpError> {
        let tk = self.toolkit().await?;
        let detail = tk
            .lms
            .get_class_detail(args.kelas_id)
            .await
            .map_err(map_app_err)?;
        let sesi = detail
            .pointer("/props/sesi")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let files: Vec<Value> = sesi
            .into_iter()
            .filter(|s| {
                args.sesi_number
                    .is_none_or(|num| s.get("sesi").and_then(Value::as_i64) == Some(i64::from(num)))
            })
            .collect();
        ok_json(Ok(serde_json::json!({
            "kelas_id": args.kelas_id,
            "sessions": files,
            "include_inline_prompts": args.include_inline_prompts.unwrap_or(true),
            "include_announcements": args.include_announcements.unwrap_or(true),
        })))
    }

    #[tool(
        description = "Fetch, extract text, paginate, and optionally RAG-index any supported document (21 formats + OCR).",
        annotations(
            read_only_hint = true,
            idempotent_hint = true,
            destructive_hint = false
        )
    )]
    async fn lms_read_document(
        &self,
        Parameters(args): Parameters<ReadDocumentArgs>,
    ) -> Result<CallToolResult, McpError> {
        let tk = self.toolkit().await?;
        let rt = tk.runtime.read().await.clone();
        let ocr_mode = parse_ocr_mode(args.ocr_mode.as_deref())?;
        let (bytes, fname, mime, source_url) =
            if let Some(url) = args.url_or_path.as_deref().filter(|s| !s.trim().is_empty()) {
                let (b, f, m) = tk
                    .lms
                    .inner()
                    .fetch_download_bytes(url, rt.rag_max_file_bytes, args.file_name.as_deref())
                    .await
                    .map_err(map_app_err)?;
                (b, f, m, Some(url.to_owned()))
            } else if let Some(up) = tk
                .upload_input(
                    args.file_path.as_ref(),
                    args.file_base64.as_deref(),
                    args.file_name.as_deref(),
                )
                .map_err(map_app_err)?
            {
                let part = portal_client::resolve_upload_part(
                    "file",
                    up,
                    &[],
                    rt.rag_max_file_bytes,
                    tk.sandbox_upload_dir.as_deref(),
                )
                .map_err(map_app_err)?;
                (part.bytes.to_vec(), part.filename, part.mime_type, None)
            } else {
                return Err(McpError::invalid_params(
                    "Provide url_or_path, file_path, or file_base64 + file_name.",
                    None,
                ));
            };

        let (_, ocr) = LmsToolkit::build_providers(&rt);
        let extracted = extract_document_text(&fname, &bytes, ocr_mode, ocr.as_deref())
            .await
            .map_err(map_app_err)?;

        let offset = args.offset_chars.unwrap_or(0);
        let max_chars = args.max_chars.unwrap_or(24_000).clamp(500, 100_000);
        let chars: Vec<char> = extracted.text.chars().collect();
        let end = (offset + max_chars).min(chars.len());
        let slice: String = if offset < chars.len() {
            chars[offset..end].iter().collect()
        } else {
            String::new()
        };

        let index_status = if args.index_for_rag.unwrap_or(true) {
            let src_key = source_url
                .clone()
                .unwrap_or_else(|| format!("upload:{}", sha256_hex(&bytes)));
            Some(
                tk.index_document_bytes(
                    &src_key,
                    args.kelas_id,
                    None,
                    None,
                    args.source_kind.as_deref().unwrap_or("dokumen"),
                    args.title.as_deref().unwrap_or(&fname),
                    &fname,
                    source_url.clone(),
                    Some(mime.clone()),
                    &bytes,
                    ocr_mode,
                    false,
                )
                .await
                .map_err(map_app_err)?,
            )
        } else {
            None
        };

        ok_json(Ok(serde_json::json!({
            "filename": fname,
            "mime_type": mime,
            "extraction_method": extracted.extraction_method,
            "page_count": extracted.page_count,
            "total_chars": chars.len(),
            "offset_chars": offset,
            "returned_chars": slice.chars().count(),
            "has_more": end < chars.len(),
            "text": slice,
            "rag_index": index_status,
        })))
    }

    #[tool(
        description = "Batch-discover, extract, chunk, embed, and index a class's attachments.",
        annotations(
            read_only_hint = false,
            idempotent_hint = true,
            destructive_hint = false
        )
    )]
    async fn lms_index_class_materials(
        &self,
        Parameters(args): Parameters<IndexClassMaterialsArgs>,
    ) -> Result<CallToolResult, McpError> {
        let tk = self.toolkit().await?;
        let ocr_mode = parse_ocr_mode(args.ocr_mode.as_deref())?;
        let max_files = args.max_files.unwrap_or(25).min(100);
        let force = args.force_reindex.unwrap_or(false);
        let detail = tk
            .lms
            .get_class_detail(args.kelas_id)
            .await
            .map_err(map_app_err)?;
        let course_name = detail
            .pointer("/props/kelas/nama_mata_kuliah")
            .and_then(Value::as_str)
            .map(str::to_owned);

        let mut indexed = Vec::new();
        let sesi_list = detail
            .pointer("/props/sesi")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();

        for sesi in sesi_list {
            if indexed.len() >= max_files {
                break;
            }
            let sesi_num = sesi.get("sesi").and_then(Value::as_i64).map(|n| n as i32);
            if let Some(materis) = sesi.get("materi").and_then(Value::as_array) {
                for m in materis {
                    if indexed.len() >= max_files {
                        break;
                    }
                    if let Some(url) = m
                        .get("file")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                    {
                        let title = m.get("judul").and_then(Value::as_str).unwrap_or("Materi");
                        let rt = tk.runtime.read().await.clone();
                        if let Ok((bytes, fname, mime)) = tk
                            .lms
                            .inner()
                            .fetch_download_bytes(url, rt.rag_max_file_bytes, None)
                            .await
                        {
                            if let Ok(res) = tk
                                .index_document_bytes(
                                    url,
                                    Some(args.kelas_id),
                                    course_name.clone(),
                                    sesi_num,
                                    "materi",
                                    title,
                                    &fname,
                                    Some(url.to_owned()),
                                    Some(mime),
                                    &bytes,
                                    ocr_mode,
                                    force,
                                )
                                .await
                            {
                                indexed.push(res);
                            }
                        }
                    }
                }
            }
        }

        ok_json(Ok(serde_json::json!({
            "kelas_id": args.kelas_id,
            "processed_count": indexed.len(),
            "results": indexed,
        })))
    }

    #[tool(
        description = "Search indexed materials with hybrid RRF, vector, or keyword search.",
        annotations(
            read_only_hint = true,
            idempotent_hint = true,
            destructive_hint = false
        )
    )]
    async fn lms_search_materials(
        &self,
        Parameters(args): Parameters<SearchMaterialsArgs>,
    ) -> Result<CallToolResult, McpError> {
        let tk = self.toolkit().await?;
        let mode = parse_search_mode(args.search_mode.as_deref())?;
        let limit = args.limit.unwrap_or(8).clamp(1, 20);
        ok_json(
            tk.search_materials(
                &args.query,
                mode,
                limit,
                args.kelas_id,
                args.source_kind.as_deref(),
                args.include_neighbors.unwrap_or(true),
            )
            .await,
        )
    }

    #[tool(
        description = "List indexed documents in the user's isolated RAG store.",
        annotations(
            read_only_hint = true,
            idempotent_hint = true,
            destructive_hint = false
        )
    )]
    async fn lms_list_indexed_materials(
        &self,
        Parameters(args): Parameters<ListIndexedArgs>,
    ) -> Result<CallToolResult, McpError> {
        let tk = self.toolkit().await?;
        let rt = tk.runtime.read().await.clone();
        let docs = tk
            .rag_repo
            .list_documents(tk.user_id, args.limit.unwrap_or(200).clamp(1, 500))
            .await
            .map_err(map_app_err)?;
        let (doc_count, chunk_count) = tk
            .rag_repo
            .count_user_usage(tk.user_id)
            .await
            .map_err(map_app_err)?;
        ok_json(Ok(serde_json::json!({
            "documents": docs,
            "doc_count": doc_count,
            "chunk_count": chunk_count,
            "documents_limit": rt.rag_max_docs_per_user,
            "chunks_limit": rt.rag_max_chunks_per_user,
        })))
    }

    #[tool(
        description = "Delete indexed RAG documents by document_id, kelas_id, or clear_all. Requires confirm_delete=true for kelas_id/clear_all.",
        annotations(
            read_only_hint = false,
            idempotent_hint = false,
            destructive_hint = true
        )
    )]
    async fn lms_delete_indexed_materials(
        &self,
        Parameters(args): Parameters<DeleteIndexedArgs>,
    ) -> Result<CallToolResult, McpError> {
        let tk = self.toolkit().await?;
        let confirm = args.confirm_delete.unwrap_or(false);
        if let Some(doc_id) = args.document_id {
            let deleted = tk
                .rag_repo
                .delete_document(tk.user_id, doc_id)
                .await
                .map_err(map_app_err)?;
            return ok_json(Ok(serde_json::json!({ "deleted_documents": deleted })));
        }
        if let Some(kelas_id) = args.kelas_id {
            if !confirm {
                return Err(McpError::invalid_params(
                    "confirm_delete=true is required when deleting by kelas_id.",
                    None,
                ));
            }
            let deleted = tk
                .rag_repo
                .delete_by_kelas(tk.user_id, kelas_id)
                .await
                .map_err(map_app_err)?;
            return ok_json(Ok(serde_json::json!({ "deleted_documents": deleted })));
        }
        if args.clear_all.unwrap_or(false) {
            if !confirm {
                return Err(McpError::invalid_params(
                    "confirm_delete=true is required when clear_all=true.",
                    None,
                ));
            }
            let deleted = tk
                .rag_repo
                .clear_all(tk.user_id)
                .await
                .map_err(map_app_err)?;
            return ok_json(Ok(serde_json::json!({ "deleted_documents": deleted })));
        }
        Err(McpError::invalid_params(
            "Specify document_id, kelas_id, or clear_all=true.",
            None,
        ))
    }
}

#[allow(clippy::unused_async_trait_impl)]
#[tool_handler(router = self.tool_router)]
impl ServerHandler for StmikMcpServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_instructions("Multi-tenant MCP server for STMIK Mardira Indonesia LMS & SIAKAD.")
    }
}
