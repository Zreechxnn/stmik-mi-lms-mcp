use config::{Settings, TransportMode, parse_google_drive_token_json};
use crypto::SecretBox;
use domain::CloudStorageProvider;
use http_body_util::BodyExt;
use mcp_server::ToolkitManager;
use std::sync::Arc;
use storage::{GoogleDriveStorage, PostgresDatabase};
use tower::ServiceExt;
use vercel_runtime::{Error, Request, Response, ResponseBody, run, service_fn};

#[tokio::main]
async fn main() -> Result<(), Error> {
    let mut settings = Settings::from_env().map_err(|e| Error::from(e.to_string()))?;
    settings.mcp_transport = TransportMode::StreamableHttp;
    settings.mcp_stateless_http = true;
    let settings = Arc::new(settings);

    let pg_db = if let Some(url) = settings.database_url.as_deref() {
        let secret = settings
            .effective_encryption_secret()
            .ok_or_else(|| Error::from("Encryption secret required for DATABASE_URL."))?;
        let sb = Arc::new(SecretBox::new(secret).map_err(|e| Error::from(e.to_string()))?);
        Some(
            PostgresDatabase::connect(
                url,
                &settings.database_ssl_mode,
                settings.database_pool_min_size,
                settings.database_pool_max_size,
                sb,
            )
            .await
            .map_err(|e| Error::from(e.to_string()))?,
        )
    } else {
        None
    };

    let drive: Option<Arc<dyn CloudStorageProvider>> = match (
        settings.google_drive_token_json.as_deref(),
        settings.google_drive_folder_id.as_deref(),
    ) {
        (Some(tok_json), Some(folder_id)) => {
            let tok =
                parse_google_drive_token_json(tok_json).map_err(|e| Error::from(e.to_string()))?;
            Some(Arc::new(
                GoogleDriveStorage::new(tok, folder_id.to_owned())
                    .map_err(|e| Error::from(e.to_string()))?,
            ))
        }
        _ => None,
    };

    let manager = Arc::new(
        ToolkitManager::new(Arc::clone(&settings), pg_db, drive)
            .await
            .map_err(|e| Error::from(e.to_string()))?,
    );
    let router = http_oauth::build_router(settings, manager).map_err(Error::from)?;

    run(service_fn(move |req: Request| {
        let router = router.clone();
        async move {
            let (parts, incoming) = req.into_parts();
            let req_bytes = incoming
                .collect()
                .await
                .map_err(|e| Error::from(e.to_string()))?
                .to_bytes();
            let axum_req =
                axum::http::Request::from_parts(parts, axum::body::Body::from(req_bytes));
            let axum_resp = router
                .oneshot(axum_req)
                .await
                .map_err(|e| Error::from(e.to_string()))?;
            let (resp_parts, body) = axum_resp.into_parts();
            let bytes = axum::body::to_bytes(body, 32 * 1024 * 1024)
                .await
                .map_err(|e| Error::from(e.to_string()))?;
            Ok::<Response<ResponseBody>, Error>(Response::from_parts(
                resp_parts,
                ResponseBody::from(bytes.to_vec()),
            ))
        }
    }))
    .await
}
