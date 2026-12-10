use clap::{Parser, Subcommand};
use config::{Settings, TransportMode, parse_google_drive_token_json};
use crypto::SecretBox;
use domain::{CloudStorageProvider, SettingsRepository};
use mcp_server::{StmikMcpServer, ToolkitManager};
use rmcp::{ServiceExt, transport::stdio};
use std::sync::Arc;
use storage::{GoogleDriveStorage, PostgresDatabase};
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(
    name = "stmik-mi-lms-mcp",
    version,
    about = "STMIK-MI LMS & SIAKAD MCP Server (Rust)"
)]
struct Cli {
    #[arg(long)]
    transport: Option<String>,
    #[arg(long)]
    host: Option<String>,
    #[arg(long)]
    port: Option<u16>,
    #[arg(long)]
    path: Option<String>,
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    DbSyncSchema,
    DbListSettings,
    DbSetSetting {
        key: String,
        #[arg(long)]
        value: String,
        #[arg(long, default_value_t = false)]
        secret: bool,
    },
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .init();

    let cli = Cli::parse();
    let mut settings = Settings::from_env()?;
    if let Some(t) = cli.transport {
        settings.mcp_transport = TransportMode::parse(&t)?;
    }
    if let Some(h) = cli.host {
        settings.mcp_host = h;
    }
    if let Some(p) = cli.port {
        settings.mcp_port = p;
    }
    if let Some(p) = cli.path {
        settings.mcp_path = p;
    }

    let settings = Arc::new(settings);
    let pg_db = connect_pg(&settings).await?;

    if let Some(cmd) = cli.command {
        let db = pg_db.ok_or("DATABASE_URL is required for DB CLI commands.")?;
        return run_db_command(&db, cmd).await;
    }

    if let Some(db) = &pg_db {
        if settings.mcp_transport != TransportMode::Stdio {
            db.sync_schema().await?;
        }
    }

    let drive: Option<Arc<dyn CloudStorageProvider>> = match (
        settings.google_drive_token_json.as_deref(),
        settings.google_drive_folder_id.as_deref(),
    ) {
        (Some(tok_json), Some(folder_id)) => {
            let tok = parse_google_drive_token_json(tok_json)?;
            Some(Arc::new(GoogleDriveStorage::new(
                tok,
                folder_id.to_owned(),
            )?))
        }
        _ => None,
    };

    let manager = Arc::new(ToolkitManager::new(Arc::clone(&settings), pg_db, drive).await?);

    match settings.mcp_transport {
        TransportMode::Stdio => {
            let server = StmikMcpServer::new(manager);
            let service = server.serve(stdio()).await?;
            service.waiting().await?;
        }
        TransportMode::StreamableHttp | TransportMode::Sse => {
            let addr = format!("{}:{}", settings.mcp_host, settings.mcp_port);
            let router = http_oauth::build_router(Arc::clone(&settings), manager)?;
            let listener = tokio::net::TcpListener::bind(&addr).await?;
            tracing::info!("Listening on http://{addr}{}", settings.mcp_path);
            axum::serve(listener, router).await?;
        }
    }

    Ok(())
}

async fn connect_pg(
    settings: &Settings,
) -> Result<Option<PostgresDatabase>, Box<dyn std::error::Error>> {
    let Some(url) = settings.database_url.as_deref() else {
        return Ok(None);
    };
    let secret = settings.effective_encryption_secret().ok_or(
        "CREDENTIAL_ENCRYPTION_KEY or MCP_OAUTH_SIGNING_SECRET is required with DATABASE_URL.",
    )?;
    let sb = Arc::new(SecretBox::new(secret)?);
    let db = PostgresDatabase::connect(
        url,
        &settings.database_ssl_mode,
        settings.database_pool_min_size,
        settings.database_pool_max_size,
        sb,
    )
    .await?;
    Ok(Some(db))
}

async fn run_db_command(
    db: &PostgresDatabase,
    cmd: Commands,
) -> Result<(), Box<dyn std::error::Error>> {
    match cmd {
        Commands::DbSyncSchema => {
            db.sync_schema().await?;
            println!("Schema synchronized successfully.");
        }
        Commands::DbListSettings => {
            for (k, val, is_secret, desc) in db.list_settings_masked().await? {
                println!(
                    "{k} = {} (secret={is_secret}) -- {}",
                    val.as_deref().unwrap_or("<unset>"),
                    desc.as_deref().unwrap_or("")
                );
            }
        }
        Commands::DbSetSetting { key, value, secret } => {
            db.set_setting(&key, &value, secret).await?;
            println!("Updated setting '{key}'.");
        }
    }
    Ok(())
}
