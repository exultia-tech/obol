use clap::{Parser, Subcommand};
use obol_bencode::canonicalize_torrent_upload;
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "obolctl", about = "Obol tracker operator CLI")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Load DB_KEY into running obold process memory via admin unlock endpoint.
    Unlock {
        #[arg(long, default_value = "http://127.0.0.1:8080")]
        url: String,
        #[arg(long, env = "OBOL_ADMIN_UNLOCK_TOKEN")]
        admin_token: String,
        #[arg(long)]
        db_key: String,
    },
    /// Inspect obold health & DB_KEY unlock state.
    Status {
        #[arg(long, default_value = "http://127.0.0.1:8080")]
        url: String,
    },
    /// Validate a .torrent file and print its canonical Obol infohash & file manifest.
    InspectTorrent {
        #[arg(long)]
        file: PathBuf,
        #[arg(long, default_value = "OBOL")]
        source: String,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let client = reqwest::Client::new();

    match cli.command {
        Commands::Unlock {
            url,
            admin_token,
            db_key,
        } => {
            let resp = client
                .post(format!("{}/admin/db-key", url.trim_end_matches('/')))
                .bearer_auth(admin_token)
                .json(&serde_json::json!({ "db_key": db_key }))
                .send()
                .await?;
            let status = resp.status();
            let text = resp.text().await?;
            if !status.is_success() {
                anyhow::bail!("unlock failed ({status}): {text}");
            }
            println!("{text}");
        }
        Commands::Status { url } => {
            let text = client
                .get(format!("{}/healthz", url.trim_end_matches('/')))
                .send()
                .await?
                .text()
                .await?;
            println!("{text}");
        }
        Commands::InspectTorrent { file, source } => {
            let raw = std::fs::read(&file)?;
            let parsed = canonicalize_torrent_upload(&raw, &source)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "name": parsed.name,
                    "infohash": hex::encode(parsed.infohash),
                    "size_bytes": parsed.size_bytes,
                    "file_count": parsed.files.len(),
                    "files": parsed.files
                }))?
            );
        }
    }
    Ok(())
}
