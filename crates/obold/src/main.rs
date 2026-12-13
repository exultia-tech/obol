use chrono::Utc;
use obol_core::{Config, EnvMode};
use obold::build_router;
use obold::sandbox::{HttpSandboxClient, LocalTestSandbox, SandboxBridge};
use obold::state::AppState;
use obold::store::memory::InMemoryStore;
use obold::store::postgres::PgStore;
use obold::store::ObolStore;
use sqlx::postgres::PgPoolOptions;
use std::sync::Arc;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env().add_directive("info".parse()?))
        .json()
        .init();

    let config = Config::from_env()?;
    let store: Arc<dyn ObolStore> = if config.env == EnvMode::Test
        || std::env::var("OBOL_IN_MEMORY").as_deref() == Ok("1")
    {
        tracing::warn!("starting obold with InMemoryStore (non-persistent)");
        Arc::new(InMemoryStore::new())
    } else {
        let pool = PgPoolOptions::new()
            .max_connections(32)
            .connect(&config.database_url)
            .await?;
        Arc::new(PgStore::new(pool))
    };

    let sandbox: Arc<dyn SandboxBridge> = if std::env::var("OBOL_MOCK_SANDBOX").as_deref() == Ok("1") {
        Arc::new(LocalTestSandbox)
    } else {
        Arc::new(HttpSandboxClient::new(config.sandbox_url.clone()))
    };

    let state = AppState::new(config.clone(), store, sandbox);
    let (passkeys, torrents) = state.store.load_tracker_bootstrap().await?;
    let pk_count = passkeys.len();
    let tor_count = torrents.len();
    for (hmac, acct) in passkeys {
        state.tracker.upsert_passkey(hmac, acct);
    }
    for (ih, meta) in torrents {
        state.tracker.upsert_torrent(ih, meta);
    }
    tracing::info!(passkeys = pk_count, torrents = tor_count, "hydrated tracker state from store");

    // Spawn background swarm-delta flush & PII-retention worker loops
    let worker_state = state.clone();
    tokio::spawn(async move {
        let mut flush_tick = tokio::time::interval(std::time::Duration::from_secs(10));
        let mut purge_tick = tokio::time::interval(std::time::Duration::from_secs(3600));
        loop {
            tokio::select! {
                _ = flush_tick.tick() => {
                    let deltas = worker_state.tracker.drain_deltas();
                    if !deltas.is_empty() {
                        if let Err(e) = worker_state.store.apply_tracker_deltas(&deltas).await {
                            tracing::error!(error = %e, "failed to flush tracker deltas");
                        }
                    }
                    worker_state.tracker.reap_stale_peers(obol_tracker::expire_cutoff(Utc::now(), 7200));
                }
                _ = purge_tick.tick() => {
                    if let Err(e) = worker_state.store.purge_expired_pii(Utc::now()).await {
                        tracing::error!(error = %e, "failed to purge expired PII");
                    }
                }
            }
        }
    });

    let listener = tokio::net::TcpListener::bind(&config.bind_addr).await?;
    tracing::info!(bind = %config.bind_addr, env = ?config.env, "obold listening");
    axum::serve(listener, build_router(state)).await?;
    Ok(())
}
