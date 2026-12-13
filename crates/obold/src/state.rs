use crate::sandbox::SandboxBridge;
use crate::store::ObolStore;
use chrono::{DateTime, Duration, Utc};
use dashmap::DashMap;
use obol_core::{Config, Keyring};
use obol_tracker::TrackerEngine;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

#[derive(Default)]
pub struct RuntimeMetrics {
    pub requests_total: AtomicU64,
    pub tracker_announces: AtomicU64,
    pub torrent_downloads: AtomicU64,
    pub errors_recorded: AtomicU64,
}

impl RuntimeMetrics {
    pub fn inc_requests(&self) {
        self.requests_total.fetch_add(1, Ordering::Relaxed);
    }
}

/// Per-(actor, route_key) sliding-window rate limiter preventing cross-route bucket crosstalk.
pub struct RouteRateLimiter {
    buckets: DashMap<String, (u32, DateTime<Utc>)>,
}

impl Default for RouteRateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl RouteRateLimiter {
    pub fn new() -> Self {
        Self {
            buckets: DashMap::new(),
        }
    }

    pub fn check_and_increment(&self, actor_key: &str, route: &str, max_requests: u32, window_secs: i64) -> bool {
        let key = format!("{actor_key}:{route}");
        let now = Utc::now();
        let mut entry = self.buckets.entry(key).or_insert((0, now + Duration::seconds(window_secs)));
        if now > entry.1 {
            entry.0 = 1;
            entry.1 = now + Duration::seconds(window_secs);
            return true;
        }
        entry.0 += 1;
        entry.0 <= max_requests
    }
}

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub keyring: Arc<Keyring>,
    pub tracker: Arc<TrackerEngine>,
    pub store: Arc<dyn ObolStore>,
    pub sandbox: Arc<dyn SandboxBridge>,
    pub limiter: Arc<RouteRateLimiter>,
    pub metrics: Arc<RuntimeMetrics>,
}

impl AppState {
    pub fn new(
        config: Config,
        store: Arc<dyn ObolStore>,
        sandbox: Arc<dyn SandboxBridge>,
    ) -> Self {
        let keyring = Arc::new(Keyring::new(
            &config.secrets.hmac_key,
            &config.secrets.image_hmac_key,
            &config.secrets.session_secret,
        ));
        Self {
            config: Arc::new(config),
            keyring,
            tracker: Arc::new(TrackerEngine::default()),
            store,
            sandbox,
            limiter: Arc::new(RouteRateLimiter::new()),
            metrics: Arc::new(RuntimeMetrics::default()),
        }
    }
}
