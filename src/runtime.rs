use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use tokio::sync::{watch, Semaphore};

use crate::cache::FailureCache;
use crate::config::Config;
use crate::observability::Counters;

pub struct SharedState {
    pub config: Arc<Config>,
    pub counters: Arc<Counters>,
    pub cache: Mutex<FailureCache>,
    pub started_at: Instant,
    shutdown_tx: watch::Sender<bool>,
    pub shutting_down: AtomicBool,
    pub permits: Arc<Semaphore>,
    pub firewall_installed_priority: Mutex<Option<i32>>,
}

impl SharedState {
    pub fn new(config: Config) -> Arc<Self> {
        let mut cache = FailureCache::new(
            config.cache.max_entries.max(1),
            std::time::Duration::from_secs(config.cache.reset_ttl_seconds),
            std::time::Duration::from_secs(config.cache.timeout_ttl_seconds),
        );
        if config.cache.enabled {
            let persist_path = if config.cache.persist_path.as_os_str().is_empty() {
                None
            } else {
                Some(config.cache.persist_path.as_path())
            };
            cache.configure_history(config.cache.history_max_entries, persist_path);
        }
        let max_connections = config.listener.max_connections.max(1);
        let (shutdown_tx, _) = watch::channel(false);
        Arc::new(Self {
            config: Arc::new(config),
            counters: Counters::new(),
            cache: Mutex::new(cache),
            started_at: Instant::now(),
            shutdown_tx,
            shutting_down: AtomicBool::new(false),
            permits: Arc::new(Semaphore::new(max_connections)),
            firewall_installed_priority: Mutex::new(None),
        })
    }

    pub fn request_shutdown(&self) {
        if !self.shutting_down.swap(true, Ordering::SeqCst) {
            let _ = self.shutdown_tx.send(true);
        }
    }

    pub fn is_shutting_down(&self) -> bool {
        self.shutting_down.load(Ordering::SeqCst)
    }

    pub fn shutdown_receiver(&self) -> watch::Receiver<bool> {
        self.shutdown_tx.subscribe()
    }

    pub async fn wait_shutdown(&self) {
        let mut rx = self.shutdown_tx.subscribe();
        let _ = rx.wait_for(|v| *v).await;
    }

    pub fn cache_enabled(&self) -> bool {
        self.config.cache.enabled
    }
}

pub struct ActiveConnectionGuard {
    state: Arc<SharedState>,
    _permit: tokio::sync::OwnedSemaphorePermit,
}

impl ActiveConnectionGuard {
    pub fn new(state: Arc<SharedState>, permit: tokio::sync::OwnedSemaphorePermit) -> Self {
        state.counters.inc_active_connections(1);
        Self {
            state,
            _permit: permit,
        }
    }
}

impl Drop for ActiveConnectionGuard {
    fn drop(&mut self) {
        self.state.counters.add_active(-1);
    }
}
