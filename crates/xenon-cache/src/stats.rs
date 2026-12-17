use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Debug, Default)]
pub struct CacheStatsCounters {
    pub hits: AtomicU64,
    pub stale_hits: AtomicU64,
    pub misses: AtomicU64,
    pub bypasses: AtomicU64,
    pub l2_hits: AtomicU64,
    pub l2_writes: AtomicU64,
    pub purges: AtomicU64,
    pub bytes_served: AtomicU64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheStatsSnapshot {
    pub backend: String,
    pub redis_connected: bool,
    pub hits: u64,
    pub stale_hits: u64,
    pub misses: u64,
    pub bypasses: u64,
    pub l2_hits: u64,
    pub l2_writes: u64,
    pub purges: u64,
    pub bytes_served: u64,
    pub l1_entries: u64,
    pub l1_weighted_bytes: u64,
    pub tracked_tags: usize,
    pub tracked_urls: usize,
}

impl CacheStatsCounters {
    pub fn record_hit(&self, bytes: u64) {
        self.hits.fetch_add(1, Ordering::Relaxed);
        self.bytes_served.fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn record_stale_hit(&self, bytes: u64) {
        self.stale_hits.fetch_add(1, Ordering::Relaxed);
        self.bytes_served.fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn record_miss(&self) {
        self.misses.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_bypass(&self) {
        self.bypasses.fetch_add(1, Ordering::Relaxed);
    }
}
