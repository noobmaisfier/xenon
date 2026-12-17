use dashmap::DashMap;
use pingora_limits::rate::Rate;
use std::sync::Arc;
use std::time::Duration;

/// Fast in-memory rate limiter backed by Cloudflare `pingora_limits::rate::Rate`.
pub struct LocalRateLimiter {
    buckets: DashMap<u64, Arc<Rate>>,
}

impl LocalRateLimiter {
    pub fn new() -> Self {
        Self {
            buckets: DashMap::new(),
        }
    }

    /// Observe 1 request for `key` within `window_secs`, returning `(allowed, remaining)`.
    pub fn check(&self, key: &str, limit: u64, window_secs: u64) -> (bool, u64) {
        let win = window_secs.max(1);
        let rate = self
            .buckets
            .entry(win)
            .or_insert_with(|| Arc::new(Rate::new(Duration::from_secs(win))))
            .clone();

        let count = rate.observe(&key, 1).max(0) as u64;
        if count > limit {
            (false, 0)
        } else {
            (true, limit.saturating_sub(count))
        }
    }
}
