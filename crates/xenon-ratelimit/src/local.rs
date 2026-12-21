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
            // Use 8192 slots (instead of Pingora's default 1024) to sharply reduce
            // Count-Min Sketch hash collisions under high client-IP cardinality.
            .or_insert_with(|| Arc::new(Rate::new_with_estimator_config(Duration::from_secs(win), 4, 8192)))
            .clone();

        let raw = rate.observe(&key, 1);
        // Estimator::incr wraps negative on isize overflow; treat overflow as saturated (deny).
        let count = if raw < 0 { u64::MAX } else { raw as u64 };
        if count > limit {
            (false, 0)
        } else {
            (true, limit.saturating_sub(count))
        }
    }
}
