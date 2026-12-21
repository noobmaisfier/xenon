use dashmap::DashMap;
use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAX_TRACKED_IPS: usize = 50_000;
const PRUNE_TARGET_IPS: usize = 40_000;
const PRUNE_INTERVAL_SECS: u64 = 10;

fn hash_path_fnv1a(path: &str) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in path.as_bytes() {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

struct IpBehaviorWindow {
    window_start: Instant,
    requests: u32,
    errors_4xx: u32,
    distinct_paths: HashSet<u64>,
}

impl IpBehaviorWindow {
    fn new(now: Instant) -> Self {
        Self {
            window_start: now,
            requests: 0,
            errors_4xx: 0,
            distinct_paths: HashSet::new(),
        }
    }
}

/// Sliding-window behavioral tracker detecting request bursts, 404/403 scanning, and scraping velocity.
pub struct BehaviorTracker {
    windows: DashMap<IpAddr, IpBehaviorWindow>,
    last_prune_secs: AtomicU64,
}

impl BehaviorTracker {
    pub fn new() -> Self {
        Self {
            windows: DashMap::new(),
            last_prune_secs: AtomicU64::new(0),
        }
    }

    pub fn observe_request(
        &self,
        ip: IpAddr,
        path: &str,
        velocity_rps_threshold: f64,
        error_ratio_threshold: f64,
    ) -> (u8, Vec<String>) {
        let now = Instant::now();
        let (rps, err_ratio, requests, errors_4xx, distinct_len) = {
            let mut entry = self
                .windows
                .entry(ip)
                .or_insert_with(|| IpBehaviorWindow::new(now));

            let elapsed = now.duration_since(entry.window_start);
            if elapsed >= Duration::from_secs(10) {
                entry.window_start = now;
                entry.requests = 0;
                entry.errors_4xx = 0;
                entry.distinct_paths.clear();
            }

            entry.requests = entry.requests.saturating_add(1);
            if entry.distinct_paths.len() < 128 {
                entry.distinct_paths.insert(hash_path_fnv1a(path));
            }

            let secs = elapsed.as_secs_f64().max(1.0);
            let rps = (entry.requests as f64) / secs;
            let err_ratio = if entry.requests >= 10 {
                (entry.errors_4xx as f64) / (entry.requests as f64)
            } else {
                0.0
            };

            (
                rps,
                err_ratio,
                entry.requests,
                entry.errors_4xx,
                entry.distinct_paths.len(),
            )
        };

        let mut score: u16 = 0;
        let mut signals = Vec::new();

        if rps > velocity_rps_threshold && requests > 15 {
            score += 35;
            signals.push(format!("high_velocity_rps:{rps:.1}"));
        }
        if err_ratio > error_ratio_threshold && errors_4xx >= 8 {
            score += 25;
            signals.push(format!("high_4xx_error_ratio:{err_ratio:.2}"));
        }
        if distinct_len >= 50 && requests >= 50 {
            score += 15;
            signals.push("path_enumeration_pattern".to_string());
        }

        if self.windows.len() > MAX_TRACKED_IPS {
            let now_secs = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let prev = self.last_prune_secs.load(Ordering::Relaxed);
            if now_secs.saturating_sub(prev) >= PRUNE_INTERVAL_SECS
                && self
                    .last_prune_secs
                    .compare_exchange(prev, now_secs, Ordering::AcqRel, Ordering::Relaxed)
                    .is_ok()
            {
                self.windows
                    .retain(|_, v| now.duration_since(v.window_start) < Duration::from_secs(60));
                if self.windows.len() > PRUNE_TARGET_IPS {
                    let excess = self.windows.len() - PRUNE_TARGET_IPS;
                    let drop_keys: Vec<IpAddr> = self
                        .windows
                        .iter()
                        .take(excess)
                        .map(|e| *e.key())
                        .collect();
                    for k in drop_keys {
                        self.windows.remove(&k);
                    }
                }
            }
        }

        (score.min(100) as u8, signals)
    }

    pub fn record_status(&self, ip: IpAddr, status: u16) {
        if (400..500).contains(&status) {
            if let Some(mut entry) = self.windows.get_mut(&ip) {
                entry.errors_4xx = entry.errors_4xx.saturating_add(1);
            }
        }
    }
}
