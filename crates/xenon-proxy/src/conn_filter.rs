use async_trait::async_trait;
use dashmap::DashMap;
use pingora_core::listeners::ConnectionFilter;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use xenon_config::ConfigManager;

/// Length of one accept-rate window.
const WINDOW: Duration = Duration::from_secs(1);
/// Ceiling on tracked IPs before expired windows are pruned.
const MAX_TRACKED: usize = 50_000;

/// Caps new TCP connections per IP per second at accept time (before TLS),
/// which catches slowloris-style floods that never produce a full request.
/// It complements `server.max_connections_per_ip`, which counts concurrent
/// requests once they reach the HTTP layer.
pub struct IpConnRateFilter {
    config: Arc<ConfigManager>,
    windows: DashMap<IpAddr, (Instant, u32)>,
    last_prune: Mutex<Instant>,
}

impl IpConnRateFilter {
    pub fn new(config: Arc<ConfigManager>) -> Self {
        Self {
            config,
            windows: DashMap::new(),
            last_prune: Mutex::new(Instant::now()),
        }
    }

    fn maybe_prune(&self, now: Instant) {
        if self.windows.len() <= MAX_TRACKED {
            return;
        }
        // try_lock + WINDOW throttle avoids O(N) full-map scans on every accept
        // when more than MAX_TRACKED distinct IPs are active simultaneously.
        if let Ok(mut last) = self.last_prune.try_lock() {
            if now.duration_since(*last) >= WINDOW {
                *last = now;
                self.windows
                    .retain(|_, (start, _)| now.duration_since(*start) < WINDOW * 2);
            }
        }
    }
}

impl std::fmt::Debug for IpConnRateFilter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IpConnRateFilter").finish_non_exhaustive()
    }
}

/// Counts one accept in the current window and reports whether it is allowed.
fn allow(window: &mut (Instant, u32), max: u32, now: Instant) -> bool {
    let (start, count) = window;
    if now.duration_since(*start) >= WINDOW {
        *start = now;
        *count = 0;
    }
    *count = count.saturating_add(1);
    *count <= max
}

#[async_trait]
impl ConnectionFilter for IpConnRateFilter {
    async fn should_accept(&self, addr: Option<&SocketAddr>) -> bool {
        let Some(max) = self
            .config
            .get()
            .server
            .max_conn_rate_per_ip
            .filter(|max| *max > 0)
        else {
            return true;
        };
        let Some(ip) = addr.map(|a| a.ip()) else {
            return true;
        };
        let now = Instant::now();
        self.maybe_prune(now);
        let mut entry = self.windows.entry(ip).or_insert((now, 0));
        allow(&mut entry, max, now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_up_to_the_cap_then_denies() {
        let now = Instant::now();
        let mut window = (now, 0);
        assert!(allow(&mut window, 2, now));
        assert!(allow(&mut window, 2, now));
        assert!(!allow(&mut window, 2, now));
    }

    #[test]
    fn resets_after_the_window() {
        let now = Instant::now();
        let mut window = (now, 0);
        assert!(allow(&mut window, 1, now));
        assert!(!allow(&mut window, 1, now));
        assert!(allow(&mut window, 1, now + WINDOW));
    }

    #[test]
    fn saturates_instead_of_wrapping() {
        let now = Instant::now();
        let mut window = (now, u32::MAX);
        assert!(!allow(&mut window, 10, now));
        assert_eq!(window.1, u32::MAX);
    }
}
