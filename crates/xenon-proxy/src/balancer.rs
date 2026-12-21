use arc_swap::ArcSwap;
use async_trait::async_trait;
use http::Extensions;
use pingora_core::protocols::l4::socket::SocketAddr as PingoraSocketAddr;
use pingora_core::upstreams::peer::HttpPeer;
use pingora_error::Result;
use pingora_load_balancing::discovery::ServiceDiscovery;
use pingora_load_balancing::health_check::{HttpHealthCheck, TcpHealthCheck};
use pingora_load_balancing::selection::{BackendIter, Consistent, FNVHash, Random, RoundRobin};
use pingora_load_balancing::{Backend, Backends, LoadBalancer};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tracing::{debug, info, warn};
use xenon_config::{
    HealthCheckKind, LoadBalanceStrategy, UpstreamPoolConfig, UpstreamServerConfig,
};
use xenon_telemetry::XenonMetrics;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerHealthStatus {
    pub addr: String,
    pub resolved: String,
    pub weight: usize,
    pub tls: bool,
    pub healthy: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpstreamPoolStatus {
    pub name: String,
    pub strategy: String,
    pub servers: Vec<ServerHealthStatus>,
}

#[derive(Clone)]
struct ServerMeta {
    raw_addr: String,
    tls: bool,
    sni: Option<String>,
}

/// Dynamic service discovery that resolves hostnames (e.g. Docker service names) on update.
struct ConfigDiscovery {
    servers: Arc<ArcSwap<Vec<UpstreamServerConfig>>>,
}

#[async_trait]
impl ServiceDiscovery for ConfigDiscovery {
    async fn discover(&self) -> Result<(BTreeSet<Backend>, HashMap<u64, bool>)> {
        let servers = self.servers.load();
        let mut set = BTreeSet::new();
        for srv in servers.iter() {
            match tokio::net::lookup_host(srv.addr.as_str()).await {
                Ok(iter) => {
                    for sock in iter {
                        let mut ext = Extensions::new();
                        ext.insert(ServerMeta {
                            raw_addr: srv.addr.clone(),
                            tls: srv.tls,
                            sni: srv.sni.clone(),
                        });
                        set.insert(Backend {
                            addr: PingoraSocketAddr::Inet(sock),
                            weight: srv.weight.max(1),
                            ext,
                        });
                    }
                }
                Err(e) => {
                    debug!(addr = %srv.addr, error = %e, "Upstream DNS resolution pending");
                }
            }
        }
        Ok((set, HashMap::new()))
    }
}

pub enum LbVariant {
    RoundRobin(Arc<LoadBalancer<RoundRobin>>),
    Ketama(Arc<LoadBalancer<Consistent>>),
    Fnv(Arc<LoadBalancer<FNVHash>>),
    Random(Arc<LoadBalancer<Random>>),
    LeastConn(Arc<LeastConnState>),
}

/// Least-connections state: a round-robin backend set plus per-backend in-flight counters.
pub struct LeastConnState {
    pub lb: Arc<LoadBalancer<RoundRobin>>,
    /// In-flight requests per backend. The counters are atomic so the guard can
    /// decrement on drop without taking the map lock a second time. Entries are
    /// kept for the lifetime of the pool (a reload builds fresh state).
    pub inflight: Arc<Mutex<HashMap<PingoraSocketAddr, Arc<AtomicUsize>>>>,
    /// Rotating scan start, so equal scores are spread across the backends
    /// instead of always landing on the lowest address.
    next_start: AtomicUsize,
}

/// Decrements the in-flight counter of its backend when the request finishes.
pub struct InflightGuard {
    counter: Arc<AtomicUsize>,
}

impl Drop for InflightGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Selected upstream: the peer to dial plus the optional in-flight guard to hold for the request.
pub struct SelectedPeer {
    pub peer: Box<HttpPeer>,
    pub raw_addr: String,
    pub guard: Option<InflightGuard>,
}

pub struct ManagedPool {
    pub name: String,
    pub strategy: LoadBalanceStrategy,
    pub servers_cfg: Arc<ArcSwap<Vec<UpstreamServerConfig>>>,
    pub lb: LbVariant,
    pub health_interval_secs: u64,
    pool_cfg: UpstreamPoolConfig,
    last_checked: Mutex<Option<std::time::Instant>>,
}

impl ManagedPool {
    fn build(name: String, cfg: &UpstreamPoolConfig) -> Self {
        let servers_cfg = Arc::new(ArcSwap::from_pointee(cfg.servers.clone()));
        let discovery = Box::new(ConfigDiscovery {
            servers: Arc::clone(&servers_cfg),
        });
        let backends = Backends::new(discovery);

        let hc: Option<Box<dyn pingora_load_balancing::health_check::HealthCheck + Send + Sync>> =
            if cfg.health_check.enabled {
                match cfg.health_check.kind {
                    HealthCheckKind::Tcp => {
                        let mut tcp = TcpHealthCheck::new();
                        tcp.consecutive_success = cfg.health_check.healthy_threshold.max(1);
                        tcp.consecutive_failure = cfg.health_check.unhealthy_threshold.max(1);
                        tcp.peer_template.options.connection_timeout =
                            Some(Duration::from_millis(cfg.health_check.timeout_ms.max(200)));
                        Some(tcp)
                    }
                    HealthCheckKind::Http => {
                        let first = cfg.servers.first();
                        let tls = first.is_some_and(|s| s.tls);
                        let host = first
                            .and_then(|s| s.sni.as_deref())
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_string)
                            .or_else(|| {
                                first.map(|s| derive_sni_from_addr(&s.addr)).filter(|h| !h.is_empty())
                            })
                            .unwrap_or_else(|| "localhost".to_string());
                        let mut http_hc = HttpHealthCheck::new(&host, tls);
                        if let Ok(req) = pingora_http::RequestHeader::build(
                            "GET",
                            cfg.health_check.path.as_bytes(),
                            None,
                        ) {
                            let mut req = req;
                            let _ = req.insert_header("Host", &host);
                            http_hc.req = req;
                        }
                        http_hc.consecutive_success = cfg.health_check.healthy_threshold.max(1);
                        http_hc.consecutive_failure = cfg.health_check.unhealthy_threshold.max(1);
                        http_hc.peer_template.options.connection_timeout =
                            Some(Duration::from_millis(cfg.health_check.timeout_ms.max(200)));
                        http_hc.peer_template.options.read_timeout =
                            Some(Duration::from_millis(cfg.health_check.timeout_ms.max(200)));
                        Some(Box::new(http_hc))
                    }
                }
            } else {
                None
            };

        let health_interval_secs = cfg.health_check.interval_secs.max(1);

        let lb = match cfg.strategy {
            LoadBalanceStrategy::RoundRobin | LoadBalanceStrategy::Weighted => {
                let mut inner = LoadBalancer::<RoundRobin>::from_backends(backends);
                inner.set_health_check_opt(hc);
                inner.update_frequency = Some(Duration::from_secs(health_interval_secs));
                inner.health_check_frequency = Some(Duration::from_secs(health_interval_secs));
                LbVariant::RoundRobin(Arc::new(inner))
            }
            LoadBalanceStrategy::Ketama => {
                let mut inner = LoadBalancer::<Consistent>::from_backends(backends);
                inner.set_health_check_opt(hc);
                inner.update_frequency = Some(Duration::from_secs(health_interval_secs));
                inner.health_check_frequency = Some(Duration::from_secs(health_interval_secs));
                LbVariant::Ketama(Arc::new(inner))
            }
            LoadBalanceStrategy::Random => {
                let mut inner = LoadBalancer::<Random>::from_backends(backends);
                inner.set_health_check_opt(hc);
                inner.update_frequency = Some(Duration::from_secs(health_interval_secs));
                inner.health_check_frequency = Some(Duration::from_secs(health_interval_secs));
                LbVariant::Random(Arc::new(inner))
            }
            LoadBalanceStrategy::LeastConn => {
                let mut inner = LoadBalancer::<RoundRobin>::from_backends(backends);
                inner.set_health_check_opt(hc);
                inner.update_frequency = Some(Duration::from_secs(health_interval_secs));
                inner.health_check_frequency = Some(Duration::from_secs(health_interval_secs));
                LbVariant::LeastConn(Arc::new(LeastConnState {
                    lb: Arc::new(inner),
                    inflight: Arc::new(Mutex::new(HashMap::new())),
                    next_start: AtomicUsize::new(0),
                }))
            }
        };

        Self {
            name,
            strategy: cfg.strategy,
            servers_cfg,
            lb,
            health_interval_secs,
            pool_cfg: cfg.clone(),
            last_checked: Mutex::new(None),
        }
    }

    fn is_due_for_check(&self, now: std::time::Instant) -> bool {
        let mut last = self
            .last_checked
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let due = match *last {
            None => true,
            Some(prev) => now.duration_since(prev) >= Duration::from_secs(self.health_interval_secs.max(1)),
        };
        if due {
            *last = Some(now);
        }
        due
    }

    pub async fn refresh_and_check(&self) {
        if let Ok(mut last) = self.last_checked.lock() {
            *last = Some(std::time::Instant::now());
        }
        match &self.lb {
            LbVariant::RoundRobin(lb) => {
                if let Err(e) = lb.update().await {
                    warn!(pool = %self.name, error = %e, "upstream discovery update failed");
                }
                lb.backends().run_health_check(true).await;
            }
            LbVariant::Ketama(lb) => {
                if let Err(e) = lb.update().await {
                    warn!(pool = %self.name, error = %e, "upstream discovery update failed");
                }
                lb.backends().run_health_check(true).await;
            }
            LbVariant::Fnv(lb) => {
                if let Err(e) = lb.update().await {
                    warn!(pool = %self.name, error = %e, "upstream discovery update failed");
                }
                lb.backends().run_health_check(true).await;
            }
            LbVariant::Random(lb) => {
                if let Err(e) = lb.update().await {
                    warn!(pool = %self.name, error = %e, "upstream discovery update failed");
                }
                lb.backends().run_health_check(true).await;
            }
            LbVariant::LeastConn(state) => {
                if let Err(e) = state.lb.update().await {
                    warn!(pool = %self.name, error = %e, "upstream discovery update failed");
                }
                state.lb.backends().run_health_check(true).await;
            }
        }
    }

    pub fn select_peer(&self, key: &[u8]) -> Option<SelectedPeer> {
        let (backend, guard): (Backend, Option<InflightGuard>) = match &self.lb {
            LbVariant::RoundRobin(lb) => (lb.select(key, 16)?, None),
            LbVariant::Ketama(lb) => (lb.select(key, 256)?, None),
            LbVariant::Fnv(lb) => (lb.select(key, 16)?, None),
            LbVariant::Random(lb) => (lb.select(key, 16)?, None),
            LbVariant::LeastConn(state) => {
                let (backend, guard) = select_least_conn(state)?;
                (backend, Some(guard))
            }
        };
        let meta = backend.ext.get::<ServerMeta>();
        let tls = meta.is_some_and(|m| m.tls);
        let raw_addr = meta
            .map(|m| m.raw_addr.clone())
            .unwrap_or_else(|| backend.addr.to_string());
        // Pingora disables TLS cert verification (SslVerifyMode::NONE) when SNI is empty.
        // Derive SNI from the configured hostname when tls is enabled and sni was omitted.
        let sni = meta
            .and_then(|m| m.sni.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| {
                if tls {
                    derive_sni_from_addr(&raw_addr)
                } else {
                    String::new()
                }
            });

        let mut peer = HttpPeer::new(&backend.addr, tls, sni);
        peer.options.connection_timeout = Some(Duration::from_secs(5));
        peer.options.total_connection_timeout = Some(Duration::from_secs(10));
        peer.options.read_timeout = Some(Duration::from_secs(60));
        peer.options.write_timeout = Some(Duration::from_secs(60));
        Some(SelectedPeer {
            peer: Box::new(peer),
            raw_addr,
            guard,
        })
    }

    pub fn status(&self) -> UpstreamPoolStatus {
        let servers = match &self.lb {
            LbVariant::RoundRobin(lb) => collect_statuses(lb.backends()),
            LbVariant::Ketama(lb) => collect_statuses(lb.backends()),
            LbVariant::Fnv(lb) => collect_statuses(lb.backends()),
            LbVariant::Random(lb) => collect_statuses(lb.backends()),
            LbVariant::LeastConn(state) => collect_statuses(state.lb.backends()),
        };
        UpstreamPoolStatus {
            name: self.name.clone(),
            strategy: format!("{:?}", self.strategy).to_lowercase(),
            servers,
        }
    }
}

fn derive_sni_from_addr(raw_addr: &str) -> String {
    let trimmed = raw_addr.trim();
    if trimmed.starts_with('[') {
        // IPv6 literal like [::1]:443 — no DNS SNI to derive.
        return String::new();
    }
    let host = match trimmed.rsplit_once(':') {
        Some((h, port)) if port.chars().all(|c| c.is_ascii_digit()) => h,
        _ => trimmed,
    };
    if host.is_empty() || host.parse::<std::net::IpAddr>().is_ok() {
        String::new()
    } else {
        host.to_string()
    }
}

trait SetHealthCheckExt {
    fn set_health_check_opt(
        &mut self,
        hc: Option<Box<dyn pingora_load_balancing::health_check::HealthCheck + Send + Sync>>,
    );
}

impl<S> SetHealthCheckExt for LoadBalancer<S>
where
    S: pingora_load_balancing::selection::BackendSelection + 'static,
    S::Iter: BackendIter,
{
    fn set_health_check_opt(
        &mut self,
        hc: Option<Box<dyn pingora_load_balancing::health_check::HealthCheck + Send + Sync>>,
    ) {
        if let Some(check) = hc {
            self.set_health_check(check);
        }
    }
}

fn collect_statuses(backends: &Backends) -> Vec<ServerHealthStatus> {
    let map = backends.get_backend();
    map.iter()
        .map(|b| {
            let meta = b.ext.get::<ServerMeta>();
            let healthy = backends.ready(b);
            ServerHealthStatus {
                addr: meta
                    .map(|m| m.raw_addr.clone())
                    .unwrap_or_else(|| b.addr.to_string()),
                resolved: b.addr.to_string(),
                weight: b.weight,
                tls: meta.is_some_and(|m| m.tls),
                healthy,
            }
        })
        .collect()
}

pub struct UpstreamRegistry {
    pools: ArcSwap<HashMap<String, Arc<ManagedPool>>>,
    metrics: Arc<XenonMetrics>,
}

impl UpstreamRegistry {
    pub fn new(
        initial: &BTreeMap<String, UpstreamPoolConfig>,
        metrics: Arc<XenonMetrics>,
    ) -> Arc<Self> {
        let mut map = HashMap::new();
        for (name, cfg) in initial {
            map.insert(name.clone(), Arc::new(ManagedPool::build(name.clone(), cfg)));
        }
        Arc::new(Self {
            pools: ArcSwap::from_pointee(map),
            metrics,
        })
    }

    pub fn reload(&self, new_cfg: &BTreeMap<String, UpstreamPoolConfig>) {
        let existing = self.pools.load();
        let mut map = HashMap::with_capacity(new_cfg.len());
        let mut reused = 0usize;
        for (name, cfg) in new_cfg {
            if let Some(prev) = existing.get(name) {
                if prev.pool_cfg == *cfg {
                    map.insert(name.clone(), Arc::clone(prev));
                    reused += 1;
                    continue;
                }
            }
            map.insert(name.clone(), Arc::new(ManagedPool::build(name.clone(), cfg)));
        }
        self.pools.store(Arc::new(map));
        info!(
            pools = new_cfg.len(),
            reused,
            rebuilt = new_cfg.len().saturating_sub(reused),
            "Reloaded upstream load-balancing pools"
        );
    }

    pub fn get(&self, name: &str) -> Option<Arc<ManagedPool>> {
        self.pools.load().get(name).cloned()
    }

    pub fn statuses(&self) -> Vec<UpstreamPoolStatus> {
        let mut out: Vec<UpstreamPoolStatus> = self
            .pools
            .load()
            .values()
            .map(|p| p.status())
            .collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        out
    }

    /// Background task that continuously updates DNS backends and runs active health checks
    /// respecting each pool's configured `health_check.interval_secs`.
    pub fn spawn_health_loop(self: &Arc<Self>) {
        let reg = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                let now = std::time::Instant::now();
                let pools: Vec<Arc<ManagedPool>> =
                    reg.pools.load().values().cloned().collect();
                for pool in pools {
                    if !pool.is_due_for_check(now) {
                        continue;
                    }
                    pool.refresh_and_check().await;
                    let st = pool.status();
                    for srv in &st.servers {
                        reg.metrics
                            .upstreams_healthy
                            .with_label_values(&[&st.name, &srv.addr])
                            .set(i64::from(srv.healthy));
                    }
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        });
    }

    pub async fn warmup_once(&self) {
        let pools: Vec<Arc<ManagedPool>> = self.pools.load().values().cloned().collect();
        for pool in pools {
            pool.refresh_and_check().await;
        }
        warn_if_empty(&self.pools.load());
    }
}

fn warn_if_empty(pools: &HashMap<String, Arc<ManagedPool>>) {
    for (name, pool) in pools {
        let st = pool.status();
        if st.servers.is_empty() {
            warn!(pool = %name, "Upstream pool currently has 0 resolved backends");
        }
    }
}

/// Returns the first candidate with the lowest weight-adjusted load ratio
/// (`active / weight`), compared with exact `u128` cross-multiplication.
///
/// Ties keep the earliest candidate, so the caller controls fairness by the
/// order in which it feeds the candidates.
fn pick_least<T, I>(candidates: I) -> Option<T>
where
    I: IntoIterator<Item = (T, usize, usize)>,
{
    let mut best: Option<(T, usize, usize)> = None;
    for (item, active, weight) in candidates {
        let weight = weight.max(1);
        let better = match &best {
            None => true,
            Some((_, best_active, best_weight)) => {
                (active as u128) * (*best_weight as u128) < (*best_active as u128) * (weight as u128)
            }
        };
        if better {
            best = Some((item, active, weight));
        }
    }
    best.map(|(item, _, _)| item)
}

/// Rotating scan start for a pool of `len` backends; wraps around.
fn rotation_start(tick: usize, len: usize) -> usize {
    if len == 0 { 0 } else { tick % len }
}

/// Picks the healthy backend with the lowest weight-adjusted in-flight count.
///
/// The scan starts at a rotating offset, so when several backends tie (e.g. all
/// idle) requests spread across them instead of always going to the lowest
/// address. A unique minimum is still chosen wherever the scan starts.
fn select_least_conn(state: &LeastConnState) -> Option<(Backend, InflightGuard)> {
    let backends = state.lb.backends();
    let known = backends.get_backend();
    let start = rotation_start(
        state.next_start.fetch_add(1, Ordering::Relaxed),
        known.len(),
    );
    let mut counts = state
        .inflight
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    // Reclaim idle entries left behind by DNS address churn.
    if counts.len() > known.len().saturating_add(16) {
        counts.retain(|addr, counter| {
            counter.load(Ordering::Relaxed) > 0 || known.iter().any(|b| &b.addr == addr)
        });
    }
    let candidates = known
        .iter()
        .skip(start)
        .chain(known.iter().take(start))
        .filter(|backend| backends.ready(backend))
        .map(|backend| {
            let active = counts
                .get(&backend.addr)
                .map_or(0, |counter| counter.load(Ordering::Relaxed));
            (backend, active, backend.weight)
        });
    let backend = pick_least(candidates)?;
    let counter = counts
        .entry(backend.addr.clone())
        .or_insert_with(|| Arc::new(AtomicUsize::new(0)));
    counter.fetch_add(1, Ordering::Relaxed);
    Some((
        backend.clone(),
        InflightGuard {
            counter: Arc::clone(counter),
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Candidate list rotated by one position per request, exactly as
    /// `select_least_conn` walks the backend set.
    fn rotated_pick(
        candidates: &[(&'static str, usize, usize)],
        tick: usize,
    ) -> Option<&'static str> {
        let start = rotation_start(tick, candidates.len());
        pick_least(
            candidates
                .iter()
                .cycle()
                .skip(start)
                .take(candidates.len())
                .copied(),
        )
    }

    #[test]
    fn rotation_start_cycles_and_wraps() {
        let starts: Vec<usize> = (0..5).map(|tick| rotation_start(tick, 3)).collect();
        assert_eq!(starts, vec![0, 1, 2, 0, 1]);
        assert_eq!(rotation_start(9, 0), 0);
    }

    #[test]
    fn ties_pick_first_candidate_then_rotate() {
        let candidates = [("a", 0usize, 1usize), ("b", 0, 1), ("c", 0, 1)];
        let picks: Vec<&str> = (0..4)
            .map(|tick| rotated_pick(&candidates, tick).unwrap())
            .collect();
        assert_eq!(picks, vec!["a", "b", "c", "a"]);
    }

    #[test]
    fn unique_minimum_wins_from_every_start() {
        let candidates = [
            ("loaded-a", 3usize, 1usize),
            ("best", 0, 1),
            ("loaded-b", 2, 1),
        ];
        for tick in 0..candidates.len() {
            assert_eq!(
                rotated_pick(&candidates, tick),
                Some("best"),
                "scan start {}",
                rotation_start(tick, candidates.len())
            );
        }
    }

    #[test]
    fn higher_weight_wins_at_equal_active() {
        // Same in-flight count: the heavier backend has the lower score.
        assert_eq!(
            pick_least([("light", 4usize, 1usize), ("heavy", 4, 4)]),
            Some("heavy")
        );
    }

    #[test]
    fn fewer_active_wins_at_equal_weight() {
        assert_eq!(
            pick_least([("busy", 2usize, 1usize), ("idle", 1, 1)]),
            Some("idle")
        );
    }

    #[test]
    fn fewer_active_wins_over_weight() {
        // 100 in-flight on a weight-50 backend scores 2048; a single in-flight
        // on a weight-1 backend scores 1024, so the idle backend still wins.
        assert_eq!(
            pick_least([
                ("busy-but-heavy", 100usize, 50usize),
                ("idle-but-light", 1, 1)
            ]),
            Some("idle-but-light")
        );
    }

    #[test]
    fn weight_can_outweigh_active_count() {
        // 100 in-flight on a weight-1000 backend scores 102, lower than one
        // in-flight on a weight-1 backend (1024).
        assert_eq!(
            pick_least([
                ("busy-but-heavy", 100usize, 1000usize),
                ("idle-but-light", 1, 1)
            ]),
            Some("busy-but-heavy")
        );
    }

    #[test]
    fn derives_sni_from_hostname_only() {
        assert_eq!(derive_sni_from_addr("api.example.com:443"), "api.example.com");
        assert_eq!(derive_sni_from_addr("api.example.com"), "api.example.com");
        assert_eq!(derive_sni_from_addr("10.0.0.1:443"), "");
        assert_eq!(derive_sni_from_addr("[::1]:443"), "");
    }

    #[test]
    fn exact_comparison_handles_weights_above_1024() {
        // active=0 must beat active=1 even when weight > 1024.
        assert_eq!(
            pick_least([("busy", 1usize, 5000usize), ("idle", 0, 5000)]),
            Some("idle")
        );
    }

    #[test]
    fn pick_least_returns_none_when_empty() {
        assert_eq!(
            pick_least(std::iter::empty::<((), usize, usize)>()),
            None::<()>
        );
    }

    #[test]
    fn inflight_guard_decrements_on_drop() {
        let counter = Arc::new(AtomicUsize::new(1));
        let guard = InflightGuard {
            counter: Arc::clone(&counter),
        };
        drop(guard);
        assert_eq!(counter.load(Ordering::Relaxed), 0);
    }
}
