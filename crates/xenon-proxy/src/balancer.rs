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
use std::net::ToSocketAddrs;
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
            match srv.addr.to_socket_addrs() {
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
    pub inflight: Arc<Mutex<HashMap<String, usize>>>,
}

/// Decrements the in-flight counter of its backend when the request finishes.
pub struct InflightGuard {
    inflight: Arc<Mutex<HashMap<String, usize>>>,
    key: String,
}

impl Drop for InflightGuard {
    fn drop(&mut self) {
        if let Ok(mut map) = self.inflight.lock() {
            if let Some(count) = map.get_mut(&self.key) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    map.remove(&self.key);
                }
            }
        }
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
                        let host = cfg
                            .servers
                            .first()
                            .and_then(|s| s.sni.clone())
                            .unwrap_or_else(|| "localhost".to_string());
                        let tls = cfg.servers.first().is_some_and(|s| s.tls);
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
                }))
            }
        };

        Self {
            name,
            strategy: cfg.strategy,
            servers_cfg,
            lb,
            health_interval_secs,
        }
    }

    pub async fn refresh_and_check(&self) {
        match &self.lb {
            LbVariant::RoundRobin(lb) => {
                let _ = lb.update().await;
                lb.backends().run_health_check(true).await;
            }
            LbVariant::Ketama(lb) => {
                let _ = lb.update().await;
                lb.backends().run_health_check(true).await;
            }
            LbVariant::Fnv(lb) => {
                let _ = lb.update().await;
                lb.backends().run_health_check(true).await;
            }
            LbVariant::Random(lb) => {
                let _ = lb.update().await;
                lb.backends().run_health_check(true).await;
            }
            LbVariant::LeastConn(state) => {
                let _ = state.lb.update().await;
                state.lb.backends().run_health_check(true).await;
            }
        }
    }

    pub fn select_peer(&self, key: &[u8]) -> Option<SelectedPeer> {
        let (backend, guard): (Backend, Option<InflightGuard>) = match &self.lb {
            LbVariant::RoundRobin(lb) => (lb.select(key, 16)?, None),
            LbVariant::Ketama(lb) => (lb.select(key, 16)?, None),
            LbVariant::Fnv(lb) => (lb.select(key, 16)?, None),
            LbVariant::Random(lb) => (lb.select(key, 16)?, None),
            LbVariant::LeastConn(state) => {
                let (backend, guard) = select_least_conn(state)?;
                (backend, Some(guard))
            }
        };
        let meta = backend.ext.get::<ServerMeta>();
        let tls = meta.is_some_and(|m| m.tls);
        let sni = meta
            .and_then(|m| m.sni.clone())
            .unwrap_or_default();
        let raw_addr = meta
            .map(|m| m.raw_addr.clone())
            .unwrap_or_else(|| backend.addr.to_string());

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
        let mut map = HashMap::new();
        for (name, cfg) in new_cfg {
            map.insert(name.clone(), Arc::new(ManagedPool::build(name.clone(), cfg)));
        }
        self.pools.store(Arc::new(map));
        info!(pools = new_cfg.len(), "Reloaded upstream load-balancing pools");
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

    /// Background task that continuously updates DNS backends and runs active health checks.
    pub fn spawn_health_loop(self: &Arc<Self>) {
        let reg = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                let pools: Vec<Arc<ManagedPool>> =
                    reg.pools.load().values().cloned().collect();
                for pool in pools {
                    pool.refresh_and_check().await;
                    let st = pool.status();
                    for srv in &st.servers {
                        reg.metrics
                            .upstreams_healthy
                            .with_label_values(&[&st.name, &srv.addr])
                            .set(i64::from(srv.healthy));
                    }
                }
                tokio::time::sleep(Duration::from_secs(3)).await;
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

/// Picks the healthy backend with the lowest weight-adjusted in-flight count.
fn select_least_conn(state: &LeastConnState) -> Option<(Backend, InflightGuard)> {
    let backends = state.lb.backends();
    let known = backends.get_backend();
    let mut counts = state.inflight.lock().ok()?;
    let mut best: Option<(Backend, u64)> = None;
    for backend in known.iter() {
        if !backends.ready(backend) {
            continue;
        }
        let key = backend.addr.to_string();
        let active = counts.get(&key).copied().unwrap_or(0) as u64;
        // Weight-aware score: a heavier server may carry proportionally more connections.
        let score = active.saturating_mul(1024) / backend.weight.max(1) as u64;
        if best.as_ref().is_none_or(|(_, best_score)| score < *best_score) {
            best = Some((backend.clone(), score));
        }
    }
    let (backend, _) = best?;
    let key = backend.addr.to_string();
    *counts.entry(key.clone()).or_insert(0) += 1;
    Some((
        backend,
        InflightGuard {
            inflight: Arc::clone(&state.inflight),
            key,
        },
    ))
}
