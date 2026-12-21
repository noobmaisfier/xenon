#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use arc_swap::ArcSwap;
use async_trait::async_trait;
use clap::{Parser, Subcommand};
use pingora_core::listeners::tls::TlsSettings;
use pingora_core::listeners::TlsAccept;
use pingora_core::protocols::tls::TlsRef;
use pingora_core::server::{Server, ShutdownWatch};
use pingora_core::services::background::{background_service, BackgroundService};
use pingora_proxy::http_proxy_service;
use rand::RngCore;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;
use tracing::{error, info, warn};
use xenon_admin::{serve_admin, AdminState};
use xenon_bot::BotEngine;
use xenon_cache::XenonCacheStorage;
use xenon_config::{ConfigManager, PostQuantumMode, TlsMode};
use xenon_proxy::{GeoIpEngine, IpConnRateFilter, Router, UpstreamRegistry, XenonProxy};
use xenon_ratelimit::RateLimiter;
use xenon_store::{
    AuditEntry, SecurityEvent, TimeseriesRow, XenonStore, OVERVIEW_COUNTERS_KV_KEY,
};
use xenon_telemetry::{
    BotEventRecord, ConditionalOtelExporter, EventBus, EventPersistSink, IpAclEventRecord,
    OverviewCountersSnapshot, PurgeEventRecord, TimeseriesBucket, WafEventRecord, XenonMetrics,
};
use xenon_tls::{apply_tls_config, AcmeManager, DynamicTlsAcceptor};
use xenon_waf::WafEngine;

struct StoreEventSink {
    store: Arc<XenonStore>,
}

impl EventPersistSink for StoreEventSink {
    fn on_waf(&self, ev: &WafEventRecord) {
        let message = xenon_store::truncate_chars(&ev.message, 512);
        let extra = serde_json::json!({ "message": message }).to_string();
        self.store.record_security_event(SecurityEvent {
            id: 0,
            ts_ms: ev.timestamp.timestamp_millis(),
            kind: "waf".to_string(),
            request_id: ev.request_id.clone(),
            client_ip: ev.client_ip.clone(),
            method: ev.method.clone(),
            host: ev.host.clone(),
            uri: ev.uri.clone(),
            route_id: None,
            rule_or_reason: ev.rule_id.clone(),
            category: ev.category.clone(),
            mode: ev.mode.clone(),
            score: None,
            severity: Some(ev.severity.clone()),
            detail: ev.matched_data.clone(),
            extra_json: extra,
        });
    }

    fn on_bot(&self, ev: &BotEventRecord) {
        let fingerprint = xenon_store::truncate_chars(&ev.fingerprint, 256);
        let signals: Vec<String> = ev
            .signals
            .iter()
            .take(16)
            .map(|s| xenon_store::truncate_chars(s, 128))
            .collect();
        let extra = serde_json::json!({
            "fingerprint": fingerprint,
            "signals": signals,
        })
        .to_string();
        self.store.record_security_event(SecurityEvent {
            id: 0,
            ts_ms: ev.timestamp.timestamp_millis(),
            kind: "bot".to_string(),
            request_id: ev.request_id.clone(),
            client_ip: ev.client_ip.clone(),
            method: String::new(),
            host: String::new(),
            uri: ev.path.clone(),
            route_id: None,
            rule_or_reason: ev.action.clone(),
            category: "bot".to_string(),
            mode: ev.action.clone(),
            score: Some(ev.score),
            severity: None,
            detail: ev.user_agent.clone(),
            extra_json: extra,
        });
    }

    fn on_ip_acl(&self, ev: &IpAclEventRecord) {
        self.store.record_security_event(SecurityEvent {
            id: 0,
            ts_ms: ev.timestamp.timestamp_millis(),
            kind: "ip_acl".to_string(),
            request_id: ev.request_id.clone(),
            client_ip: ev.client_ip.clone(),
            method: ev.method.clone(),
            host: String::new(),
            uri: ev.uri.clone(),
            route_id: ev.route_id.clone(),
            rule_or_reason: ev.reason.clone(),
            category: ev.scope.clone(),
            mode: "blocked".to_string(),
            score: None,
            severity: None,
            detail: ev.matched_cidr.clone().unwrap_or_default(),
            extra_json: "{}".to_string(),
        });
    }

    fn on_purge(&self, ev: &PurgeEventRecord) {
        let details = serde_json::json!({
            "kind": ev.kind,
            "targets": ev.targets,
            "purged_entries": ev.purged_entries,
        })
        .to_string();
        self.store.record_audit(AuditEntry {
            id: 0,
            ts_ms: ev.timestamp.timestamp_millis(),
            actor: ev.actor.clone(),
            action: "cache.purge".to_string(),
            target: ev.targets.join(","),
            details_json: details,
        });
    }
}

fn persist_runtime_state(store: &XenonStore, event_bus: &EventBus, metrics: &XenonMetrics) {
    let (mins, hrs) = event_bus.export_timeseries_buckets();
    let mut rows = Vec::with_capacity(mins.len() + hrs.len());
    for (ts, b) in mins {
        rows.push(TimeseriesRow {
            resolution: "1m".to_string(),
            bucket_ts: ts,
            label: b.ts,
            requests: b.requests,
            errors: b.errors,
            cache_hits: b.cache_hits,
            waf_blocked: b.waf_blocked,
            waf_monitored: b.waf_monitored,
            bot_blocked: b.bot_blocked,
            bot_challenged: b.bot_challenged,
            ip_acl_blocked: b.ip_acl_blocked,
        });
    }
    for (ts, b) in hrs {
        rows.push(TimeseriesRow {
            resolution: "1h".to_string(),
            bucket_ts: ts,
            label: b.ts,
            requests: b.requests,
            errors: b.errors,
            cache_hits: b.cache_hits,
            waf_blocked: b.waf_blocked,
            waf_monitored: b.waf_monitored,
            bot_blocked: b.bot_blocked,
            bot_challenged: b.bot_challenged,
            ip_acl_blocked: b.ip_acl_blocked,
        });
    }
    store.save_timeseries(rows);
    store.flush_hourly_stats();
    if let Ok(json) = serde_json::to_string(&metrics.snapshot_overview_counters()) {
        store.save_kv(OVERVIEW_COUNTERS_KV_KEY, json);
    }
}

fn hydrate_from_store(store: &XenonStore, event_bus: &EventBus, metrics: &XenonMetrics) {
    use chrono::{DateTime, Utc};
    let now_secs = Utc::now().timestamp();
    let min_rows = store
        .load_timeseries("1m", now_secs.div_euclid(60) - 1440)
        .unwrap_or_default();
    let hour_rows = store
        .load_timeseries("1h", now_secs.div_euclid(3600) - 720)
        .unwrap_or_default();

    if !min_rows.is_empty() || !hour_rows.is_empty() {
        let to_pair = |r: TimeseriesRow| {
            (
                r.bucket_ts,
                TimeseriesBucket {
                    ts: r.label,
                    requests: r.requests,
                    errors: r.errors,
                    cache_hits: r.cache_hits,
                    waf_blocked: r.waf_blocked,
                    waf_monitored: r.waf_monitored,
                    bot_blocked: r.bot_blocked,
                    bot_challenged: r.bot_challenged,
                    ip_acl_blocked: r.ip_acl_blocked,
                },
            )
        };
        event_bus.hydrate_timeseries(
            min_rows.into_iter().map(to_pair).collect(),
            hour_rows.into_iter().map(to_pair).collect(),
        );
    }

    if let Ok(Some(raw)) = store.load_kv(OVERVIEW_COUNTERS_KV_KEY) {
        if let Ok(snap) = serde_json::from_str::<OverviewCountersSnapshot>(&raw) {
            metrics.restore_overview_counters(&snap);
        }
    }

    let to_dt = |ms: i64| DateTime::<Utc>::from_timestamp_millis(ms).unwrap_or_else(Utc::now);

    if let Ok(waf_rows) = store.query_security_events("waf", 2000, None, None) {
        let recs = waf_rows
            .into_iter()
            .map(|r| {
                let message = serde_json::from_str::<serde_json::Value>(&r.extra_json)
                    .ok()
                    .and_then(|v| v.get("message").and_then(|m| m.as_str()).map(str::to_string))
                    .unwrap_or_default();
                WafEventRecord {
                    timestamp: to_dt(r.ts_ms),
                    request_id: r.request_id,
                    client_ip: r.client_ip,
                    method: r.method,
                    host: r.host,
                    uri: r.uri,
                    rule_id: r.rule_or_reason,
                    category: r.category,
                    mode: r.mode,
                    severity: r.severity.unwrap_or_default(),
                    message,
                    matched_data: r.detail,
                }
            })
            .collect();
        event_bus.hydrate_waf(recs);
    }

    if let Ok(bot_rows) = store.query_security_events("bot", 2000, None, None) {
        let recs = bot_rows
            .into_iter()
            .map(|r| {
                let extra = serde_json::from_str::<serde_json::Value>(&r.extra_json).ok();
                let fingerprint = extra
                    .as_ref()
                    .and_then(|v| v.get("fingerprint").and_then(|f| f.as_str()))
                    .unwrap_or_default()
                    .to_string();
                let signals = extra
                    .as_ref()
                    .and_then(|v| v.get("signals").and_then(|s| s.as_array()))
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|x| x.as_str().map(str::to_string))
                            .collect()
                    })
                    .unwrap_or_default();
                BotEventRecord {
                    timestamp: to_dt(r.ts_ms),
                    request_id: r.request_id,
                    client_ip: r.client_ip,
                    user_agent: r.detail,
                    path: r.uri,
                    score: r.score.unwrap_or(0),
                    action: r.rule_or_reason,
                    fingerprint,
                    signals,
                }
            })
            .collect();
        event_bus.hydrate_bot(recs);
    }

    if let Ok(acl_rows) = store.query_security_events("ip_acl", 2000, None, None) {
        let recs = acl_rows
            .into_iter()
            .map(|r| IpAclEventRecord {
                timestamp: to_dt(r.ts_ms),
                request_id: r.request_id,
                client_ip: r.client_ip,
                scope: r.category,
                route_id: r.route_id,
                method: r.method,
                uri: r.uri,
                reason: r.rule_or_reason,
                matched_cidr: if r.detail.is_empty() {
                    None
                } else {
                    Some(r.detail)
                },
            })
            .collect();
        event_bus.hydrate_ip_acl(recs);
    }

    if let Ok(purge_rows) = store.list_audit_log(Some("cache.purge"), 256, None, None) {
        let recs = purge_rows
            .into_iter()
            .map(|r| {
                let d = serde_json::from_str::<serde_json::Value>(&r.details_json).ok();
                let kind = d
                    .as_ref()
                    .and_then(|v| v.get("kind").and_then(|k| k.as_str()))
                    .unwrap_or("all")
                    .to_string();
                let targets = d
                    .as_ref()
                    .and_then(|v| v.get("targets").and_then(|t| t.as_array()))
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|x| x.as_str().map(str::to_string))
                            .collect()
                    })
                    .unwrap_or_default();
                let purged_entries = d
                    .as_ref()
                    .and_then(|v| v.get("purged_entries").and_then(|p| p.as_u64()))
                    .unwrap_or(0) as usize;
                PurgeEventRecord {
                    timestamp: to_dt(r.ts_ms),
                    kind,
                    targets,
                    purged_entries,
                    actor: r.actor,
                }
            })
            .collect();
        event_bus.hydrate_purges(recs);
    }
}

#[derive(Parser)]
#[command(
    name = "xenon",
    version,
    about = "Xenon — High-performance Pingora Reverse Proxy & zentinel-modsec WAF"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Start the Xenon reverse proxy, WAF, cache, and admin dashboard
    Run {
        #[arg(short, long, default_value = "/etc/xenon/xenon.yaml")]
        config: PathBuf,
    },
    /// Validate a Xenon YAML configuration and compile OWASP CRS / ModSecurity rules
    Validate {
        #[arg(short, long, default_value = "/etc/xenon/xenon.yaml")]
        config: PathBuf,
    },
    /// Generate an Argon2id password hash for xenon.yaml admin.password_hash
    HashPassword {
        #[arg(short, long)]
        password: String,
    },
    /// Generate a random API key and its SHA-256 hash for xenon.yaml admin.api_keys
    GenApiKey,
}

struct ArcTlsAcceptor(Arc<DynamicTlsAcceptor>);

#[async_trait]
impl TlsAccept for ArcTlsAcceptor {
    async fn certificate_callback(&self, ssl: &mut TlsRef) -> () {
        self.0.certificate_callback(ssl).await
    }

    async fn handshake_complete_callback(
        &self,
        ssl: &TlsRef,
    ) -> Option<Arc<dyn std::any::Any + Send + Sync>> {
        self.0.handshake_complete_callback(ssl).await
    }
}

/// Restricts the downstream TLS key-exchange groups according to the
/// post-quantum policy. Only the hybrid group is offered in `require` mode.
fn apply_post_quantum(
    settings: &mut TlsSettings,
    mode: PostQuantumMode,
) -> anyhow::Result<()> {
    let groups = match mode {
        PostQuantumMode::Prefer => "X25519MLKEM768:X25519:P-256",
        PostQuantumMode::Require => "X25519MLKEM768",
        PostQuantumMode::Off => "X25519:P-256",
    };
    match settings.set_groups_list(groups) {
        Ok(()) => {
            info!(groups, mode = ?mode, "TLS key-exchange groups configured");
            Ok(())
        }
        Err(e) => match mode {
            PostQuantumMode::Require => anyhow::bail!(
                "post_quantum=require but X25519MLKEM768 is unavailable in this OpenSSL build: {e}"
            ),
            PostQuantumMode::Off => anyhow::bail!(
                "post_quantum=off but failed to restrict TLS groups to X25519:P-256: {e}"
            ),
            PostQuantumMode::Prefer => {
                // On OpenSSL < 3.5, the entire list is rejected if X25519MLKEM768 is unknown;
                // explicitly fall back to classical groups instead of arbitrary library defaults.
                warn!(
                    error = %e,
                    "X25519MLKEM768 unavailable in this OpenSSL build; falling back to X25519:P-256"
                );
                if let Err(fallback_err) = settings.set_groups_list("X25519:P-256") {
                    warn!(error = %fallback_err, "Failed to set fallback TLS groups, keeping OpenSSL defaults");
                }
                Ok(())
            }
        },
    }
}

struct ControlPlaneService {
    config_mgr: Arc<ConfigManager>,
    router: Arc<ArcSwap<Router>>,
    upstreams: Arc<UpstreamRegistry>,
    waf: Arc<WafEngine>,
    cache_storage: &'static XenonCacheStorage,
    bot: Arc<BotEngine>,
    rate_limiter: Arc<RateLimiter>,
    tls_acceptor: Arc<DynamicTlsAcceptor>,
    acme: Arc<AcmeManager>,
    geoip: Arc<GeoIpEngine>,
    metrics: Arc<XenonMetrics>,
    otel: Arc<ConditionalOtelExporter>,
    event_bus: Arc<EventBus>,
    store: Option<Arc<XenonStore>>,
}

#[async_trait]
impl BackgroundService for ControlPlaneService {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        // 1. Warm up upstream DNS & health checks immediately
        self.upstreams.warmup_once().await;
        self.upstreams.spawn_health_loop();

        // 2. Connect Redis backends (cache L2 + Pub/Sub + distributed rate limiter)
        self.cache_storage.init_redis().await;
        self.rate_limiter.init_redis().await;

        // 3. Start ACME renewal loop if configured
        self.acme.spawn_renewal_loop(self.config_mgr.arc_swap());

        // 3b. Publish certificate expiry (Unix timestamp) for alerting
        let tls_for_metrics = Arc::clone(&self.tls_acceptor);
        let metrics_for_certs = Arc::clone(&self.metrics);
        tokio::spawn(async move {
            use std::collections::HashSet;
            let mut active_labels: HashSet<(String, String)> = HashSet::new();
            loop {
                let mut current_labels: HashSet<(String, String)> = HashSet::new();
                for cert in tls_for_metrics.summary() {
                    if let Some(expiry) = cert
                        .expires_at
                        .as_deref()
                        .and_then(|value| chrono::DateTime::parse_from_rfc3339(value).ok())
                        .map(|dt| dt.timestamp())
                    {
                        let domains = cert.domains.join(",");
                        let key = (cert.source.clone(), domains.clone());
                        metrics_for_certs
                            .certificate_expiry_seconds
                            .with_label_values(&[&cert.source, &domains])
                            .set(expiry);
                        current_labels.insert(key);
                    }
                }
                // Remove only disappeared series instead of calling reset(),
                // so concurrent /metrics scrapes never observe an empty window.
                for (source, domains) in active_labels.difference(&current_labels) {
                    let _ = metrics_for_certs
                        .certificate_expiry_seconds
                        .remove_label_values(&[source, domains]);
                }
                active_labels = current_labels;
                tokio::time::sleep(std::time::Duration::from_secs(60)).await;
            }
        });

        // 4. Listen for config hot-reload events and propagate to all subsystems
        let mut reload_rx = self.config_mgr.subscribe();
        let cfg_mgr_rel = Arc::clone(&self.config_mgr);
        let router_rel = Arc::clone(&self.router);
        let upstreams_rel = Arc::clone(&self.upstreams);
        let waf_rel = Arc::clone(&self.waf);
        let cache_rel = self.cache_storage;
        let bot_rel = Arc::clone(&self.bot);
        let rl_rel = Arc::clone(&self.rate_limiter);
        let tls_rel = Arc::clone(&self.tls_acceptor);
        let geoip_rel = Arc::clone(&self.geoip);
        let otel_rel = Arc::clone(&self.otel);
        let mut last_post_quantum = cfg_mgr_rel.get().tls.post_quantum;
        let mut last_storage = cfg_mgr_rel.get().storage.clone();
        let mut last_admin_enabled = cfg_mgr_rel.get().admin.enabled;
        let mut last_http_addr = cfg_mgr_rel.get().server.http_addr.clone();
        let mut last_https_addr = cfg_mgr_rel.get().server.https_addr.clone();
        let mut last_admin_addr = cfg_mgr_rel.get().server.admin_addr.clone();
        let mut last_threads = cfg_mgr_rel.get().server.threads;
        let mut last_tls_mode = cfg_mgr_rel.get().tls.mode;
        tokio::spawn(async move {
            loop {
                let next_gen = match reload_rx.recv().await {
                    Ok(g) => g,
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                        warn!(
                            skipped,
                            "Config reload listener lagged; applying latest configuration"
                        );
                        cfg_mgr_rel.generation()
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                };
                let new_cfg = cfg_mgr_rel.get();
                if new_cfg.admin.enabled != last_admin_enabled {
                    warn!("admin.enabled changed but only applies after a restart");
                    last_admin_enabled = new_cfg.admin.enabled;
                }
                if new_cfg.storage != last_storage {
                    warn!("storage.* changed but only applies after a restart");
                    last_storage = new_cfg.storage.clone();
                }
                if new_cfg.tls.post_quantum != last_post_quantum {
                    warn!("tls.post_quantum changed but only applies after a restart");
                    last_post_quantum = new_cfg.tls.post_quantum;
                }
                router_rel.store(Arc::new(Router::compile_with_network(
                    &new_cfg.routes,
                    &new_cfg.server,
                )));
                if let Err(e) = waf_rel.reload(new_cfg.waf.clone()) {
                    error!(error = %e, "WAF reload failed after config swap");
                }
                upstreams_rel.reload(&new_cfg.upstreams);
                upstreams_rel.warmup_once().await;
                cache_rel.reconfigure(new_cfg.cache.clone());
                bot_rel.reconfigure(new_cfg.bot_detection.clone());
                rl_rel.reconfigure(new_cfg.rate_limit.clone());
                geoip_rel.reconfigure(new_cfg.geoip.clone());
                otel_rel.reconfigure(&new_cfg.telemetry.otel);
                if new_cfg.tls.mode != TlsMode::Acme {
                    if let Err(e) = apply_tls_config(&tls_rel, &new_cfg.tls) {
                        error!(error = %e, "TLS reload failed");
                    }
                } else {
                    warn!("tls.mode=acme updated; certificate reconciliation runs on the renewal loop or restart");
                }
                if new_cfg.server.http_addr != last_http_addr
                    || new_cfg.server.https_addr != last_https_addr
                    || new_cfg.server.admin_addr != last_admin_addr
                    || new_cfg.server.threads != last_threads
                {
                    warn!("Listener/thread settings changed in server.*; restart Xenon to apply");
                    last_http_addr = new_cfg.server.http_addr.clone();
                    last_https_addr = new_cfg.server.https_addr.clone();
                    last_admin_addr = new_cfg.server.admin_addr.clone();
                    last_threads = new_cfg.server.threads;
                }
                if last_tls_mode == TlsMode::Disabled && new_cfg.tls.mode != TlsMode::Disabled {
                    warn!("tls.mode changed from disabled; restart Xenon to bind HTTPS listener");
                }
                last_tls_mode = new_cfg.tls.mode;
                info!(generation = next_gen, "Propagated hot-reload across all Xenon subsystems");
            }
        });

        // 5. Handle SIGHUP for manual config reload
        #[cfg(unix)]
        {
            let cfg_mgr_sig = Arc::clone(&self.config_mgr);
            tokio::spawn(async move {
                if let Ok(mut sig) =
                    tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
                {
                    while sig.recv().await.is_some() {
                        info!("Received SIGHUP; reloading configuration from disk");
                        if let Err(e) = cfg_mgr_sig.reload_from_disk_with_meta(
                            "system",
                            "sighup",
                            None,
                        ) {
                            error!(error = %e, "SIGHUP reload rejected");
                        }
                    }
                }
            });
        }

        // 5b. Periodically persist timeseries history, hourly stats, and overview counters
        let bus_save = Arc::clone(&self.event_bus);
        let metrics_save = Arc::clone(&self.metrics);
        let store_save = self.store.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(std::time::Duration::from_secs(60));
            ticker.tick().await;
            loop {
                ticker.tick().await;
                if let Some(store) = &store_save {
                    persist_runtime_state(store, &bus_save, &metrics_save);
                } else if let Err(e) = bus_save.save_snapshot() {
                    warn!(error = %e, "Failed to persist timeseries history snapshot");
                }
            }
        });

        // 5c. Periodically purge expired SQLite rows and run incremental WAL checkpoint
        if let Some(store_purge) = self.store.clone() {
            let purge_secs = self.config_mgr.get().storage.purge_interval_secs.max(1);
            tokio::spawn(async move {
                let mut ticker = tokio::time::interval(std::time::Duration::from_secs(purge_secs));
                ticker.tick().await;
                loop {
                    ticker.tick().await;
                    store_purge.trigger_purge();
                }
            });
        }

        // 6. Start Admin REST + Embedded React UI server (only when enabled)
        let cfg = self.config_mgr.get();
        if cfg.bot_detection.enabled && cfg.bot_detection.hmac_secret.trim().is_empty() {
            warn!(
                "bot_detection.hmac_secret is empty; configure a random secret via env var so PoW cookies cannot be forged"
            );
        }
        if cfg.admin.enabled {
            if cfg.admin.password_hash.trim().is_empty() {
                warn!(
                    "admin.password_hash is empty; password login is disabled (use 'xenon hash-password' or API keys)"
                );
            }
            if !xenon_admin::auth::is_valid_jwt_secret(&cfg.admin.jwt_secret) {
                warn!(
                    "admin.jwt_secret is empty, too short (< 16 chars), or uses the public default; JWT session login is disabled"
                );
            }
            let admin_addr = cfg.server.admin_addr.clone();
            let admin_state = AdminState {
                started_at: Instant::now(),
                config_mgr: Arc::clone(&self.config_mgr),
                waf: Arc::clone(&self.waf),
                cache_storage: self.cache_storage,
                bot: Arc::clone(&self.bot),
                upstreams: Arc::clone(&self.upstreams),
                tls_acceptor: Arc::clone(&self.tls_acceptor),
                metrics: Arc::clone(&self.metrics),
                event_bus: Arc::clone(&self.event_bus),
                store: self.store.clone(),
            };

            let mut admin_handle = tokio::spawn(serve_admin(admin_addr, admin_state));
            let mut admin_done = false;
            loop {
                tokio::select! {
                    res = &mut admin_handle, if !admin_done => {
                        admin_done = true;
                        match res {
                            Ok(Err(e)) => error!(error = %e, "Admin server exited with error; continuing until shutdown"),
                            Err(e) => error!(error = %e, "Admin server task panicked; continuing until shutdown"),
                            Ok(Ok(())) => {}
                        }
                    }
                    _ = shutdown.changed() => {
                        info!("Shutting down Xenon control plane and OpenTelemetry exporter");
                        if let Some(store) = &self.store {
                            persist_runtime_state(store, &self.event_bus, &self.metrics);
                            if let Err(e) = store.flush_sync() {
                                warn!(error = %e, "Failed to flush SQLite operational store on shutdown");
                            }
                        } else if let Err(e) = self.event_bus.save_snapshot() {
                            warn!(error = %e, "Failed to persist timeseries history snapshot on shutdown");
                        }
                        self.otel.shutdown();
                        break;
                    }
                }
            }
        } else {
            info!("Admin API & Dashboard disabled (admin.enabled=false)");
            let _ = shutdown.changed().await;
            info!("Shutting down Xenon control plane and OpenTelemetry exporter");
            if let Some(store) = &self.store {
                persist_runtime_state(store, &self.event_bus, &self.metrics);
                if let Err(e) = store.flush_sync() {
                    warn!(error = %e, "Failed to flush SQLite operational store on shutdown");
                }
            } else if let Err(e) = self.event_bus.save_snapshot() {
                warn!(error = %e, "Failed to persist timeseries history snapshot on shutdown");
            }
            self.otel.shutdown();
        }
    }
}

fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info,pingora=warn")),
        )
        .init();

    let cli = Cli::parse();

    match cli.command {
        Commands::HashPassword { password } => {
            let hash = xenon_admin::auth::hash_password(&password)
                .map_err(|e| anyhow::anyhow!("hash failed: {e}"))?;
            println!("{hash}");
            return Ok(());
        }
        Commands::GenApiKey => {
            let mut raw = [0u8; 24];
            rand::rng().fill_bytes(&mut raw);
            let key = format!("xnn_{}", hex::encode(raw));
            let hash = xenon_admin::auth::sha256_hex(&key);
            println!("API_KEY={key}");
            println!("SHA256_HASH={hash}");
            return Ok(());
        }
        Commands::Validate { config } => {
            let cfg = xenon_config::load_from_file(&config)?;
            WafEngine::validate_config(&cfg.waf)?;
            println!(
                "Configuration OK: {} routes, {} upstream pools, WAF enabled={}",
                cfg.routes.len(),
                cfg.upstreams.len(),
                cfg.waf.enabled
            );
            return Ok(());
        }
        Commands::Run { config } => {
            run_server(config)?;
        }
    }

    Ok(())
}

fn run_server(config_path: PathBuf) -> anyhow::Result<()> {
    let config_mgr = ConfigManager::load(&config_path)?;
    let cfg = config_mgr.get();

    // Register WAF validator so hot-reload refuses invalid SecLang/YAML rules before applying
    config_mgr.register_validator(Arc::new(|candidate| {
        WafEngine::validate_config(&candidate.waf).map_err(|e| e.to_string())
    }));

    // Keep watcher handle alive for process lifetime
    let _watcher = config_mgr.spawn_file_watcher()?;

    let metrics = XenonMetrics::new();
    let history_path = cfg.storage.data_dir.join("timeseries-history.json");
    let event_bus = EventBus::with_persistence(history_path);

    let store = if cfg.storage.enabled {
        let drop_counter = metrics.store_dropped_total.clone();
        match XenonStore::open_with_drop_hook(
            cfg.storage.clone(),
            Some(Arc::new(move || drop_counter.inc())),
        ) {
            Ok(s) => {
                hydrate_from_store(&s, &event_bus, &metrics);
                event_bus.set_sink(Arc::new(StoreEventSink {
                    store: Arc::clone(&s),
                }));
                let hook_store = Arc::clone(&s);
                config_mgr.register_commit_hook(Arc::new(
                    move |generation, raw_yaml, actor, source, comment| {
                        hook_store.record_config_version(
                            generation, actor, source, raw_yaml, comment,
                        );
                    },
                ));
                s.record_config_version(
                    config_mgr.generation(),
                    "system",
                    "startup",
                    &config_mgr.raw_yaml(),
                    None,
                );
                Some(s)
            }
            Err(e) => {
                warn!(
                    error = %e,
                    data_dir = %cfg.storage.data_dir.display(),
                    "Failed to initialize SQLite operational store; continuing with in-memory/JSON fallback"
                );
                None
            }
        }
    } else {
        info!("SQLite operational store disabled by configuration");
        None
    };

    let otel = ConditionalOtelExporter::new(cfg.telemetry.otel.clone(), Arc::clone(&metrics));

    let waf = WafEngine::new(cfg.waf.clone(), cfg.server.threads)?;
    let cache_storage = XenonCacheStorage::new(cfg.cache.clone());
    let bot = BotEngine::new(cfg.bot_detection.clone());
    let rate_limiter = RateLimiter::new(cfg.rate_limit.clone());

    let router = Arc::new(ArcSwap::from_pointee(Router::compile_with_network(
        &cfg.routes,
        &cfg.server,
    )));
    let upstreams = UpstreamRegistry::new(&cfg.upstreams, Arc::clone(&metrics));

    let tls_acceptor = DynamicTlsAcceptor::new();
    apply_tls_config(&tls_acceptor, &cfg.tls).map_err(|e| anyhow::anyhow!(e))?;
    let acme = AcmeManager::new(Arc::clone(&tls_acceptor));
    let geoip = GeoIpEngine::new(cfg.geoip.clone());

    let mut server = Server::new(None)?;
    // Apply thread count from xenon.yaml
    if let Some(conf_mut) = Arc::get_mut(&mut server.configuration) {
        conf_mut.threads = cfg.server.threads;
        conf_mut.grace_period_seconds = Some(cfg.server.graceful_shutdown_secs);
    }
    server.bootstrap();

    let proxy_app = XenonProxy {
        config_mgr: Arc::clone(&config_mgr),
        router: Arc::clone(&router),
        upstreams: Arc::clone(&upstreams),
        waf: Arc::clone(&waf),
        cache_storage,
        bot: Arc::clone(&bot),
        rate_limiter: Arc::clone(&rate_limiter),
        acme: Arc::clone(&acme),
        geoip: Arc::clone(&geoip),
        metrics: Arc::clone(&metrics),
        otel: Arc::clone(&otel),
        event_bus: Arc::clone(&event_bus),
        access_log: xenon_proxy::AccessLog::new(),
    };

    let mut proxy_service = http_proxy_service(&server.configuration, proxy_app);
    proxy_service.set_connection_filter(Arc::new(IpConnRateFilter::new(Arc::clone(&config_mgr))));
    proxy_service.add_tcp(&cfg.server.http_addr);
    info!(http_addr = %cfg.server.http_addr, "HTTP proxy listener configured");

    if cfg.tls.mode != TlsMode::Disabled {
        if let Some(https_addr) = &cfg.server.https_addr {
            let mut tls_settings =
                TlsSettings::with_callbacks(Box::new(ArcTlsAcceptor(Arc::clone(&tls_acceptor))))?;
            tls_settings.enable_h2();
            apply_post_quantum(&mut tls_settings, cfg.tls.post_quantum)?;
            proxy_service.add_tls_with_settings(https_addr, None, tls_settings);
            info!(https_addr = %https_addr, mode = ?cfg.tls.mode, "HTTPS/TLS listener configured");
        }
    }

    let control_plane = background_service(
        "xenon-control-plane",
        ControlPlaneService {
            config_mgr,
            router,
            upstreams,
            waf,
            cache_storage,
            bot,
            rate_limiter,
            tls_acceptor,
            acme,
            geoip,
            metrics,
            otel,
            event_bus,
            store,
        },
    );

    server.add_service(proxy_service);
    server.add_service(control_plane);
    info!("Starting Xenon reverse proxy & WAF");
    server.run_forever();
}
