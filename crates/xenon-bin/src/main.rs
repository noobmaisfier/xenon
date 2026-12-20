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
use xenon_telemetry::{ConditionalOtelExporter, EventBus, XenonMetrics};
use xenon_tls::{apply_tls_config, AcmeManager, DynamicTlsAcceptor};
use xenon_waf::WafEngine;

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
        tokio::spawn(async move {
            while let Ok(next_gen) = reload_rx.recv().await {
                let new_cfg = cfg_mgr_rel.get();
                if new_cfg.tls.post_quantum != last_post_quantum {
                    warn!("tls.post_quantum changed but only applies after a restart");
                    last_post_quantum = new_cfg.tls.post_quantum;
                }
                router_rel.store(Arc::new(Router::compile(&new_cfg.routes)));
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
                }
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
                        if let Err(e) = cfg_mgr_sig.reload_from_disk() {
                            error!(error = %e, "SIGHUP reload rejected");
                        }
                    }
                }
            });
        }

        // 5b. Periodically persist 24h/7d/30d timeseries history to disk
        let bus_save = Arc::clone(&self.event_bus);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(std::time::Duration::from_secs(60));
            ticker.tick().await;
            loop {
                ticker.tick().await;
                if let Err(e) = bus_save.save_snapshot() {
                    warn!(error = %e, "Failed to persist timeseries history snapshot");
                }
            }
        });

        // 6. Start Admin REST + Embedded React UI server
        let cfg = self.config_mgr.get();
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
        };

        tokio::select! {
            res = serve_admin(admin_addr, admin_state) => {
                if let Err(e) = res {
                    error!(error = %e, "Admin server exited with error");
                }
            }
            _ = shutdown.changed() => {
                info!("Shutting down Xenon control plane and OpenTelemetry exporter");
                if let Err(e) = self.event_bus.save_snapshot() {
                    warn!(error = %e, "Failed to persist timeseries history snapshot on shutdown");
                }
                self.otel.shutdown();
            }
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
    let history_path = cfg
        .tls
        .acme
        .storage_dir
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("/var/lib/xenon"))
        .join("timeseries-history.json");
    let event_bus = EventBus::with_persistence(history_path);
    let otel = ConditionalOtelExporter::new(cfg.telemetry.otel.clone(), Arc::clone(&metrics));

    let waf = WafEngine::new(cfg.waf.clone(), cfg.server.threads)?;
    let cache_storage = XenonCacheStorage::new(cfg.cache.clone());
    let bot = BotEngine::new(cfg.bot_detection.clone());
    let rate_limiter = RateLimiter::new(cfg.rate_limit.clone());

    let router = Arc::new(ArcSwap::from_pointee(Router::compile(&cfg.routes)));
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
        },
    );

    server.add_service(proxy_service);
    server.add_service(control_plane);
    info!("Starting Xenon reverse proxy & WAF");
    server.run_forever();
}
