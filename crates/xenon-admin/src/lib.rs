pub mod assets;
pub mod auth;
pub mod handlers;

use axum::{
    middleware,
    routing::{get, post, put},
    Router,
};
use std::sync::Arc;
use std::time::Instant;
use tracing::info;
use xenon_bot::BotEngine;
use xenon_cache::XenonCacheStorage;
use xenon_config::ConfigManager;
use xenon_proxy::UpstreamRegistry;
use xenon_store::XenonStore;
use xenon_telemetry::{EventBus, XenonMetrics};
use xenon_tls::DynamicTlsAcceptor;
use xenon_waf::WafEngine;

#[derive(Clone)]
pub struct AdminState {
    pub started_at: Instant,
    pub config_mgr: Arc<ConfigManager>,
    pub waf: Arc<WafEngine>,
    pub cache_storage: &'static XenonCacheStorage,
    pub bot: Arc<BotEngine>,
    pub upstreams: Arc<UpstreamRegistry>,
    pub tls_acceptor: Arc<DynamicTlsAcceptor>,
    pub metrics: Arc<XenonMetrics>,
    pub event_bus: Arc<EventBus>,
    pub store: Option<Arc<XenonStore>>,
}

pub fn build_admin_router(state: AdminState) -> Router {
    let protected_api = Router::new()
        .route("/api/auth/me", get(handlers::me))
        .route("/api/overview", get(handlers::overview))
        .route("/api/events/stream", get(handlers::events_stream))
        .route("/api/waf/status", get(handlers::get_waf_status))
        .route("/api/waf/rules", get(handlers::get_waf_rules))
        .route("/api/waf/events", get(handlers::get_waf_events))
        .route("/api/waf/config", put(handlers::update_waf_config))
        .route("/api/waf/validate", post(handlers::validate_waf_config))
        .route("/api/cache/stats", get(handlers::get_cache_stats))
        .route("/api/cache/purge", post(handlers::purge_cache))
        .route("/api/bot/stats", get(handlers::get_bot_stats))
        .route("/api/bot/events", get(handlers::get_bot_events))
        .route("/api/bot/config", put(handlers::update_bot_config))
        .route("/api/routes", get(handlers::get_routes))
        .route("/api/upstreams/health", get(handlers::get_upstreams_health))
        .route("/api/geoip/status", get(handlers::get_geoip_status))
        .route("/api/geoip/config", put(handlers::update_geoip_config))
        .route("/api/ip-acl/status", get(handlers::get_ip_acl_status))
        .route("/api/ip-acl/events", get(handlers::get_ip_acl_events))
        .route("/api/ip-acl/config", put(handlers::update_ip_acl_config))
        .route("/api/ip-acl/action", post(handlers::ip_acl_action))
        .route("/api/ip-acl/check", post(handlers::check_ip_acl))
        .route("/api/tls/status", get(handlers::get_tls_status))
        .route("/api/config", get(handlers::get_raw_config).put(handlers::put_raw_config))
        .route("/api/config/structured", put(handlers::put_structured_config))
        .route("/api/config/reload", post(handlers::reload_config))
        .route("/api/config/history", get(handlers::get_config_history))
        .route("/api/config/history/{id}", get(handlers::get_config_version))
        .route("/api/config/rollback/{id}", post(handlers::rollback_config))
        .route("/api/audit", get(handlers::get_audit_log))
        .route("/api/security/stats", get(handlers::get_security_stats))
        .route("/api/storage/status", get(handlers::get_storage_status))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth::require_auth,
        ));

    Router::new()
        .route("/healthz", get(handlers::healthz))
        .route("/metrics", get(handlers::metrics_handler))
        .route("/api/auth/login", post(handlers::login))
        .route("/api/auth/logout", post(handlers::logout))
        .merge(protected_api)
        .fallback(assets::serve_dashboard)
        .with_state(state)
}

pub async fn serve_admin(addr: String, state: AdminState) -> std::io::Result<()> {
    let app = build_admin_router(state);
    let listener = tokio::net::TcpListener::bind(&addr).await?;
    info!(admin_addr = %addr, "Xenon Admin API & embedded Dashboard listening");
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .await
}
