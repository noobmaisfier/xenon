use crate::auth::{issue_jwt, verify_password, AuthPrincipal, SESSION_COOKIE};
use crate::AdminState;
use axum::{
    extract::{Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{
        sse::{Event, KeepAlive, Sse},
        IntoResponse, Response,
    },
    Extension, Json,
};
use chrono::{DateTime, Utc};
use futures::stream::Stream;
use serde::{Deserialize, Serialize};
use std::convert::Infallible;
use std::time::Duration;
use xenon_cache::PurgeKind;
use xenon_config::{BotDetectionConfig, GeoIpConfig, WafConfig, XenonConfig};
use xenon_telemetry::PurgeEventRecord;
use xenon_waf::WafEngine;

#[derive(Deserialize)]
pub struct LoginRequest {
    pub username: String,
    pub password: String,
}

#[derive(Deserialize)]
pub struct PurgeRequest {
    pub kind: PurgeKind,
    #[serde(default)]
    pub targets: Vec<String>,
}

#[derive(Deserialize)]
pub struct RawYamlPayload {
    pub yaml: String,
}

#[derive(Deserialize)]
pub struct EventsQuery {
    pub limit: Option<usize>,
    pub since: Option<DateTime<Utc>>,
    pub until: Option<DateTime<Utc>>,
}

#[derive(Deserialize)]
pub struct OverviewQuery {
    pub window: Option<String>,
    pub limit: Option<usize>,
    pub since: Option<DateTime<Utc>>,
    pub until: Option<DateTime<Utc>>,
}

#[derive(Serialize)]
pub struct OverviewResponse {
    pub uptime_secs: u64,
    pub config_generation: u64,
    pub total_requests: u64,
    pub total_errors: u64,
    pub waf_blocked: u64,
    pub waf_monitored: u64,
    pub bot_blocked: u64,
    pub bot_challenged: u64,
    pub cache: xenon_cache::CacheStatsSnapshot,
    pub otel_sampled: u64,
    pub otel_dropped: u64,
    pub otel_enabled: bool,
    pub healthy_sample_rate: f64,
    pub slow_request_threshold_ms: u64,
    pub timeseries: Vec<xenon_telemetry::TimeseriesBucket>,
    pub recent_requests: Vec<xenon_telemetry::RequestSummaryEvent>,
}

pub async fn healthz() -> impl IntoResponse {
    Json(serde_json::json!({ "status": "ok", "service": "xenon" }))
}

pub async fn metrics_handler(State(state): State<AdminState>) -> Response {
    let body = state.metrics.render_prometheus();
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        body,
    )
        .into_response()
}

pub async fn login(
    State(state): State<AdminState>,
    Json(req): Json<LoginRequest>,
) -> Response {
    let cfg = state.config_mgr.get();
    let admin = &cfg.admin;

    let valid_user = req.username == admin.username;
    let valid_pass = if admin.password_hash.is_empty() {
        req.password == "xenon-admin"
    } else {
        verify_password(&req.password, &admin.password_hash)
    };

    if !valid_user || !valid_pass {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "Invalid credentials" })),
        )
            .into_response();
    }

    match issue_jwt(admin, &req.username) {
        Ok(token) => {
            let mut headers = HeaderMap::new();
            let cookie = format!(
                "{SESSION_COOKIE}={token}; Path=/; Max-Age={}; HttpOnly; SameSite=Strict",
                admin.session_ttl_secs
            );
            headers.insert(header::SET_COOKIE, cookie.parse().unwrap());
            (
                StatusCode::OK,
                headers,
                Json(serde_json::json!({
                    "authenticated": true,
                    "username": req.username,
                })),
            )
                .into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e })),
        )
            .into_response(),
    }
}

pub async fn logout() -> Response {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::SET_COOKIE,
        format!("{SESSION_COOKIE}=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict")
            .parse()
            .unwrap(),
    );
    (
        StatusCode::OK,
        headers,
        Json(serde_json::json!({ "ok": true })),
    )
        .into_response()
}

pub async fn me(Extension(principal): Extension<AuthPrincipal>) -> impl IntoResponse {
    Json(principal)
}

pub async fn overview(
    State(state): State<AdminState>,
    Query(q): Query<OverviewQuery>,
) -> impl IntoResponse {
    use std::sync::atomic::Ordering;
    let cfg = state.config_mgr.get();
    let m = &state.metrics;
    let window = q.window.as_deref().unwrap_or("live");
    let limit = q.limit.unwrap_or(200).min(1000);
    Json(OverviewResponse {
        uptime_secs: state.started_at.elapsed().as_secs(),
        config_generation: state.config_mgr.generation(),
        total_requests: m.total_requests_atomic.load(Ordering::Relaxed),
        total_errors: m.total_errors_atomic.load(Ordering::Relaxed),
        waf_blocked: m.waf_blocked_atomic.load(Ordering::Relaxed),
        waf_monitored: m.waf_monitored_atomic.load(Ordering::Relaxed),
        bot_blocked: m.bot_blocked_atomic.load(Ordering::Relaxed),
        bot_challenged: m.bot_challenged_atomic.load(Ordering::Relaxed),
        cache: state.cache_storage.stats_snapshot(),
        otel_sampled: m.otel_sampled_atomic.load(Ordering::Relaxed),
        otel_dropped: m.otel_dropped_atomic.load(Ordering::Relaxed),
        otel_enabled: cfg.telemetry.otel.enabled,
        healthy_sample_rate: cfg.telemetry.otel.conditional_sampling.healthy_sample_rate,
        slow_request_threshold_ms: cfg.telemetry.otel.conditional_sampling.slow_request_threshold_ms,
        timeseries: state.event_bus.timeseries_window(window),
        recent_requests: state
            .event_bus
            .recent_requests_filtered(limit, q.since, q.until),
    })
}

pub async fn events_stream(
    State(state): State<AdminState>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let rx = state.event_bus.subscribe();
    let stream = futures::stream::unfold(rx, |mut rx| async move {
        loop {
            match rx.recv().await {
                Ok(ev) => {
                    if let Ok(json) = serde_json::to_string(&ev) {
                        return Some((Ok(Event::default().data(json)), rx));
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(tokio::sync::broadcast::error::RecvError::Closed) => return None,
            }
        }
    });
    Sse::new(stream).keep_alive(KeepAlive::new().interval(Duration::from_secs(10)))
}

pub async fn get_waf_status(State(state): State<AdminState>) -> impl IntoResponse {
    let cfg = state.config_mgr.get();
    Json(serde_json::json!({
        "config": cfg.waf,
        "recent_events_count": state.event_bus.recent_waf(200).len(),
        "summary": state.metrics.waf_summary(),
    }))
}

pub async fn get_waf_rules(State(state): State<AdminState>) -> impl IntoResponse {
    let cfg = state.config_mgr.get();
    let rules = xenon_waf::build_crs_catalog(&cfg.waf);
    Json(serde_json::json!({
        "rules": rules,
    }))
}

pub async fn get_waf_events(
    State(state): State<AdminState>,
    Query(q): Query<EventsQuery>,
) -> impl IntoResponse {
    let limit = q.limit.unwrap_or(300).min(1000);
    Json(
        state
            .event_bus
            .recent_waf_filtered(limit, q.since, q.until),
    )
}

pub async fn update_waf_config(
    State(state): State<AdminState>,
    Extension(principal): Extension<AuthPrincipal>,
    Json(new_waf): Json<WafConfig>,
) -> Response {
    if !principal.has_scope("config:write") {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "Missing scope config:write" })),
        )
            .into_response();
    }
    let mut cfg = (*state.config_mgr.get()).clone();
    cfg.waf = new_waf;
    match state.config_mgr.update_config(cfg) {
        Ok(next_gen) => Json(serde_json::json!({ "ok": true, "generation": next_gen })).into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

pub async fn validate_waf_config(Json(candidate): Json<WafConfig>) -> Response {
    match WafEngine::validate_config(&candidate) {
        Ok(()) => Json(serde_json::json!({ "valid": true })).into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "valid": false, "error": e.to_string() })),
        )
            .into_response(),
    }
}

pub async fn get_cache_stats(
    State(state): State<AdminState>,
    Query(q): Query<EventsQuery>,
) -> impl IntoResponse {
    let limit = q.limit.unwrap_or(100).min(256);
    Json(serde_json::json!({
        "stats": state.cache_storage.stats_snapshot(),
        "recent_purges": state.event_bus.recent_purges_filtered(limit, q.since, q.until),
    }))
}

pub async fn purge_cache(
    State(state): State<AdminState>,
    Extension(principal): Extension<AuthPrincipal>,
    Json(req): Json<PurgeRequest>,
) -> Response {
    if !principal.has_scope("cache:purge") {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "Missing scope cache:purge" })),
        )
            .into_response();
    }
    let count = state
        .cache_storage
        .execute_purge(req.kind, &req.targets)
        .await;

    state.event_bus.push_purge(PurgeEventRecord {
        timestamp: Utc::now(),
        kind: format!("{:?}", req.kind).to_lowercase(),
        targets: req.targets.clone(),
        purged_entries: count,
        actor: principal.subject,
    });

    Json(serde_json::json!({
        "ok": true,
        "purged_entries": count,
        "targets": req.targets,
    }))
    .into_response()
}

pub async fn get_bot_stats(State(state): State<AdminState>) -> impl IntoResponse {
    use std::sync::atomic::Ordering;
    let cfg = state.bot.config();
    Json(serde_json::json!({
        "config": *cfg,
        "blocked": state.metrics.bot_blocked_atomic.load(Ordering::Relaxed),
        "challenged": state.metrics.bot_challenged_atomic.load(Ordering::Relaxed),
        "summary": state.metrics.bot_summary(),
    }))
}

pub async fn get_bot_events(
    State(state): State<AdminState>,
    Query(q): Query<EventsQuery>,
) -> impl IntoResponse {
    let limit = q.limit.unwrap_or(300).min(1000);
    Json(
        state
            .event_bus
            .recent_bot_filtered(limit, q.since, q.until),
    )
}

pub async fn update_bot_config(
    State(state): State<AdminState>,
    Extension(principal): Extension<AuthPrincipal>,
    Json(new_bot): Json<BotDetectionConfig>,
) -> Response {
    if !principal.has_scope("config:write") {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "Missing scope config:write" })),
        )
            .into_response();
    }
    let mut cfg = (*state.config_mgr.get()).clone();
    cfg.bot_detection = new_bot;
    match state.config_mgr.update_config(cfg) {
        Ok(next_gen) => Json(serde_json::json!({ "ok": true, "generation": next_gen })).into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

pub async fn get_routes(State(state): State<AdminState>) -> impl IntoResponse {
    let cfg = state.config_mgr.get();
    Json(serde_json::json!({
        "routes": cfg.routes,
        "rate_limit": cfg.rate_limit,
        "traffic": state.metrics.traffic_summary(),
    }))
}

pub async fn get_geoip_status(State(state): State<AdminState>) -> impl IntoResponse {
    let cfg = state.config_mgr.get();
    let mmdb_loaded = cfg
        .geoip
        .db_path
        .as_ref()
        .map(|p| p.exists())
        .unwrap_or(false);
    Json(serde_json::json!({
        "config": cfg.geoip,
        "mmdb_exists": mmdb_loaded,
        "summary": state.metrics.geoip_summary(),
    }))
}

pub async fn update_geoip_config(
    State(state): State<AdminState>,
    Extension(principal): Extension<AuthPrincipal>,
    Json(new_geoip): Json<GeoIpConfig>,
) -> Response {
    if !principal.has_scope("config:write") {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "Missing scope config:write" })),
        )
            .into_response();
    }
    let mut cfg = (*state.config_mgr.get()).clone();
    cfg.geoip = new_geoip;
    match state.config_mgr.update_config(cfg) {
        Ok(next_gen) => Json(serde_json::json!({ "ok": true, "generation": next_gen })).into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

pub async fn get_upstreams_health(State(state): State<AdminState>) -> impl IntoResponse {
    Json(state.upstreams.statuses())
}

pub async fn get_tls_status(State(state): State<AdminState>) -> impl IntoResponse {
    let cfg = state.config_mgr.get();
    Json(serde_json::json!({
        "mode": cfg.tls.mode,
        "acme_domains": cfg.tls.acme.domains,
        "acme_challenge": cfg.tls.acme.challenge,
        "certificates": state.tls_acceptor.summary(),
    }))
}

pub async fn get_raw_config(State(state): State<AdminState>) -> Response {
    let path = state.config_mgr.path();
    let yaml = state.config_mgr.raw_yaml();
    Json(serde_json::json!({
        "path": path.display().to_string(),
        "generation": state.config_mgr.generation(),
        "yaml": yaml,
        "parsed": *state.config_mgr.get(),
    }))
    .into_response()
}

pub async fn put_raw_config(
    State(state): State<AdminState>,
    Extension(principal): Extension<AuthPrincipal>,
    Json(payload): Json<RawYamlPayload>,
) -> Response {
    if !principal.has_scope("config:write") {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "Missing scope config:write" })),
        )
            .into_response();
    }
    match state.config_mgr.update_from_raw_yaml(&payload.yaml) {
        Ok(next_gen) => Json(serde_json::json!({ "ok": true, "generation": next_gen })).into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

pub async fn put_structured_config(
    State(state): State<AdminState>,
    Extension(principal): Extension<AuthPrincipal>,
    Json(cfg): Json<XenonConfig>,
) -> Response {
    if !principal.has_scope("config:write") {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "Missing scope config:write" })),
        )
            .into_response();
    }
    match state.config_mgr.update_config(cfg) {
        Ok(next_gen) => Json(serde_json::json!({ "ok": true, "generation": next_gen })).into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

pub async fn reload_config(
    State(state): State<AdminState>,
    Extension(principal): Extension<AuthPrincipal>,
) -> Response {
    if !principal.has_scope("config:write") {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "Missing scope config:write" })),
        )
            .into_response();
    }
    match state.config_mgr.reload_from_disk() {
        Ok(next_gen) => Json(serde_json::json!({ "ok": true, "generation": next_gen })).into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}
