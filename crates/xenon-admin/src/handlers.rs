use crate::auth::{issue_jwt, verify_password, AuthPrincipal, SESSION_COOKIE};
use crate::AdminState;
use axum::{
    extract::{Path as AxumPath, Query, State},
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
use std::collections::BTreeMap;
use std::convert::Infallible;
use std::net::IpAddr;
use std::time::Duration;
use xenon_cache::PurgeKind;
use xenon_config::{
    evaluate_ip_access, normalize_ip_or_cidr, BotDetectionConfig, GeoIpConfig, WafConfig,
    XenonConfig,
};
use xenon_store::{contains_redacted_secret, AuditEntry};
use xenon_telemetry::PurgeEventRecord;
use xenon_waf::WafEngine;

fn record_audit_action(
    state: &AdminState,
    generation: u64,
    actor: &str,
    source: &str,
    action: &str,
    target: &str,
    comment: Option<String>,
) {
    if let Some(store) = &state.store {
        let details = serde_json::json!({
            "generation": generation,
            "source": source,
            "comment": comment,
        });
        store.record_audit(AuditEntry {
            id: 0,
            ts_ms: Utc::now().timestamp_millis(),
            actor: actor.to_string(),
            action: action.to_string(),
            target: target.to_string(),
            details_json: details.to_string(),
        });
    }
}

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
    match state
        .config_mgr
        .update_config_with_meta(cfg, &principal.subject, "api", None)
    {
        Ok(next_gen) => {
            record_audit_action(
                &state,
                next_gen,
                &principal.subject,
                "api",
                "config.update_waf",
                "waf",
                None,
            );
            Json(serde_json::json!({ "ok": true, "generation": next_gen })).into_response()
        }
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
    match state
        .config_mgr
        .update_config_with_meta(cfg, &principal.subject, "api", None)
    {
        Ok(next_gen) => {
            record_audit_action(
                &state,
                next_gen,
                &principal.subject,
                "api",
                "config.update_bot",
                "bot_detection",
                None,
            );
            Json(serde_json::json!({ "ok": true, "generation": next_gen })).into_response()
        }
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
    match state
        .config_mgr
        .update_config_with_meta(cfg, &principal.subject, "api", None)
    {
        Ok(next_gen) => {
            record_audit_action(
                &state,
                next_gen,
                &principal.subject,
                "api",
                "config.update_geoip",
                "geoip",
                None,
            );
            Json(serde_json::json!({ "ok": true, "generation": next_gen })).into_response()
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
pub struct RouteIpAclPatch {
    pub id: String,
    #[serde(default)]
    pub ip_allow: Vec<String>,
    #[serde(default)]
    pub ip_deny: Vec<String>,
}

#[derive(Deserialize)]
pub struct IpAclUpdatePayload {
    #[serde(default)]
    pub ip_allow: Vec<String>,
    #[serde(default)]
    pub ip_deny: Vec<String>,
    #[serde(default)]
    pub trusted_proxies: Vec<String>,
    #[serde(default)]
    pub routes: Option<Vec<RouteIpAclPatch>>,
}

#[derive(Deserialize)]
pub struct IpAclActionPayload {
    pub target: String,
    pub action: String, // "deny_global" | "unblock_global" | "allow_global"
}

#[derive(Deserialize)]
pub struct IpAclCheckPayload {
    pub ip: String,
    pub route_id: Option<String>,
}

pub async fn get_ip_acl_status(State(state): State<AdminState>) -> impl IntoResponse {
    use std::sync::atomic::Ordering;
    let cfg = state.config_mgr.get();
    let global_blocked = state
        .metrics
        .ip_acl_blocked_global_atomic
        .load(Ordering::Relaxed);
    let route_blocked = state
        .metrics
        .ip_acl_blocked_route_atomic
        .load(Ordering::Relaxed);

    let events = state.event_bus.recent_ip_acl_filtered(1000, None, None);
    let mut ip_counts: BTreeMap<String, u64> = BTreeMap::new();
    let mut reason_counts: BTreeMap<String, u64> = BTreeMap::new();
    for ev in &events {
        *ip_counts.entry(ev.client_ip.clone()).or_insert(0) += 1;
        *reason_counts.entry(ev.reason.clone()).or_insert(0) += 1;
    }
    let mut top_ips: Vec<serde_json::Value> = ip_counts
        .into_iter()
        .map(|(ip, count)| serde_json::json!({ "ip": ip, "count": count }))
        .collect();
    top_ips.sort_by(|a, b| {
        b["count"]
            .as_u64()
            .unwrap_or(0)
            .cmp(&a["count"].as_u64().unwrap_or(0))
    });
    top_ips.truncate(10);

    let routes: Vec<serde_json::Value> = cfg
        .routes
        .iter()
        .map(|r| {
            let path = r
                .path_exact
                .as_deref()
                .or(r.path_prefix.as_deref())
                .or(r.path_regex.as_deref())
                .unwrap_or("/");
            serde_json::json!({
                "id": r.id,
                "hosts": r.hosts,
                "path": path,
                "ip_allow": r.ip_allow,
                "ip_deny": r.ip_deny,
            })
        })
        .collect();

    Json(serde_json::json!({
        "ip_allow": cfg.server.ip_allow,
        "ip_deny": cfg.server.ip_deny,
        "trusted_proxies": cfg.server.trusted_proxies,
        "routes": routes,
        "summary": {
            "total_blocked": global_blocked + route_blocked,
            "global_blocked": global_blocked,
            "route_blocked": route_blocked,
            "top_ips": top_ips,
            "by_reason": reason_counts,
        }
    }))
}

pub async fn get_ip_acl_events(
    State(state): State<AdminState>,
    Query(q): Query<EventsQuery>,
) -> impl IntoResponse {
    let limit = q.limit.unwrap_or(300).min(1000);
    Json(
        state
            .event_bus
            .recent_ip_acl_filtered(limit, q.since, q.until),
    )
}

pub async fn update_ip_acl_config(
    State(state): State<AdminState>,
    Extension(principal): Extension<AuthPrincipal>,
    Json(payload): Json<IpAclUpdatePayload>,
) -> Response {
    if !principal.has_scope("config:write") {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "Missing scope config:write" })),
        )
            .into_response();
    }
    let mut cfg = (*state.config_mgr.get()).clone();
    cfg.server.ip_allow = payload.ip_allow;
    cfg.server.ip_deny = payload.ip_deny;
    cfg.server.trusted_proxies = payload.trusted_proxies;

    if let Some(patches) = payload.routes {
        for p in patches {
            if let Some(route) = cfg.routes.iter_mut().find(|r| r.id == p.id) {
                route.ip_allow = p.ip_allow;
                route.ip_deny = p.ip_deny;
            }
        }
    }

    match state
        .config_mgr
        .update_config_with_meta(cfg, &principal.subject, "api", None)
    {
        Ok(next_gen) => {
            record_audit_action(
                &state,
                next_gen,
                &principal.subject,
                "api",
                "config.update_ip_acl",
                "ip_acl",
                None,
            );
            Json(serde_json::json!({ "ok": true, "generation": next_gen })).into_response()
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

pub async fn ip_acl_action(
    State(state): State<AdminState>,
    Extension(principal): Extension<AuthPrincipal>,
    Json(payload): Json<IpAclActionPayload>,
) -> Response {
    if !principal.has_scope("config:write") {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "Missing scope config:write" })),
        )
            .into_response();
    }
    let cidr = match normalize_ip_or_cidr(&payload.target) {
        Ok(c) => c,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": e.to_string() })),
            )
                .into_response()
        }
    };
    let raw = payload.target.trim().to_string();
    let mut cfg = (*state.config_mgr.get()).clone();

    match payload.action.as_str() {
        "deny_global" => {
            cfg.server.ip_allow.retain(|x| x != &cidr && x != &raw);
            if !cfg.server.ip_deny.iter().any(|x| x == &cidr || x == &raw) {
                cfg.server.ip_deny.push(cidr.clone());
            }
        }
        "unblock_global" => {
            cfg.server.ip_deny.retain(|x| x != &cidr && x != &raw);
        }
        "allow_global" => {
            cfg.server.ip_deny.retain(|x| x != &cidr && x != &raw);
            if !cfg.server.ip_allow.iter().any(|x| x == &cidr || x == &raw) {
                cfg.server.ip_allow.push(cidr.clone());
            }
        }
        other => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": format!("Unsupported action '{other}'") })),
            )
                .into_response();
        }
    }

    match state
        .config_mgr
        .update_config_with_meta(cfg, &principal.subject, "api", None)
    {
        Ok(next_gen) => {
            let action_label = format!("ip_acl.{}", payload.action);
            record_audit_action(
                &state,
                next_gen,
                &principal.subject,
                "api",
                &action_label,
                &cidr,
                None,
            );
            Json(serde_json::json!({
                "ok": true,
                "generation": next_gen,
                "cidr": cidr,
            }))
            .into_response()
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

pub async fn check_ip_acl(
    State(state): State<AdminState>,
    Json(payload): Json<IpAclCheckPayload>,
) -> Response {
    let ip: IpAddr = match payload.ip.trim().parse() {
        Ok(addr) => addr,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": format!("Invalid IP address: {e}") })),
            )
                .into_response();
        }
    };
    let cfg = state.config_mgr.get();
    let global = evaluate_ip_access(ip, &cfg.server.ip_allow, &cfg.server.ip_deny);
    let trusted_eval = evaluate_ip_access(ip, &cfg.server.trusted_proxies, &[]);
    let is_trusted_proxy = !cfg.server.trusted_proxies.is_empty() && trusted_eval.allowed;

    let route_res = payload.route_id.as_deref().and_then(|rid| {
        cfg.routes.iter().find(|r| r.id == rid).map(|r| {
            let ev = evaluate_ip_access(ip, &r.ip_allow, &r.ip_deny);
            serde_json::json!({
                "route_id": r.id,
                "allowed": ev.allowed,
                "reason": ev.reason,
                "matched_cidr": ev.matched_cidr,
            })
        })
    });
    let route_allowed = route_res
        .as_ref()
        .and_then(|v| v["allowed"].as_bool())
        .unwrap_or(true);

    Json(serde_json::json!({
        "ip": ip.to_string(),
        "allowed": global.allowed && route_allowed,
        "is_trusted_proxy": is_trusted_proxy,
        "global": {
            "allowed": global.allowed,
            "reason": global.reason,
            "matched_cidr": global.matched_cidr,
        },
        "route": route_res,
    }))
    .into_response()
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

/// Returns the raw (unexpanded) value of `tls.acme.dns_provider.api_token`
/// when it contains a `${...}` environment placeholder, so the visual editor
/// does not overwrite the placeholder with an expanded secret on save.
fn raw_dns_api_token_placeholder(raw_yaml: &str) -> Option<String> {
    let doc: serde_yaml_ng::Value = serde_yaml_ng::from_str(raw_yaml).ok()?;
    let token = doc
        .get("tls")?
        .get("acme")?
        .get("dns_provider")?
        .get("api_token")?
        .as_str()?;
    token.contains("${").then(|| token.to_string())
}

pub async fn get_raw_config(State(state): State<AdminState>) -> Response {
    let path = state.config_mgr.path();
    let yaml = state.config_mgr.raw_yaml();
    let mut parsed = (*state.config_mgr.get()).clone();
    if let Some(placeholder) = raw_dns_api_token_placeholder(&yaml) {
        if let Some(provider) = parsed.tls.acme.dns_provider.as_mut() {
            provider.api_token = Some(placeholder);
        }
    }
    Json(serde_json::json!({
        "path": path.display().to_string(),
        "generation": state.config_mgr.generation(),
        "yaml": yaml,
        "parsed": parsed,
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
    match state
        .config_mgr
        .update_from_raw_yaml_with_meta(&payload.yaml, &principal.subject, "api", None)
    {
        Ok(next_gen) => {
            record_audit_action(
                &state,
                next_gen,
                &principal.subject,
                "api",
                "config.update_raw",
                "xenon.yaml",
                None,
            );
            Json(serde_json::json!({ "ok": true, "generation": next_gen })).into_response()
        }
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
    // If the payload retains a `${VAR}` placeholder for the DNS API token,
    // persist the raw YAML and expand placeholders into the live config instead
    // of committing the literal placeholder string.
    let uses_env_placeholder = cfg
        .tls
        .acme
        .dns_provider
        .as_ref()
        .and_then(|p| p.api_token.as_deref())
        .is_some_and(|t| t.contains("${"));
    let result = if uses_env_placeholder {
        serde_yaml_ng::to_string(&cfg)
            .map_err(|e| e.to_string())
            .and_then(|yaml| {
                state
                    .config_mgr
                    .update_from_raw_yaml_with_meta(&yaml, &principal.subject, "api", None)
                    .map_err(|e| e.to_string())
            })
    } else {
        state
            .config_mgr
            .update_config_with_meta(cfg, &principal.subject, "api", None)
            .map_err(|e| e.to_string())
    };
    match result {
        Ok(next_gen) => {
            record_audit_action(
                &state,
                next_gen,
                &principal.subject,
                "api",
                "config.update_structured",
                "xenon.yaml",
                None,
            );
            Json(serde_json::json!({ "ok": true, "generation": next_gen })).into_response()
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": e })),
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
    match state
        .config_mgr
        .reload_from_disk_with_meta(&principal.subject, "api", None)
    {
        Ok(next_gen) => {
            record_audit_action(
                &state,
                next_gen,
                &principal.subject,
                "api",
                "config.reload",
                "xenon.yaml",
                None,
            );
            Json(serde_json::json!({ "ok": true, "generation": next_gen })).into_response()
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
pub struct HistoryQuery {
    pub limit: Option<usize>,
}

#[derive(Deserialize)]
pub struct AuditQuery {
    pub action: Option<String>,
    pub limit: Option<usize>,
    pub since: Option<DateTime<Utc>>,
    pub until: Option<DateTime<Utc>>,
}

#[derive(Deserialize)]
pub struct SecurityStatsQuery {
    pub kind: Option<String>,
    pub hours: Option<i64>,
}

pub async fn get_storage_status(State(state): State<AdminState>) -> Response {
    match &state.store {
        Some(store) => Json(store.stats_snapshot()).into_response(),
        None => Json(serde_json::json!({ "enabled": false })).into_response(),
    }
}

pub async fn get_config_history(
    State(state): State<AdminState>,
    Query(q): Query<HistoryQuery>,
) -> Response {
    let Some(store) = &state.store else {
        return Json(serde_json::json!({ "enabled": false, "versions": [] })).into_response();
    };
    let limit = q.limit.unwrap_or(50).min(500);
    match store.list_config_versions(limit) {
        Ok(versions) => Json(serde_json::json!({ "enabled": true, "versions": versions })).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

pub async fn get_config_version(
    State(state): State<AdminState>,
    AxumPath(id): AxumPath<i64>,
) -> Response {
    let Some(store) = &state.store else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "Persistent storage is disabled" })),
        )
            .into_response();
    };
    match store.get_config_version(id) {
        Ok(Some(version)) => Json(version).into_response(),
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "Config version not found" })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

pub async fn rollback_config(
    State(state): State<AdminState>,
    Extension(principal): Extension<AuthPrincipal>,
    AxumPath(id): AxumPath<i64>,
) -> Response {
    if !principal.has_scope("config:write") {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "Missing scope config:write" })),
        )
            .into_response();
    }
    let Some(store) = &state.store else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Persistent storage is disabled" })),
        )
            .into_response();
    };
    let version = match store.get_config_version(id) {
        Ok(Some(v)) => v,
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({ "error": "Config version not found" })),
            )
                .into_response()
        }
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": e.to_string() })),
            )
                .into_response()
        }
    };
    if contains_redacted_secret(&version.yaml_body) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "Snapshot contains redacted secrets (<redacted>); use ${ENV_VAR} placeholders or restore secrets manually before rollback"
            })),
        )
            .into_response();
    }
    let comment = format!("rollback to version #{id}");
    match state.config_mgr.update_from_raw_yaml_with_meta(
        &version.yaml_body,
        &principal.subject,
        "rollback",
        Some(comment.clone()),
    ) {
        Ok(next_gen) => {
            record_audit_action(
                &state,
                next_gen,
                &principal.subject,
                "rollback",
                "config.rollback",
                &format!("version:{id}"),
                Some(comment),
            );
            Json(serde_json::json!({
                "ok": true,
                "generation": next_gen,
                "rolled_back_to": id,
            }))
            .into_response()
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

pub async fn get_audit_log(
    State(state): State<AdminState>,
    Query(q): Query<AuditQuery>,
) -> Response {
    let Some(store) = &state.store else {
        return Json(serde_json::json!({ "enabled": false, "entries": [] })).into_response();
    };
    let limit = q.limit.unwrap_or(200).min(1000);
    let since_ms = q.since.map(|d| d.timestamp_millis());
    let until_ms = q.until.map(|d| d.timestamp_millis());
    match store.list_audit_log(q.action.as_deref(), limit, since_ms, until_ms) {
        Ok(entries) => Json(serde_json::json!({ "enabled": true, "entries": entries })).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

pub async fn get_security_stats(
    State(state): State<AdminState>,
    Query(q): Query<SecurityStatsQuery>,
) -> Response {
    let Some(store) = &state.store else {
        return Json(serde_json::json!({ "enabled": false, "stats": [] })).into_response();
    };
    let hours = q.hours.unwrap_or(24).clamp(1, 720);
    let since_hour = Utc::now().timestamp().div_euclid(3600) - hours;
    match store.query_hourly_stats(q.kind.as_deref(), since_hour) {
        Ok(stats) => Json(serde_json::json!({ "enabled": true, "stats": stats })).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}
