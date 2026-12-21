use crate::auth::{is_valid_jwt_secret, issue_jwt, verify_password, AuthPrincipal, SESSION_COOKIE};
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
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::convert::Infallible;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use xenon_cache::PurgeKind;
use xenon_config::{
    evaluate_ip_access, normalize_ip_or_cidr, BotDetectionConfig, GeoIpConfig, WafConfig,
    XenonConfig,
};
use xenon_store::{contains_redacted_secret, AuditEntry, REDACTED_SENTINEL};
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

fn is_peer_trusted_proxy(
    connect_info: Option<&Extension<axum::extract::ConnectInfo<std::net::SocketAddr>>>,
    trusted_proxies: &[String],
) -> bool {
    let Some(ci) = connect_info else {
        return false;
    };
    let peer_ip = ci.0 .0.ip();
    !trusted_proxies.is_empty() && evaluate_ip_access(peer_ip, trusted_proxies, &[]).allowed
}

fn is_https_request(
    headers: &HeaderMap,
    connect_info: Option<&Extension<axum::extract::ConnectInfo<std::net::SocketAddr>>>,
    trusted_proxies: &[String],
) -> bool {
    if !is_peer_trusted_proxy(connect_info, trusted_proxies) {
        return false;
    }
    if let Some(proto) = headers
        .get_all("x-forwarded-proto")
        .iter()
        .last()
        .and_then(|v| v.to_str().ok())
    {
        return proto
            .rsplit(',')
            .next()
            .is_some_and(|p| p.trim().eq_ignore_ascii_case("https"));
    }
    if let Some(forwarded) = headers
        .get_all("forwarded")
        .iter()
        .last()
        .and_then(|v| v.to_str().ok())
    {
        if let Some(last_entry) = forwarded.rsplit(',').next() {
            return last_entry.split(';').any(|part| {
                part.trim()
                    .split_once('=')
                    .is_some_and(|(k, v)| {
                        k.trim().eq_ignore_ascii_case("proto")
                            && v.trim().trim_matches('"').eq_ignore_ascii_case("https")
                    })
            });
        }
    }
    false
}

fn build_session_cookie(value: &str, max_age: u64, secure: bool) -> String {
    if secure {
        format!("{SESSION_COOKIE}={value}; Path=/; Max-Age={max_age}; HttpOnly; SameSite=Strict; Secure")
    } else {
        format!("{SESSION_COOKIE}={value}; Path=/; Max-Age={max_age}; HttpOnly; SameSite=Strict")
    }
}

fn ensure_yaml_mapping(doc: &mut serde_yaml_ng::Value) -> &mut serde_yaml_ng::Mapping {
    if !doc.is_mapping() {
        *doc = serde_yaml_ng::Value::Mapping(serde_yaml_ng::Mapping::new());
    }
    doc.as_mapping_mut().expect("ensured mapping")
}

fn set_yaml_section<T: Serialize>(
    doc: &mut serde_yaml_ng::Value,
    key: &str,
    val: &T,
) -> Result<(), xenon_config::ConfigError> {
    let serialized = serde_yaml_ng::to_value(val)?;
    ensure_yaml_mapping(doc).insert(serde_yaml_ng::Value::String(key.to_string()), serialized);
    Ok(())
}

/// Recursively preserve `${ENV_VAR}` placeholders from `old_raw` (when the caller
/// echoed back the expanded value or `<redacted>`) and preserve any existing raw
/// value when the caller submits `<redacted>`.
fn preserve_env_and_redacted(
    old_raw: &serde_yaml_ng::Value,
    old_expanded: &serde_yaml_ng::Value,
    next: &mut serde_yaml_ng::Value,
) {
    use serde_yaml_ng::Value;
    match (old_raw, old_expanded, next) {
        (Value::Mapping(r_map), Value::Mapping(e_map), Value::Mapping(n_map)) => {
            for (k, n_val) in n_map.iter_mut() {
                if let Some(r_val) = r_map.get(k) {
                    let e_val = e_map.get(k).unwrap_or(&Value::Null);
                    preserve_env_and_redacted(r_val, e_val, n_val);
                }
            }
        }
        (Value::Sequence(r_seq), Value::Sequence(e_seq), Value::Sequence(n_seq)) => {
            // For sequences of objects with an `id` field (e.g. `routes`), match by `id`
            // so reordering/adding/removing items preserves placeholders on untouched items.
            let has_ids = n_seq
                .iter()
                .all(|v| v.as_mapping().and_then(|m| m.get("id")).and_then(|i| i.as_str()).is_some())
                && !n_seq.is_empty();
            if has_ids {
                for n_item in n_seq.iter_mut() {
                    let Some(id) = n_item
                        .as_mapping()
                        .and_then(|m| m.get("id"))
                        .and_then(|i| i.as_str())
                    else {
                        continue;
                    };
                    if let Some(r_idx) = r_seq.iter().position(|rv| {
                        rv.as_mapping()
                            .and_then(|m| m.get("id"))
                            .and_then(|i| i.as_str())
                            == Some(id)
                    }) {
                        let e_item = e_seq.get(r_idx).unwrap_or(&Value::Null);
                        preserve_env_and_redacted(&r_seq[r_idx], e_item, n_item);
                    }
                }
            } else if r_seq.len() == n_seq.len() {
                for (i, n_item) in n_seq.iter_mut().enumerate() {
                    let e_item = e_seq.get(i).unwrap_or(&Value::Null);
                    preserve_env_and_redacted(&r_seq[i], e_item, n_item);
                }
            }
        }
        (Value::String(r_str), e_val, Value::String(n_str)) => {
            if n_str == REDACTED_SENTINEL {
                *n_str = r_str.clone();
            } else if r_str.contains("${") {
                let matches_expanded = e_val.as_str().is_some_and(|es| es == n_str);
                if matches_expanded || n_str == r_str {
                    *n_str = r_str.clone();
                }
            }
        }
        (r_val, _, Value::String(n_str)) if n_str == REDACTED_SENTINEL => {
            *n_str = r_val.as_str().unwrap_or_default().to_string();
        }
        _ => {}
    }
}

const MAX_LOGIN_FAILURES: u32 = 10;
const LOGIN_WINDOW: Duration = Duration::from_secs(60);
const MAX_LOGIN_TRACKED_KEYS: usize = 1024;

fn login_failures_store(
) -> &'static std::sync::Mutex<std::collections::HashMap<String, (u32, std::time::Instant)>> {
    static STORE: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<String, (u32, std::time::Instant)>>,
    > = std::sync::OnceLock::new();
    STORE.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

fn login_client_key(
    headers: &HeaderMap,
    connect_info: Option<&Extension<axum::extract::ConnectInfo<std::net::SocketAddr>>>,
    trusted_proxies: &[String],
) -> String {
    if is_peer_trusted_proxy(connect_info, trusted_proxies) {
        let mut fallback_valid: Option<IpAddr> = None;
        let xff_lines: Vec<_> = headers.get_all("x-forwarded-for").iter().collect();
        for xff in xff_lines.into_iter().rev() {
            if let Ok(s) = xff.to_str() {
                for raw in s.rsplit(',').map(str::trim).filter(|v| !v.is_empty()) {
                    let Ok(ip) = raw.parse::<IpAddr>() else {
                        continue;
                    };
                    if !evaluate_ip_access(ip, trusted_proxies, &[]).allowed {
                        return ip.to_string();
                    }
                    if fallback_valid.is_none() {
                        fallback_valid = Some(ip);
                    }
                }
            }
        }
        if let Some(ip) = fallback_valid {
            return ip.to_string();
        }
    }
    connect_info
        .map(|ci| ci.0 .0.ip().to_string())
        .unwrap_or_else(|| "unknown".to_string())
}

fn is_login_rate_limited(key: &str) -> bool {
    let now = std::time::Instant::now();
    let mut map = login_failures_store()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    map.retain(|_, (_, started)| now.duration_since(*started) < LOGIN_WINDOW);
    let hits = map.get(key).map(|(c, _)| *c).unwrap_or(0);
    hits >= MAX_LOGIN_FAILURES
}

fn record_login_failure(key: &str) {
    let now = std::time::Instant::now();
    let mut map = login_failures_store()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if map.len() >= MAX_LOGIN_TRACKED_KEYS && !map.contains_key(key) {
        map.retain(|_, (_, started)| now.duration_since(*started) < LOGIN_WINDOW);
        if map.len() >= MAX_LOGIN_TRACKED_KEYS {
            if let Some(oldest_key) = map
                .iter()
                .min_by_key(|(_, (_, started))| *started)
                .map(|(k, _)| k.clone())
            {
                map.remove(&oldest_key);
            }
        }
    }
    let entry = map.entry(key.to_string()).or_insert((0, now));
    if now.duration_since(entry.1) >= LOGIN_WINDOW {
        *entry = (1, now);
    } else {
        entry.0 = entry.0.saturating_add(1);
    }
}

fn clear_login_failures(key: &str) {
    let mut map = login_failures_store()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    map.remove(key);
}

pub async fn login(
    State(state): State<AdminState>,
    connect_info: Option<Extension<axum::extract::ConnectInfo<std::net::SocketAddr>>>,
    req_headers: HeaderMap,
    Json(req): Json<LoginRequest>,
) -> Response {
    let cfg = state.config_mgr.get();
    let admin = &cfg.admin;

    if !admin.enabled {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({ "error": "Admin API is disabled" })),
        )
            .into_response();
    }

    if admin.password_hash.trim().is_empty() {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": "Password login is disabled because admin.password_hash is empty. Generate one with 'xenon hash-password' or authenticate with an API key."
            })),
        )
            .into_response();
    }

    if !is_valid_jwt_secret(&admin.jwt_secret) {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({
                "error": "admin.jwt_secret must be set to a strong secret (>= 16 chars, not the default placeholder)"
            })),
        )
            .into_response();
    }

    let rl_key = login_client_key(&req_headers, connect_info.as_ref(), &cfg.server.trusted_proxies);
    if is_login_rate_limited(&rl_key) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(serde_json::json!({ "error": "Too many failed login attempts; retry later" })),
        )
            .into_response();
    }

    let valid_user = req.username == admin.username;
    let valid_pass = verify_password(&req.password, &admin.password_hash);

    if !valid_user || !valid_pass {
        record_login_failure(&rl_key);
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "Invalid credentials" })),
        )
            .into_response();
    }

    clear_login_failures(&rl_key);

    match issue_jwt(admin, &req.username) {
        Ok(token) => {
            let mut headers = HeaderMap::new();
            let cookie = build_session_cookie(
                &token,
                admin.session_ttl_secs,
                is_https_request(&req_headers, connect_info.as_ref(), &cfg.server.trusted_proxies),
            );
            match cookie.parse() {
                Ok(val) => {
                    headers.insert(header::SET_COOKIE, val);
                }
                Err(_) => {
                    return (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(serde_json::json!({ "error": "Failed to build session cookie" })),
                    )
                        .into_response();
                }
            }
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

pub async fn logout(
    State(state): State<AdminState>,
    connect_info: Option<Extension<axum::extract::ConnectInfo<std::net::SocketAddr>>>,
    req_headers: HeaderMap,
) -> Response {
    let cfg = state.config_mgr.get();
    let mut headers = HeaderMap::new();
    let cookie = build_session_cookie(
        "",
        0,
        is_https_request(&req_headers, connect_info.as_ref(), &cfg.server.trusted_proxies),
    );
    if let Ok(val) = cookie.parse() {
        headers.insert(header::SET_COOKIE, val);
    }
    (
        StatusCode::OK,
        headers,
        Json(serde_json::json!({ "ok": true })),
    )
        .into_response()
}

fn ensure_scope(principal: &AuthPrincipal, required: &str) -> Option<Response> {
    if principal.has_scope(required) {
        None
    } else {
        Some(
            (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({ "error": format!("Missing scope {required}") })),
            )
                .into_response(),
        )
    }
}

pub async fn me(Extension(principal): Extension<AuthPrincipal>) -> impl IntoResponse {
    Json(principal)
}

pub async fn overview(
    State(state): State<AdminState>,
    Extension(principal): Extension<AuthPrincipal>,
    Query(q): Query<OverviewQuery>,
) -> Response {
    if let Some(resp) = ensure_scope(&principal, "metrics:read") {
        return resp;
    }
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
    .into_response()
}

pub async fn events_stream(
    State(state): State<AdminState>,
    Extension(principal): Extension<AuthPrincipal>,
) -> Response {
    if let Some(resp) = ensure_scope(&principal, "metrics:read") {
        return resp;
    }
    let rx = state.event_bus.subscribe();
    let stream = futures::stream::unfold(rx, |mut rx| async move {
        loop {
            match rx.recv().await {
                Ok(ev) => {
                    if let Ok(json) = serde_json::to_string(&ev) {
                        return Some((Ok::<Event, Infallible>(Event::default().data(json)), rx));
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(tokio::sync::broadcast::error::RecvError::Closed) => return None,
            }
        }
    });
    Sse::new(stream)
        .keep_alive(KeepAlive::new().interval(Duration::from_secs(10)))
        .into_response()
}

pub async fn get_waf_status(
    State(state): State<AdminState>,
    Extension(principal): Extension<AuthPrincipal>,
) -> Response {
    if let Some(resp) = ensure_scope(&principal, "metrics:read") {
        return resp;
    }
    let cfg = state.config_mgr.get();
    Json(serde_json::json!({
        "config": cfg.waf,
        "recent_events_count": state.event_bus.recent_waf_count(200),
        "summary": state.metrics.waf_summary(),
    }))
    .into_response()
}

pub async fn get_waf_rules(
    State(state): State<AdminState>,
    Extension(principal): Extension<AuthPrincipal>,
) -> Response {
    if let Some(resp) = ensure_scope(&principal, "metrics:read") {
        return resp;
    }
    let rules = state.waf.catalog();
    Json(serde_json::json!({
        "rules": rules.as_slice(),
    }))
    .into_response()
}

pub async fn get_waf_events(
    State(state): State<AdminState>,
    Extension(principal): Extension<AuthPrincipal>,
    Query(q): Query<EventsQuery>,
) -> Response {
    if let Some(resp) = ensure_scope(&principal, "metrics:read") {
        return resp;
    }
    let limit = q.limit.unwrap_or(300).min(1000);
    Json(
        state
            .event_bus
            .recent_waf_filtered(limit, q.since, q.until),
    )
    .into_response()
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
    match state.config_mgr.modify_raw_yaml_with_meta(
        |doc, _current| set_yaml_section(doc, "waf", &new_waf),
        &principal.subject,
        "api",
        None,
    ) {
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

pub async fn validate_waf_config(
    Extension(principal): Extension<AuthPrincipal>,
    Json(candidate): Json<WafConfig>,
) -> Response {
    if !principal.has_scope("config:read") && !principal.has_scope("config:write") {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "Missing scope config:read or config:write" })),
        )
            .into_response();
    }
    match tokio::task::spawn_blocking(move || WafEngine::validate_config(&candidate)).await {
        Ok(Ok(())) => Json(serde_json::json!({ "valid": true })).into_response(),
        Ok(Err(e)) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "valid": false, "error": e.to_string() })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "valid": false, "error": e.to_string() })),
        )
            .into_response(),
    }
}

pub async fn get_cache_stats(
    State(state): State<AdminState>,
    Extension(principal): Extension<AuthPrincipal>,
    Query(q): Query<EventsQuery>,
) -> Response {
    if let Some(resp) = ensure_scope(&principal, "metrics:read") {
        return resp;
    }
    let limit = q.limit.unwrap_or(100).min(256);
    Json(serde_json::json!({
        "stats": state.cache_storage.stats_snapshot(),
        "recent_purges": state.event_bus.recent_purges_filtered(limit, q.since, q.until),
    }))
    .into_response()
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

pub async fn get_bot_stats(
    State(state): State<AdminState>,
    Extension(principal): Extension<AuthPrincipal>,
) -> Response {
    if let Some(resp) = ensure_scope(&principal, "metrics:read") {
        return resp;
    }
    use std::sync::atomic::Ordering;
    let mut cfg = (*state.bot.config()).clone();
    if !cfg.hmac_secret.is_empty() {
        cfg.hmac_secret = REDACTED_SENTINEL.to_string();
    }
    Json(serde_json::json!({
        "config": cfg,
        "blocked": state.metrics.bot_blocked_atomic.load(Ordering::Relaxed),
        "challenged": state.metrics.bot_challenged_atomic.load(Ordering::Relaxed),
        "summary": state.metrics.bot_summary(),
    }))
    .into_response()
}

pub async fn get_bot_events(
    State(state): State<AdminState>,
    Extension(principal): Extension<AuthPrincipal>,
    Query(q): Query<EventsQuery>,
) -> Response {
    if let Some(resp) = ensure_scope(&principal, "metrics:read") {
        return resp;
    }
    let limit = q.limit.unwrap_or(300).min(1000);
    Json(
        state
            .event_bus
            .recent_bot_filtered(limit, q.since, q.until),
    )
    .into_response()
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
    match state.config_mgr.modify_raw_yaml_with_meta(
        |doc, current| {
            let mut next_bot = new_bot;
            if next_bot.hmac_secret == REDACTED_SENTINEL || next_bot.hmac_secret.is_empty() {
                let raw_secret = doc
                    .get("bot_detection")
                    .and_then(|b| b.get("hmac_secret"))
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                next_bot.hmac_secret =
                    raw_secret.unwrap_or_else(|| current.bot_detection.hmac_secret.clone());
            }
            set_yaml_section(doc, "bot_detection", &next_bot)
        },
        &principal.subject,
        "api",
        None,
    ) {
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

pub async fn get_routes(
    State(state): State<AdminState>,
    Extension(principal): Extension<AuthPrincipal>,
) -> Response {
    if let Some(resp) = ensure_scope(&principal, "metrics:read") {
        return resp;
    }
    let cfg = state.config_mgr.get();
    let mut routes = cfg.routes.clone();
    for r in &mut routes {
        if let Some(auth) = r.auth.as_mut() {
            if auth.jwt_secret.as_deref().is_some_and(|s| !s.is_empty()) {
                auth.jwt_secret = Some(REDACTED_SENTINEL.to_string());
            }
            if !auth.api_keys.is_empty() {
                auth.api_keys = auth
                    .api_keys
                    .iter()
                    .map(|_| REDACTED_SENTINEL.to_string())
                    .collect();
            }
            for u in &mut auth.basic_users {
                if !u.password_hash.is_empty() {
                    u.password_hash = REDACTED_SENTINEL.to_string();
                }
            }
        }
    }
    Json(serde_json::json!({
        "routes": routes,
        "rate_limit": cfg.rate_limit,
        "traffic": state.metrics.traffic_summary(),
    }))
    .into_response()
}

pub async fn get_geoip_status(
    State(state): State<AdminState>,
    Extension(principal): Extension<AuthPrincipal>,
) -> Response {
    if let Some(resp) = ensure_scope(&principal, "metrics:read") {
        return resp;
    }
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
    .into_response()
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
    match state.config_mgr.modify_raw_yaml_with_meta(
        |doc, _current| set_yaml_section(doc, "geoip", &new_geoip),
        &principal.subject,
        "api",
        None,
    ) {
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
    pub ip_allow: Option<Vec<String>>,
    #[serde(default)]
    pub ip_deny: Option<Vec<String>>,
}

#[derive(Deserialize)]
pub struct IpAclUpdatePayload {
    pub ip_allow: Option<Vec<String>>,
    pub ip_deny: Option<Vec<String>>,
    pub trusted_proxies: Option<Vec<String>>,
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

pub async fn get_ip_acl_status(
    State(state): State<AdminState>,
    Extension(principal): Extension<AuthPrincipal>,
) -> Response {
    if let Some(resp) = ensure_scope(&principal, "metrics:read") {
        return resp;
    }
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
    .into_response()
}

pub async fn get_ip_acl_events(
    State(state): State<AdminState>,
    Extension(principal): Extension<AuthPrincipal>,
    Query(q): Query<EventsQuery>,
) -> Response {
    if let Some(resp) = ensure_scope(&principal, "metrics:read") {
        return resp;
    }
    let limit = q.limit.unwrap_or(300).min(1000);
    Json(
        state
            .event_bus
            .recent_ip_acl_filtered(limit, q.since, q.until),
    )
    .into_response()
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
    match state.config_mgr.modify_raw_yaml_with_meta(
        |doc, current| {
            let mut server = current.server.clone();
            if let Some(ip_allow) = payload.ip_allow {
                server.ip_allow = ip_allow;
            }
            if let Some(ip_deny) = payload.ip_deny {
                server.ip_deny = ip_deny;
            }
            if let Some(trusted_proxies) = payload.trusted_proxies {
                server.trusted_proxies = trusted_proxies;
            }
            let server_map = ensure_yaml_mapping(doc)
                .entry(serde_yaml_ng::Value::String("server".to_string()))
                .or_insert_with(|| serde_yaml_ng::Value::Mapping(serde_yaml_ng::Mapping::new()));
            let sm = ensure_yaml_mapping(server_map);
            sm.insert(
                serde_yaml_ng::Value::String("ip_allow".to_string()),
                serde_yaml_ng::to_value(&server.ip_allow)?,
            );
            sm.insert(
                serde_yaml_ng::Value::String("ip_deny".to_string()),
                serde_yaml_ng::to_value(&server.ip_deny)?,
            );
            sm.insert(
                serde_yaml_ng::Value::String("trusted_proxies".to_string()),
                serde_yaml_ng::to_value(&server.trusted_proxies)?,
            );

            if let Some(patches) = payload.routes {
                if let Some(routes_val) = ensure_yaml_mapping(doc)
                    .get_mut(&serde_yaml_ng::Value::String("routes".to_string()))
                    .and_then(|v| v.as_sequence_mut())
                {
                    for p in patches {
                        for rv in routes_val.iter_mut() {
                            let is_match = rv
                                .as_mapping()
                                .and_then(|m| m.get("id"))
                                .and_then(|i| i.as_str())
                                == Some(p.id.as_str());
                            if is_match {
                                let rm = ensure_yaml_mapping(rv);
                                if let Some(ip_allow) = &p.ip_allow {
                                    rm.insert(
                                        serde_yaml_ng::Value::String("ip_allow".to_string()),
                                        serde_yaml_ng::to_value(ip_allow)?,
                                    );
                                }
                                if let Some(ip_deny) = &p.ip_deny {
                                    rm.insert(
                                        serde_yaml_ng::Value::String("ip_deny".to_string()),
                                        serde_yaml_ng::to_value(ip_deny)?,
                                    );
                                }
                            }
                        }
                    }
                }
            }
            Ok(())
        },
        &principal.subject,
        "api",
        None,
    ) {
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
    let action_name = payload.action.clone();
    let res = state.config_mgr.modify_raw_yaml_with_meta(
        |doc, current| {
            let mut ip_allow = current.server.ip_allow.clone();
            let mut ip_deny = current.server.ip_deny.clone();
            match action_name.as_str() {
                "deny_global" => {
                    ip_allow.retain(|x| x != &cidr && x != &raw);
                    if !ip_deny.iter().any(|x| x == &cidr || x == &raw) {
                        ip_deny.push(cidr.clone());
                    }
                }
                "unblock_global" => {
                    ip_deny.retain(|x| x != &cidr && x != &raw);
                }
                "allow_global" => {
                    ip_deny.retain(|x| x != &cidr && x != &raw);
                    if !ip_allow.iter().any(|x| x == &cidr || x == &raw) {
                        ip_allow.push(cidr.clone());
                    }
                }
                other => {
                    return Err(xenon_config::ConfigError::Validation(format!(
                        "Unsupported action '{other}'"
                    )));
                }
            }
            let server_map = ensure_yaml_mapping(doc)
                .entry(serde_yaml_ng::Value::String("server".to_string()))
                .or_insert_with(|| serde_yaml_ng::Value::Mapping(serde_yaml_ng::Mapping::new()));
            let sm = ensure_yaml_mapping(server_map);
            sm.insert(
                serde_yaml_ng::Value::String("ip_allow".to_string()),
                serde_yaml_ng::to_value(&ip_allow)?,
            );
            sm.insert(
                serde_yaml_ng::Value::String("ip_deny".to_string()),
                serde_yaml_ng::to_value(&ip_deny)?,
            );
            Ok(())
        },
        &principal.subject,
        "api",
        None,
    );

    match res {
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
    Extension(principal): Extension<AuthPrincipal>,
    Json(payload): Json<IpAclCheckPayload>,
) -> Response {
    if let Some(resp) = ensure_scope(&principal, "metrics:read") {
        return resp;
    }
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

pub async fn get_upstreams_health(
    State(state): State<AdminState>,
    Extension(principal): Extension<AuthPrincipal>,
) -> Response {
    if let Some(resp) = ensure_scope(&principal, "metrics:read") {
        return resp;
    }
    Json(state.upstreams.statuses()).into_response()
}

pub async fn get_tls_status(
    State(state): State<AdminState>,
    Extension(principal): Extension<AuthPrincipal>,
) -> Response {
    if let Some(resp) = ensure_scope(&principal, "metrics:read") {
        return resp;
    }
    let cfg = state.config_mgr.get();
    Json(serde_json::json!({
        "mode": cfg.tls.mode,
        "acme_domains": cfg.tls.acme.domains,
        "acme_challenge": cfg.tls.acme.challenge,
        "certificates": state.tls_acceptor.summary(),
    }))
    .into_response()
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

pub async fn get_raw_config(
    State(state): State<AdminState>,
    Extension(principal): Extension<AuthPrincipal>,
) -> Response {
    if !principal.has_scope("config:read") {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "Missing scope config:read" })),
        )
            .into_response();
    }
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
    // Preserve `${ENV_VAR}` placeholders and `<redacted>` values from the raw YAML
    // so visual editor saves never materialize expanded environment secrets on disk.
    let result = state
        .config_mgr
        .modify_raw_yaml_with_meta(
            |doc, current| {
                let old_expanded = serde_yaml_ng::to_value(current)?;
                let mut next_doc = serde_yaml_ng::to_value(&cfg)?;
                preserve_env_and_redacted(doc, &old_expanded, &mut next_doc);
                *doc = next_doc;
                Ok(())
            },
            &principal.subject,
            "api",
            None,
        )
        .map_err(|e| e.to_string());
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

pub async fn get_storage_status(
    State(state): State<AdminState>,
    Extension(principal): Extension<AuthPrincipal>,
) -> Response {
    if let Some(resp) = ensure_scope(&principal, "metrics:read") {
        return resp;
    }
    match &state.store {
        Some(store) => {
            let store = Arc::clone(store);
            match tokio::task::spawn_blocking(move || store.stats_snapshot()).await {
                Ok(snap) => Json(snap).into_response(),
                Err(e) => (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({ "error": e.to_string() })),
                )
                    .into_response(),
            }
        }
        None => Json(serde_json::json!({ "enabled": false })).into_response(),
    }
}

pub async fn get_config_history(
    State(state): State<AdminState>,
    Extension(principal): Extension<AuthPrincipal>,
    Query(q): Query<HistoryQuery>,
) -> Response {
    if !principal.has_scope("config:read") {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "Missing scope config:read" })),
        )
            .into_response();
    }
    let Some(store) = &state.store else {
        return Json(serde_json::json!({ "enabled": false, "versions": [] })).into_response();
    };
    let limit = q.limit.unwrap_or(50).min(500);
    let store = Arc::clone(store);
    match tokio::task::spawn_blocking(move || store.list_config_versions(limit)).await {
        Ok(Ok(versions)) => {
            Json(serde_json::json!({ "enabled": true, "versions": versions })).into_response()
        }
        Ok(Err(e)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

pub async fn get_config_version(
    State(state): State<AdminState>,
    Extension(principal): Extension<AuthPrincipal>,
    AxumPath(id): AxumPath<i64>,
) -> Response {
    if !principal.has_scope("config:read") {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "Missing scope config:read" })),
        )
            .into_response();
    }
    let Some(store) = &state.store else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "Persistent storage is disabled" })),
        )
            .into_response();
    };
    let store = Arc::clone(store);
    match tokio::task::spawn_blocking(move || store.get_config_version(id)).await {
        Ok(Ok(Some(version))) => Json(version).into_response(),
        Ok(Ok(None)) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "Config version not found" })),
        )
            .into_response(),
        Ok(Err(e)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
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
    let store_rb = Arc::clone(store);
    let version = match tokio::task::spawn_blocking(move || store_rb.get_config_version(id)).await {
        Ok(Ok(Some(v))) => v,
        Ok(Ok(None)) => {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({ "error": "Config version not found" })),
            )
                .into_response()
        }
        Ok(Err(e)) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": e.to_string() })),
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
    Extension(principal): Extension<AuthPrincipal>,
    Query(q): Query<AuditQuery>,
) -> Response {
    if !principal.has_scope("config:read") {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "Missing scope config:read" })),
        )
            .into_response();
    }
    let Some(store) = &state.store else {
        return Json(serde_json::json!({ "enabled": false, "entries": [] })).into_response();
    };
    let limit = q.limit.unwrap_or(200).min(1000);
    let since_ms = q.since.map(|d| d.timestamp_millis());
    let until_ms = q.until.map(|d| d.timestamp_millis());
    let action = q.action;
    let store = Arc::clone(store);
    match tokio::task::spawn_blocking(move || {
        store.list_audit_log(action.as_deref(), limit, since_ms, until_ms)
    })
    .await
    {
        Ok(Ok(entries)) => {
            Json(serde_json::json!({ "enabled": true, "entries": entries })).into_response()
        }
        Ok(Err(e)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

pub async fn get_security_stats(
    State(state): State<AdminState>,
    Extension(principal): Extension<AuthPrincipal>,
    Query(q): Query<SecurityStatsQuery>,
) -> Response {
    if let Some(resp) = ensure_scope(&principal, "metrics:read") {
        return resp;
    }
    let Some(store) = &state.store else {
        return Json(serde_json::json!({ "enabled": false, "stats": [] })).into_response();
    };
    let hours = q.hours.unwrap_or(24).clamp(1, 720);
    let since_hour = Utc::now().timestamp().div_euclid(3600) - hours;
    let kind = q.kind;
    let store = Arc::clone(store);
    match tokio::task::spawn_blocking(move || store.query_hourly_stats(kind.as_deref(), since_hour))
        .await
    {
        Ok(Ok(stats)) => {
            Json(serde_json::json!({ "enabled": true, "stats": stats })).into_response()
        }
        Ok(Err(e)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserve_env_and_redacted_keeps_placeholders_and_updates_new_secrets() {
        let old_raw: serde_yaml_ng::Value = serde_yaml_ng::from_str(
            r#"
admin:
  jwt_secret: "${XENON_JWT_SECRET}"
bot_detection:
  hmac_secret: "real-hmac-secret-value"
routes:
  - id: r1
    auth:
      jwt_secret: "${ROUTE_R1_JWT}"
"#,
        )
        .unwrap();
        let old_expanded: serde_yaml_ng::Value = serde_yaml_ng::from_str(
            r#"
admin:
  jwt_secret: "expanded-admin-jwt-12345"
bot_detection:
  hmac_secret: "real-hmac-secret-value"
routes:
  - id: r1
    auth:
      jwt_secret: "expanded-route-jwt-12345"
"#,
        )
        .unwrap();
        let mut next: serde_yaml_ng::Value = serde_yaml_ng::from_str(
            r#"
admin:
  jwt_secret: "expanded-admin-jwt-12345"
bot_detection:
  hmac_secret: "<redacted>"
routes:
  - id: r2
    auth:
      jwt_secret: "brand-new-r2-secret"
  - id: r1
    auth:
      jwt_secret: "expanded-route-jwt-12345"
"#,
        )
        .unwrap();

        preserve_env_and_redacted(&old_raw, &old_expanded, &mut next);

        assert_eq!(next["admin"]["jwt_secret"].as_str(), Some("${XENON_JWT_SECRET}"));
        assert_eq!(
            next["bot_detection"]["hmac_secret"].as_str(),
            Some("real-hmac-secret-value")
        );
        assert_eq!(
            next["routes"][0]["auth"]["jwt_secret"].as_str(),
            Some("brand-new-r2-secret")
        );
        assert_eq!(
            next["routes"][1]["auth"]["jwt_secret"].as_str(),
            Some("${ROUTE_R1_JWT}")
        );
    }
}
