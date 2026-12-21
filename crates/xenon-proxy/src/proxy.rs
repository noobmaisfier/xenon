use crate::access_log::{AccessLog, AccessLogEntry};
use crate::auth::verify_route_auth_async;
use crate::balancer::UpstreamRegistry;
use crate::ctx::XenonCtx;
use crate::geoip::GeoIpEngine;
use crate::router::{rewrite_uri, Router};
use crate::static_files;
use arc_swap::ArcSwap;
use async_trait::async_trait;
use bytes::{Bytes, BytesMut};
use chrono::Utc;
use dashmap::DashMap;
use pingora_cache::cache_control::{CacheControl, InterpretCacheControl};
use pingora_cache::filters::{request_cacheable, resp_cacheable};
use pingora_cache::key::HashBinary;
use pingora_cache::lock::{CacheKeyLockImpl, CacheLock};
use pingora_cache::{
    CacheKey, CacheMeta, CacheMetaDefaults, CachePhase, NoCacheReason, RespCacheable,
    VarianceBuilder,
};
use pingora_core::modules::http::compression::{ResponseCompression, ResponseCompressionBuilder};
use pingora_core::modules::http::HttpModules;
use pingora_core::protocols::http::compression::Algorithm as CompressionAlgorithm;
use pingora_core::upstreams::peer::HttpPeer;
use pingora_error::{Error, ErrorType, Result};
use pingora_http::{RequestHeader, ResponseHeader};
use pingora_proxy::{FailToProxy, ProxyHttp, Session};
use serde::Deserialize;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};
use tracing::{debug, warn};
use xenon_bot::{
    create_challenge_seed, issue_pass_cookie, render_challenge_html, verify_pow_solution,
    BotAction, BotEngine, BotRequestMeta, TlsFingerprintInfo, BOT_PASS_COOKIE_NAME,
};
use xenon_cache::XenonCacheStorage;
use xenon_config::{ConfigManager, RouteConfig, XenonConfig};
use xenon_ratelimit::RateLimiter;
use xenon_telemetry::{
    BotEventRecord, ConditionalOtelExporter, EventBus, RequestSummaryEvent, RequestTraceRecord,
    StageTiming, WafEventRecord, XenonMetrics,
};
use xenon_tls::AcmeManager;
use xenon_waf::{WafEngine, WafMatchMode, WafRequestInput};

static ACTIVE_CONNS: std::sync::OnceLock<DashMap<IpAddr, usize>> = std::sync::OnceLock::new();

fn active_conns() -> &'static DashMap<IpAddr, usize> {
    ACTIVE_CONNS.get_or_init(DashMap::new)
}

/// Holds one slot of the per-IP concurrent-request counter until the request ends.
pub struct ConnGuard {
    ip: IpAddr,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        let active = active_conns();
        if let Some(mut count) = active.get_mut(&self.ip) {
            *count = count.saturating_sub(1);
        }
        // remove_if instead of remove: a concurrent request may have re-inserted
        // the key between the decrement and the removal.
        active.remove_if(&self.ip, |_, count| *count == 0);
    }
}

static DEFAULT_CACHE_LOCK: std::sync::OnceLock<Box<CacheLock>> = std::sync::OnceLock::new();

fn global_cache_lock() -> &'static CacheKeyLockImpl {
    DEFAULT_CACHE_LOCK
        .get_or_init(|| CacheLock::new_boxed(Duration::from_secs(10)))
        .as_ref()
}

pub struct XenonProxy {
    pub config_mgr: Arc<ConfigManager>,
    pub router: Arc<ArcSwap<Router>>,
    pub upstreams: Arc<UpstreamRegistry>,
    pub waf: Arc<WafEngine>,
    pub cache_storage: &'static XenonCacheStorage,
    pub bot: Arc<BotEngine>,
    pub rate_limiter: Arc<RateLimiter>,
    pub acme: Arc<AcmeManager>,
    pub geoip: Arc<GeoIpEngine>,
    pub metrics: Arc<XenonMetrics>,
    pub otel: Arc<ConditionalOtelExporter>,
    pub event_bus: Arc<EventBus>,
    pub access_log: AccessLog,
}

#[derive(Deserialize)]
struct PowVerifyPayload {
    seed: String,
    nonce: String,
    redirect_to: Option<String>,
}

impl XenonProxy {
    fn extract_client_ip(&self, session: &Session, router: &Router) -> String {
        let peer_ip_str = session
            .client_addr()
            .and_then(|a| a.as_inet().map(|i| i.ip().to_string()))
            .unwrap_or_else(|| "127.0.0.1".to_string());

        let peer_ip: Option<IpAddr> = peer_ip_str.parse().ok();
        let is_trusted = peer_ip.is_some_and(|ip| router.is_trusted_proxy(ip));

        if is_trusted {
            // Walk all X-Forwarded-For header lines in reverse order (last line first, right-to-left)
            // skipping trusted proxy hops so a client-supplied header line or leftmost entry cannot spoof IP.
            let mut fallback_valid: Option<IpAddr> = None;
            let xff_lines: Vec<_> = session
                .req_header()
                .headers
                .get_all("x-forwarded-for")
                .iter()
                .collect();
            for xff in xff_lines.into_iter().rev() {
                if let Ok(s) = xff.to_str() {
                    for raw in s.rsplit(',').map(str::trim).filter(|v| !v.is_empty()) {
                        let Ok(ip) = raw.parse::<IpAddr>() else {
                            continue;
                        };
                        if !router.is_trusted_proxy(ip) {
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
            if let Some(xri) = session.req_header().headers.get("x-real-ip") {
                if let Ok(s) = xri.to_str() {
                    if let Ok(ip) = s.trim().parse::<IpAddr>() {
                        return ip.to_string();
                    }
                }
            }
        }
        peer_ip_str
    }

    fn build_waf_input(&self, session: &Session, ctx: &XenonCtx, body: Option<Vec<u8>>) -> WafRequestInput {
        let headers: Vec<(String, String)> = session
            .req_header()
            .headers
            .iter()
            .map(|(k, v)| {
                (
                    k.as_str().to_string(),
                    String::from_utf8_lossy(v.as_bytes()).into_owned(),
                )
            })
            .collect();

        let (server_ip, server_port) = session
            .server_addr()
            .and_then(|a| a.as_inet().map(|i| (i.ip().to_string(), i.port() as i32)))
            .unwrap_or_else(|| ("127.0.0.1".to_string(), 8080));
        let http_version = match session.req_header().version {
            http::Version::HTTP_09 => "0.9",
            http::Version::HTTP_10 => "1.0",
            http::Version::HTTP_11 => "1.1",
            http::Version::HTTP_2 => "2.0",
            http::Version::HTTP_3 => "3.0",
            _ => "1.1",
        };
        WafRequestInput {
            request_id: ctx.request_id.clone(),
            client_ip: ctx.client_ip.clone(),
            client_port: session
                .client_addr()
                .and_then(|a| a.as_inet().map(|i| i.port() as i32))
                .unwrap_or(0),
            server_ip,
            server_port,
            method: ctx.method.clone(),
            uri: ctx.original_uri.clone(),
            http_version: http_version.to_string(),
            headers,
            body,
        }
    }

    fn record_waf_matches(&self, ctx: &mut XenonCtx, matches: &[xenon_waf::WafRuleMatch]) {
        if matches.is_empty() {
            return;
        }
        ctx.has_waf_event = true;
        for m in matches {
            let mode_str = match m.mode {
                WafMatchMode::Blocked => {
                    self.metrics
                        .waf_blocked_atomic
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    ctx.waf_status_label = "blocked".to_string();
                    "blocked"
                }
                WafMatchMode::Monitored => {
                    self.metrics
                        .waf_monitored_atomic
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if ctx.waf_status_label != "blocked" {
                        ctx.waf_status_label = "monitored".to_string();
                    }
                    "monitored"
                }
            };
            self.metrics
                .waf_events_total
                .with_label_values(&[mode_str, &m.category, &m.rule_id])
                .inc();

            self.event_bus.push_waf(WafEventRecord {
                timestamp: Utc::now(),
                request_id: ctx.request_id.clone(),
                client_ip: ctx.client_ip.clone(),
                method: ctx.method.clone(),
                host: ctx.host.clone(),
                uri: ctx.original_uri.clone(),
                rule_id: m.rule_id.clone(),
                category: m.category.clone(),
                mode: mode_str.to_string(),
                severity: m.severity.clone(),
                message: m.message.clone(),
                matched_data: m.matched_data.clone(),
            });
        }
    }

    /// HSTS (when configured and serving over HTTPS) plus the default security headers.
    fn security_headers(
        &self,
        is_https: bool,
    ) -> Vec<(&'static str, std::borrow::Cow<'static, str>)> {
        use std::borrow::Cow;
        let cfg = self.config_mgr.get();
        let mut headers = Vec::with_capacity(4);
        if is_https {
            if let Some(max_age) = cfg.server.hsts_max_age_secs {
                let mut value = format!("max-age={max_age}");
                if cfg.server.hsts_include_subdomains {
                    value.push_str("; includeSubDomains");
                }
                headers.push(("Strict-Transport-Security", Cow::Owned(value)));
            }
        }
        if cfg.server.add_security_headers {
            headers.push((
                "Referrer-Policy",
                Cow::Borrowed("strict-origin-when-cross-origin"),
            ));
            headers.push(("X-Content-Type-Options", Cow::Borrowed("nosniff")));
            headers.push(("X-Frame-Options", Cow::Borrowed("SAMEORIGIN")));
        }
        headers
    }

    fn apply_security_headers(&self, session: &Session, header: &mut ResponseHeader) {
        let cfg = self.config_mgr.get();
        let is_https = is_https_request(session, &cfg, &self.router.load());
        for (k, v) in self.security_headers(is_https) {
            let _ = header.insert_header(k, v.as_ref());
        }
    }

    async fn send_json_response(
        &self,
        session: &mut Session,
        status: u16,
        body: serde_json::Value,
        extra_headers: &[(&str, &str)],
    ) -> Result<()> {
        let is_head = session
            .req_header()
            .method
            .as_str()
            .eq_ignore_ascii_case("HEAD");
        // A configured error page replaces the default JSON body for this status.
        if let Some(page) = self
            .config_mgr
            .get()
            .error_pages
            .iter()
            .find(|p| p.status == status)
            .map(|p| p.path.clone())
        {
            if let Some(html) = read_cached_page(&page).await {
                let mut header = ResponseHeader::build(status, None)?;
                header.insert_header("Content-Type", "text/html; charset=utf-8")?;
                header.insert_header("Content-Length", html.len().to_string())?;
                for (k, v) in extra_headers {
                    if *k != "Content-Type" && *k != "Content-Length" {
                        header.insert_header(k.to_string(), (*v).to_string())?;
                    }
                }
                self.apply_security_headers(session, &mut header);
                session
                    .write_response_header(Box::new(header), is_head)
                    .await?;
                if !is_head {
                    session
                        .write_response_body(Some(Bytes::from(html)), true)
                        .await?;
                }
                return Ok(());
            }
        }
        let payload = serde_json::to_vec(&body).unwrap_or_else(|_| b"{}".to_vec());
        let mut header = ResponseHeader::build(status, None)?;
        header.insert_header("Content-Type", "application/json")?;
        header.insert_header("Content-Length", payload.len().to_string())?;
        for (k, v) in extra_headers {
            header.insert_header(k.to_string(), (*v).to_string())?;
        }
        self.apply_security_headers(session, &mut header);
        session
            .write_response_header(Box::new(header), is_head)
            .await?;
        if !is_head {
            session
                .write_response_body(Some(Bytes::from(payload)), true)
                .await?;
        }
        Ok(())
    }

    fn record_bot_event(&self, ctx: &XenonCtx, ua: &str, signals: Vec<String>) {
        let action_str = ctx.bot_action.as_str();
        self.metrics
            .bot_decisions_total
            .with_label_values(&[action_str])
            .inc();
        match ctx.bot_action {
            BotAction::Block => {
                self.metrics
                    .bot_blocked_atomic
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            BotAction::Challenge => {
                self.metrics
                    .bot_challenged_atomic
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            _ => {}
        }

        if ctx.bot_score > 0 || ctx.bot_action != BotAction::Allow {
            self.event_bus.push_bot(BotEventRecord {
                timestamp: Utc::now(),
                request_id: ctx.request_id.clone(),
                client_ip: ctx.client_ip.clone(),
                user_agent: ua.chars().take(200).collect(),
                path: ctx.original_path.clone(),
                score: ctx.bot_score,
                action: action_str.to_string(),
                fingerprint: String::new(),
                signals,
            });
        }
    }
}

#[async_trait]
impl ProxyHttp for XenonProxy {
    type CTX = XenonCtx;

    fn new_ctx(&self) -> Self::CTX {
        XenonCtx::new()
    }

    fn init_downstream_modules(&self, modules: &mut HttpModules) {
        modules.add_module(ResponseCompressionBuilder::enable(4));
    }

    async fn early_request_filter(&self, session: &mut Session, ctx: &mut Self::CTX) -> Result<()> {
        let cfg = self.config_mgr.get();
        let router = self.router.load();
        ctx.client_ip = self.extract_client_ip(session, &router);
        ctx.method = session.req_header().method.as_str().to_string();
        ctx.original_uri = session
            .req_header()
            .uri
            .path_and_query()
            .map(|pq| pq.as_str().to_string())
            .unwrap_or_else(|| "/".to_string());
        ctx.original_path = crate::router::normalize_path(session.req_header().uri.path());
        ctx.host = session
            .req_header()
            .headers
            .get("host")
            .and_then(|v| v.to_str().ok())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                session
                    .req_header()
                    .uri
                    .authority()
                    .map(|a| a.as_str())
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or("localhost")
            .to_string();

        let is_ws = session
            .req_header()
            .headers
            .get("upgrade")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
        ctx.is_websocket = is_ws;

        if let Some(matched) =
            router.match_request_normalized(&ctx.host, &ctx.method, &ctx.original_path)
        {
            ctx.upstream_name = Some(matched.config.upstream.clone());
            ctx.route = Some(Arc::clone(&matched.config));
        }

        if let Some(comp) = session
            .downstream_modules_ctx
            .get_mut::<ResponseCompression>()
        {
            let route_comp = ctx.route.as_ref().and_then(|r| r.compression_override);
            let comp_enabled = !is_ws && route_comp.unwrap_or(cfg.server.compression.enabled);
            if comp_enabled {
                comp.adjust_algorithm_level(
                    CompressionAlgorithm::Gzip,
                    cfg.server.compression.gzip_level,
                );
                comp.adjust_algorithm_level(
                    CompressionAlgorithm::Brotli,
                    cfg.server.compression.brotli_level,
                );
                comp.adjust_algorithm_level(
                    CompressionAlgorithm::Zstd,
                    cfg.server.compression.zstd_level,
                );
                comp.adjust_decompression(cfg.server.compression.decompress_upstream);
                comp.adjust_preserve_etag(cfg.server.compression.preserve_etag);
            } else {
                comp.adjust_level(0);
            }
        }
        Ok(())
    }

    async fn request_filter(&self, session: &mut Session, ctx: &mut Self::CTX) -> Result<bool> {
        let cfg = self.config_mgr.get();

        // 1. ACME HTTP-01 Challenge endpoint
        if let Some(token) = ctx.original_path.strip_prefix("/.well-known/acme-challenge/") {
            if let Some(auth) = self.acme.lookup_http01(token) {
                let is_head = ctx.method.eq_ignore_ascii_case("HEAD");
                let mut header = ResponseHeader::build(200, None)?;
                header.insert_header("Content-Type", "text/plain")?;
                header.insert_header("Content-Length", auth.len().to_string())?;
                session.write_response_header(Box::new(header), is_head).await?;
                if !is_head {
                    session.write_response_body(Some(Bytes::from(auth)), true).await?;
                }
                ctx.early_responded = true;
                ctx.final_status_override = Some(200);
                return Ok(true);
            }
        }

        // 1b. Maintenance mode (ACME keeps answering so certificates stay renewable)
        if cfg.maintenance.enabled {
            let status = cfg.maintenance.status;
            let extra: Vec<(String, String)> = cfg
                .maintenance
                .retry_after_secs
                .map(|secs| vec![("Retry-After".to_string(), secs.to_string())])
                .unwrap_or_default();
            let extra_refs: Vec<(&str, &str)> = extra
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
            let page = match &cfg.maintenance.page {
                Some(path) => read_cached_page(path).await,
                None => None,
            };
            match page {
                Some(html) => {
                    let is_head = ctx.method.eq_ignore_ascii_case("HEAD");
                    let mut header = ResponseHeader::build(status, None)?;
                    header.insert_header("Content-Type", "text/html; charset=utf-8")?;
                    header.insert_header("Content-Length", html.len().to_string())?;
                    for (k, v) in &extra_refs {
                        header.insert_header(k.to_string(), v.to_string())?;
                    }
                    self.apply_security_headers(session, &mut header);
                    session
                        .write_response_header(Box::new(header), is_head)
                        .await?;
                    if !is_head {
                        session
                            .write_response_body(Some(Bytes::from(html)), true)
                            .await?;
                    }
                }
                None => {
                    self.send_json_response(
                        session,
                        status,
                        serde_json::json!({
                            "error": "Xenon is in maintenance mode",
                            "request_id": ctx.request_id,
                        }),
                        &extra_refs,
                    )
                    .await?;
                }
            }
            ctx.early_responded = true;
            ctx.final_status_override = Some(status);
            return Ok(true);
        }

        // 2. Bot JS PoW verification endpoint (guarded by global IP ACL + per-IP conn cap)
        if ctx.original_path == "/__xenon/bot-challenge" && ctx.method == "POST" {
            let router_now = self.router.load();
            let ip: IpAddr = ctx.client_ip.parse().unwrap_or(IpAddr::from([127, 0, 0, 1]));
            let g_acl = router_now.evaluate_global_acl(ip);
            if !g_acl.allowed {
                self.send_json_response(
                    session,
                    403,
                    serde_json::json!({ "error": "Forbidden by IP ACL", "request_id": ctx.request_id }),
                    &[("X-Xenon-Request-Id", &ctx.request_id)],
                )
                .await?;
                ctx.early_responded = true;
                ctx.final_status_override = Some(403);
                return Ok(true);
            }
            if let Some(max) = cfg.server.max_connections_per_ip.filter(|max| *max > 0) {
                let active = active_conns();
                let mut count = active.entry(ip).or_insert(0);
                if *count >= max as usize {
                    drop(count);
                    self.send_json_response(
                        session,
                        503,
                        serde_json::json!({ "error": "Too many concurrent requests", "request_id": ctx.request_id }),
                        &[("Retry-After", "1"), ("X-Xenon-Request-Id", &ctx.request_id)],
                    )
                    .await?;
                    ctx.early_responded = true;
                    ctx.final_status_override = Some(503);
                    return Ok(true);
                }
                *count += 1;
                drop(count);
                ctx.conn_guard = Some(ConnGuard { ip });
            }

            let mut body_bytes = Vec::new();
            while let Some(chunk) = session.read_request_body().await? {
                if body_bytes.len() + chunk.len() > 8192 {
                    break;
                }
                body_bytes.extend_from_slice(&chunk);
            }
            let bot_cfg = self.bot.config();
            let ua = session
                .req_header()
                .headers
                .get("user-agent")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");

            if let Ok(payload) = serde_json::from_slice::<PowVerifyPayload>(&body_bytes) {
                if verify_pow_solution(
                    &bot_cfg.hmac_secret,
                    ip,
                    &payload.seed,
                    &payload.nonce,
                    bot_cfg.challenge_difficulty,
                ) {
                    let cookie_val = issue_pass_cookie(
                        &bot_cfg.hmac_secret,
                        ip,
                        ua,
                        bot_cfg.challenge_cookie_ttl_secs,
                    );
                    let secure_attr = if is_https_request(session, &cfg, &router_now) {
                        "; Secure"
                    } else {
                        ""
                    };
                    let safe_redirect = payload
                        .redirect_to
                        .as_deref()
                        .filter(|r| r.starts_with('/') && !r.starts_with("//") && !r.starts_with("/\\"))
                        .unwrap_or("/");
                    let mut header = ResponseHeader::build(200, None)?;
                    header.insert_header("Content-Type", "application/json")?;
                    header.insert_header(
                        "Set-Cookie",
                        format!(
                            "{BOT_PASS_COOKIE_NAME}={cookie_val}; Path=/; Max-Age={}; HttpOnly; SameSite=Lax{secure_attr}",
                            bot_cfg.challenge_cookie_ttl_secs
                        ),
                    )?;
                    let ok_body = serde_json::json!({
                        "verified": true,
                        "redirect_to": safe_redirect
                    });
                    let bytes = serde_json::to_vec(&ok_body).unwrap_or_default();
                    header.insert_header("Content-Length", bytes.len().to_string())?;
                    session.write_response_header(Box::new(header), false).await?;
                    session.write_response_body(Some(Bytes::from(bytes)), true).await?;
                    ctx.early_responded = true;
                    ctx.final_status_override = Some(200);
                    return Ok(true);
                }
            }
            self.send_json_response(
                session,
                403,
                serde_json::json!({ "error": "Invalid PoW challenge response" }),
                &[],
            )
            .await?;
            ctx.early_responded = true;
            ctx.final_status_override = Some(403);
            return Ok(true);
        }

        // 3. Global IP Allow/Deny & GeoIP Check
        let client_ip_parsed: IpAddr = ctx
            .client_ip
            .parse()
            .unwrap_or(IpAddr::from([127, 0, 0, 1]));

        // 3a. Concurrent requests per client IP (nginx `limit_conn` equivalent)
        if let Some(max) = cfg.server.max_connections_per_ip.filter(|max| *max > 0) {
            let active = active_conns();
            let mut count = active.entry(client_ip_parsed).or_insert(0);
            if *count >= max as usize {
                drop(count);
                self.send_json_response(
                    session,
                    503,
                    serde_json::json!({
                        "error": "Too many concurrent requests",
                        "request_id": ctx.request_id,
                    }),
                    &[
                        ("Retry-After", "1"),
                        ("X-Xenon-Request-Id", &ctx.request_id),
                    ],
                )
                .await?;
                ctx.early_responded = true;
                ctx.final_status_override = Some(503);
                return Ok(true);
            }
            *count += 1;
            drop(count);
            ctx.conn_guard = Some(ConnGuard { ip: client_ip_parsed });
        }

        let router = self.router.load();
        let global_acl = router.evaluate_global_acl(client_ip_parsed);
        if !global_acl.allowed {
            self.metrics
                .ip_acl_blocked_total
                .with_label_values(&["global", &global_acl.reason])
                .inc();
            self.metrics
                .ip_acl_blocked_global_atomic
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.event_bus.push_ip_acl(xenon_telemetry::IpAclEventRecord {
                timestamp: chrono::Utc::now(),
                request_id: ctx.request_id.clone(),
                client_ip: ctx.client_ip.clone(),
                scope: "global".to_string(),
                route_id: None,
                method: ctx.method.clone(),
                uri: ctx.original_uri.clone(),
                reason: global_acl.reason,
                matched_cidr: global_acl.matched_cidr,
            });
            self.send_json_response(
                session,
                403,
                serde_json::json!({ "error": "IP blocked by Xenon access policy", "request_id": ctx.request_id }),
                &[("X-Xenon-Request-Id", &ctx.request_id)],
            )
            .await?;
            ctx.early_responded = true;
            ctx.final_status_override = Some(403);
            return Ok(true);
        }

        let (geo_country, geo_allowed) = self.geoip.lookup_and_check(client_ip_parsed);
        ctx.geo_country = geo_country;
        if cfg.geoip.enabled {
            let country_label = ctx.geo_country.as_deref().unwrap_or("UNKNOWN");
            let decision_label = if geo_allowed { "allowed" } else { "blocked" };
            self.metrics
                .geoip_requests_total
                .with_label_values(&[country_label, decision_label])
                .inc();
        }
        if !geo_allowed {
            self.send_json_response(
                session,
                403,
                serde_json::json!({
                    "error": "Blocked by Xenon GeoIP policy",
                    "country": ctx.geo_country,
                    "request_id": ctx.request_id
                }),
                &[("X-Xenon-Request-Id", &ctx.request_id)],
            )
            .await?;
            ctx.early_responded = true;
            ctx.final_status_override = Some(403);
            return Ok(true);
        }

        // 4. Ensure a route matched
        let route_cfg: Arc<RouteConfig> = match &ctx.route {
            Some(r) => Arc::clone(r),
            None => {
                self.send_json_response(
                    session,
                    404,
                    serde_json::json!({ "error": "No matching Xenon route", "request_id": ctx.request_id }),
                    &[("X-Xenon-Request-Id", &ctx.request_id)],
                )
                .await?;
                ctx.early_responded = true;
                ctx.final_status_override = Some(404);
                return Ok(true);
            }
        };

        // 4a. Force HTTPS: redirect plain-HTTP requests to the TLS listener
        if route_cfg.force_https && !is_https_request(session, &cfg, &self.router.load()) {
            let raw_host = host_without_port(&ctx.host);
            let host_allowed = !raw_host.is_empty()
                && !raw_host
                    .bytes()
                    .any(|b| b <= b' ' || matches!(b, b'/' | b'\\' | b'@' | b'?' | b'#'))
                && (route_cfg.hosts.is_empty()
                    || route_cfg.hosts.iter().any(|h| {
                        h.eq_ignore_ascii_case(raw_host)
                            || (h.starts_with("*.")
                                && raw_host
                                    .to_ascii_lowercase()
                                    .ends_with(&h[1..].to_ascii_lowercase()))
                    }));
            let host = if host_allowed {
                raw_host.to_string()
            } else if let Some(first) = route_cfg.hosts.first().filter(|h| !h.starts_with("*.")) {
                first.clone()
            } else {
                self.send_json_response(
                    session,
                    400,
                    serde_json::json!({ "error": "Invalid Host header", "request_id": ctx.request_id }),
                    &[("X-Xenon-Request-Id", &ctx.request_id)],
                )
                .await?;
                ctx.early_responded = true;
                ctx.final_status_override = Some(400);
                return Ok(true);
            };
            let https_port = cfg
                .server
                .https_addr
                .as_deref()
                .and_then(|a| a.rsplit(':').next())
                .and_then(|p| p.parse::<u16>().ok());
            let authority = match https_port {
                Some(port) if port != 443 => format!("{host}:{port}"),
                _ => host,
            };
            // Only accept origin-form targets to prevent open redirects via absolute URIs or /\evil.com.
            let target = if ctx.original_uri.starts_with('/')
                && !ctx.original_uri.starts_with("//")
                && !ctx.original_uri.starts_with("/\\")
            {
                ctx.original_uri.as_str()
            } else {
                "/"
            };
            let redirect_status = if ctx.method.eq_ignore_ascii_case("GET")
                || ctx.method.eq_ignore_ascii_case("HEAD")
            {
                301
            } else {
                // Preserve method and body for POST/PUT/DELETE/PATCH.
                308
            };
            let location = format!("https://{authority}{target}");
            let mut header = ResponseHeader::build(redirect_status, None)?;
            header.insert_header("Location", location)?;
            header.insert_header("Content-Length", "0")?;
            self.apply_security_headers(session, &mut header);
            session.write_response_header(Box::new(header), true).await?;
            ctx.early_responded = true;
            ctx.final_status_override = Some(redirect_status);
            return Ok(true);
        }

        // 4b. Per-route IP Allow/Deny
        let route_acl = router
            .evaluate_route_acl(&route_cfg.id, client_ip_parsed)
            .unwrap_or_else(|| {
                xenon_config::evaluate_ip_access(
                    client_ip_parsed,
                    &route_cfg.ip_allow,
                    &route_cfg.ip_deny,
                )
            });
        if !route_acl.allowed {
            self.metrics
                .ip_acl_blocked_total
                .with_label_values(&["route", &route_acl.reason])
                .inc();
            self.metrics
                .ip_acl_blocked_route_atomic
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.event_bus.push_ip_acl(xenon_telemetry::IpAclEventRecord {
                timestamp: chrono::Utc::now(),
                request_id: ctx.request_id.clone(),
                client_ip: ctx.client_ip.clone(),
                scope: "route".to_string(),
                route_id: Some(route_cfg.id.clone()),
                method: ctx.method.clone(),
                uri: ctx.original_uri.clone(),
                reason: route_acl.reason,
                matched_cidr: route_acl.matched_cidr,
            });
            self.send_json_response(
                session,
                403,
                serde_json::json!({ "error": "IP blocked on route", "request_id": ctx.request_id }),
                &[("X-Xenon-Request-Id", &ctx.request_id)],
            )
            .await?;
            ctx.early_responded = true;
            ctx.final_status_override = Some(403);
            return Ok(true);
        }

        // 4. Rate Limiting (before auth so credential checks are throttled)
        let rl_start = SystemTime::now();
        let rl_res = self
            .rate_limiter
            .check(
                &ctx.client_ip,
                &route_cfg.id,
                &ctx.original_path,
                |name| {
                    session
                        .req_header()
                        .headers
                        .get(name)
                        .and_then(|v| v.to_str().ok())
                        .map(|s| s.to_string())
                },
                xenon_ratelimit::RateLimitExtras {
                    cookie_header: session
                        .req_header()
                        .headers
                        .get("cookie")
                        .and_then(|v| v.to_str().ok()),
                    query: session.req_header().uri.query(),
                    country: ctx.geo_country.as_deref(),
                },
                route_cfg.rate_limit_override.as_ref(),
            )
            .await;
        ctx.stages.push(StageTiming {
            name: "ratelimit",
            start: rl_start,
            end: SystemTime::now(),
            attributes: vec![("ratelimit.allowed", rl_res.allowed.to_string())],
        });

        if !rl_res.allowed {
            self.metrics
                .ratelimit_blocked_total
                .with_label_values(&[&route_cfg.id])
                .inc();
            let limit_s = rl_res.limit.to_string();
            let rem_s = rl_res.remaining.to_string();
            let retry_s = rl_res.reset_secs.to_string();
            self.send_json_response(
                session,
                429,
                serde_json::json!({
                    "error": "Too Many Requests",
                    "retry_after_secs": rl_res.reset_secs,
                    "request_id": ctx.request_id,
                }),
                &[
                    ("X-RateLimit-Limit", &limit_s),
                    ("X-RateLimit-Remaining", &rem_s),
                    ("Retry-After", &retry_s),
                    ("X-Xenon-Request-Id", &ctx.request_id),
                ],
            )
            .await?;
            ctx.early_responded = true;
            ctx.final_status_override = Some(429);
            return Ok(true);
        }

        // 4c. Per-route Auth (JWT / API Key)
        if let Some(auth_cfg) = &route_cfg.auth {
            if let Err(reason) = verify_route_auth_async(auth_cfg, session.req_header()).await {
                let mut www_authenticate = String::new();
                if !auth_cfg.basic_users.is_empty() {
                    www_authenticate.push_str("Basic realm=\"Xenon\"");
                }
                if auth_cfg.jwt_secret.is_some() || !auth_cfg.api_keys.is_empty() {
                    if !www_authenticate.is_empty() {
                        www_authenticate.push_str(", ");
                    }
                    www_authenticate.push_str("Bearer");
                }
                self.send_json_response(
                    session,
                    401,
                    serde_json::json!({ "error": reason, "request_id": ctx.request_id }),
                    &[
                        ("WWW-Authenticate", www_authenticate.as_str()),
                        ("X-Xenon-Request-Id", &ctx.request_id),
                    ],
                )
                .await?;
                ctx.early_responded = true;
                ctx.final_status_override = Some(401);
                return Ok(true);
            }
        }

        // 5. Bot Detection
        let bot_enabled = route_cfg.bot_override.unwrap_or(true);
        if bot_enabled {
            let bot_start = SystemTime::now();
            let ip: IpAddr = ctx.client_ip.parse().unwrap_or(IpAddr::from([127, 0, 0, 1]));
            let req_hdr = session.req_header();
            let ua = req_hdr.headers.get("user-agent").and_then(|v| v.to_str().ok()).unwrap_or("");
            let accept = req_hdr.headers.get("accept").and_then(|v| v.to_str().ok());
            let accept_lang = req_hdr.headers.get("accept-language").and_then(|v| v.to_str().ok());
            let accept_enc = req_hdr.headers.get("accept-encoding").and_then(|v| v.to_str().ok());
            let sec_fetch = req_hdr.headers.get("sec-fetch-mode").and_then(|v| v.to_str().ok());
            let sec_ch_ua = req_hdr.headers.get("sec-ch-ua").and_then(|v| v.to_str().ok());
            let cookie_hdr = req_hdr.headers.get("cookie").and_then(|v| v.to_str().ok());

            let tls_info = session
                .digest()
                .and_then(|d| d.ssl_digest.as_ref())
                .and_then(|ssl| ssl.extension.get::<TlsFingerprintInfo>())
                .cloned();

            let meta = BotRequestMeta {
                client_ip: ip,
                path: &ctx.original_path,
                method: &ctx.method,
                user_agent: ua,
                accept,
                accept_language: accept_lang,
                accept_encoding: accept_enc,
                sec_fetch_mode: sec_fetch,
                sec_ch_ua,
                cookie_header: cookie_hdr,
                header_count: req_hdr.headers.len(),
                tls_info: tls_info.as_ref(),
            };

            let bot_dec = self.bot.evaluate(&meta).await;
            ctx.bot_score = bot_dec.score;
            ctx.bot_action = bot_dec.action;

            ctx.stages.push(StageTiming {
                name: "bot.detect",
                start: bot_start,
                end: SystemTime::now(),
                attributes: vec![
                    ("bot.score", bot_dec.score.to_string()),
                    ("bot.action", bot_dec.action.as_str().to_string()),
                ],
            });
            self.record_bot_event(ctx, ua, bot_dec.signals);

            match bot_dec.action {
                BotAction::Block => {
                    self.send_json_response(
                        session,
                        403,
                        serde_json::json!({
                            "error": "Blocked by Xenon Bot Protection",
                            "score": bot_dec.score,
                            "request_id": ctx.request_id,
                        }),
                        &[("X-Xenon-Request-Id", &ctx.request_id)],
                    )
                    .await?;
                    ctx.early_responded = true;
                    ctx.final_status_override = Some(403);
                    return Ok(true);
                }
                BotAction::Challenge => {
                    let bot_cfg = self.bot.config();
                    let seed = create_challenge_seed(&bot_cfg.hmac_secret, ip);
                    let html = render_challenge_html(
                        &seed,
                        bot_cfg.challenge_difficulty,
                        &ctx.original_uri,
                    );
                    let is_head = ctx.method.eq_ignore_ascii_case("HEAD");
                    let mut header = ResponseHeader::build(403, None)?;
                    header.insert_header("Content-Type", "text/html; charset=utf-8")?;
                    header.insert_header("Cache-Control", "no-store")?;
                    header.insert_header("Content-Length", html.len().to_string())?;
                    header.insert_header("X-Xenon-Bot-Challenge", "pow")?;
                    header.insert_header("X-Xenon-Request-Id", &ctx.request_id)?;
                    session.write_response_header(Box::new(header), is_head).await?;
                    if !is_head {
                        session.write_response_body(Some(Bytes::from(html)), true).await?;
                    }
                    ctx.early_responded = true;
                    ctx.final_status_override = Some(403);
                    return Ok(true);
                }
                _ => {}
            }
        }

        // 6. WAF Phase 1 (URI + headers) — also runs Phase 2 immediately if request has no body
        let mut waf_enabled = route_cfg.waf_override.unwrap_or(cfg.waf.enabled);
        let has_body = session.req_header().headers.contains_key("content-length")
            || session.req_header().headers.contains_key("transfer-encoding");

        let route_cache_enabled = route_cfg
            .cache_override
            .as_ref()
            .map(|o| o.enabled)
            .unwrap_or(true);
        let req_hdrs = &session.req_header().headers;
        let req_forces_origin = req_hdrs.contains_key("authorization")
            || req_hdrs.get_all("cache-control").iter().any(|v| {
                v.to_str().is_ok_and(|s| {
                    let l = s.to_ascii_lowercase();
                    l.contains("no-cache") || l.contains("no-store")
                })
            })
            || req_hdrs.get_all("pragma").iter().any(|v| {
                v.to_str()
                    .is_ok_and(|s| s.to_ascii_lowercase().contains("no-cache"))
            });

        if waf_enabled
            && cfg.waf.skip_waf_on_cache_hit
            && cfg.cache.enabled
            && route_cache_enabled
            && !req_forces_origin
            && !has_body
            && !ctx.is_websocket
            && (ctx.method == "GET" || ctx.method == "HEAD")
        {
            let scheme = if is_https_request(session, &cfg, &router) {
                "https"
            } else {
                "http"
            };
            let peek_key = CacheKey::new(format!("{scheme}://{}{}", ctx.host, ctx.original_uri), "");
            if self.cache_storage.has_fresh_l1_hit(&peek_key) {
                waf_enabled = false;
                ctx.waf_status_label = "skipped_cache_hit".to_string();
            }
        }

        if waf_enabled && !has_body {
            let waf_start = SystemTime::now();
            let input = self.build_waf_input(session, ctx, None);
            match self.waf.inspect(input).await {
                Ok(dec) => {
                    self.record_waf_matches(ctx, &dec.matches);
                    ctx.stages.push(StageTiming {
                        name: "waf.inspect",
                        start: waf_start,
                        end: SystemTime::now(),
                        attributes: vec![
                            ("waf.blocked", dec.blocked.to_string()),
                            ("waf.matches", dec.matches.len().to_string()),
                        ],
                    });
                    if dec.blocked {
                        ctx.waf_blocked = true;
                        ctx.waf_block_status = dec.status_code;
                        ctx.waf_block_rule_id = dec.matches.first().map(|m| m.rule_id.clone());
                        self.send_json_response(
                            session,
                            dec.status_code,
                            serde_json::json!({
                                "error": "Blocked by Xenon WAF",
                                "request_id": ctx.request_id,
                                "rule_id": ctx.waf_block_rule_id,
                            }),
                            &[("X-Xenon-Request-Id", &ctx.request_id)],
                        )
                        .await?;
                        ctx.early_responded = true;
                        ctx.final_status_override = Some(dec.status_code);
                        return Ok(true);
                    }
                }
                Err(e) => {
                    warn!(error = %e, "WAF Phase 1 inspection unavailable; failing closed");
                    self.send_json_response(
                        session,
                        503,
                        serde_json::json!({
                            "error": "WAF inspection unavailable",
                            "request_id": ctx.request_id,
                        }),
                        &[("X-Xenon-Request-Id", &ctx.request_id)],
                    )
                    .await?;
                    ctx.early_responded = true;
                    ctx.final_status_override = Some(503);
                    return Ok(true);
                }
            }
        } else if waf_enabled && has_body {
            // Quick Phase 1 header/URI check before streaming body
            let waf_start = SystemTime::now();
            let input = self.build_waf_input(session, ctx, None);
            match self.waf.inspect(input).await {
                Ok(dec) => {
                    self.record_waf_matches(ctx, &dec.matches);
                    if dec.blocked {
                        ctx.waf_blocked = true;
                        ctx.waf_block_status = dec.status_code;
                        ctx.waf_block_rule_id = dec.matches.first().map(|m| m.rule_id.clone());
                        ctx.stages.push(StageTiming {
                            name: "waf.phase1",
                            start: waf_start,
                            end: SystemTime::now(),
                            attributes: vec![("waf.blocked", "true".to_string())],
                        });
                        self.send_json_response(
                            session,
                            dec.status_code,
                            serde_json::json!({
                                "error": "Blocked by Xenon WAF",
                                "request_id": ctx.request_id,
                                "rule_id": ctx.waf_block_rule_id,
                            }),
                            &[("X-Xenon-Request-Id", &ctx.request_id)],
                        )
                        .await?;
                        ctx.early_responded = true;
                        ctx.final_status_override = Some(dec.status_code);
                        return Ok(true);
                    }
                }
                Err(e) => {
                    warn!(error = %e, "WAF Phase 1 inspection unavailable; failing closed");
                    self.send_json_response(
                        session,
                        503,
                        serde_json::json!({
                            "error": "WAF inspection unavailable",
                            "request_id": ctx.request_id,
                        }),
                        &[("X-Xenon-Request-Id", &ctx.request_id)],
                    )
                    .await?;
                    ctx.early_responded = true;
                    ctx.final_status_override = Some(503);
                    return Ok(true);
                }
            }
        }

        // 9. Static file route: serve from disk instead of proxying
        if let Some(root) = &route_cfg.static_root {
            let rel_path = match &route_cfg.strip_prefix {
                Some(prefix) => ctx
                    .original_path
                    .strip_prefix(prefix)
                    .unwrap_or(&ctx.original_path)
                    .to_string(),
                None => ctx.original_path.clone(),
            };
            let method = ctx.method.clone();
            let if_none_match = session
                .req_header()
                .headers
                .get("if-none-match")
                .and_then(|v| v.to_str().ok())
                .map(|v| v.to_string());
            let range = session
                .req_header()
                .headers
                .get("range")
                .and_then(|v| v.to_str().ok())
                .map(|v| v.to_string());
            let extra = self.security_headers(is_https_request(
                session,
                &self.config_mgr.get(),
                &self.router.load(),
            ));
            let extra_refs: Vec<(&str, &str)> =
                extra.iter().map(|(k, v)| (*k, v.as_ref())).collect();
            let status = static_files::serve(
                session,
                root,
                &rel_path,
                &static_files::StaticRequest {
                    method: &method,
                    if_none_match: if_none_match.as_deref(),
                    range: range.as_deref(),
                    etag_enabled: self.config_mgr.get().server.etag_enabled,
                    spa_fallback: route_cfg.spa_fallback.as_deref(),
                },
                &extra_refs,
            )
            .await?;
            if !matches!(status, 200 | 206 | 304 | 416) {
                let reason = match status {
                    403 => "Forbidden",
                    404 => "Not Found",
                    405 => "Method Not Allowed",
                    _ => "Internal Server Error",
                };
                let mut hdrs: Vec<(&str, &str)> =
                    vec![("X-Xenon-Request-Id", &ctx.request_id)];
                if status == 405 {
                    hdrs.push(("Allow", "GET, HEAD"));
                }
                self.send_json_response(
                    session,
                    status,
                    serde_json::json!({ "error": reason, "request_id": ctx.request_id }),
                    &hdrs,
                )
                .await?;
            }
            ctx.final_status_override = Some(status);
            ctx.early_responded = true;
            return Ok(true);
        }

        Ok(false)
    }

    async fn request_body_filter(
        &self,
        session: &mut Session,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
        ctx: &mut Self::CTX,
    ) -> Result<()> {
        let cfg = self.config_mgr.get();
        let waf_enabled = ctx
            .route
            .as_ref()
            .and_then(|r| r.waf_override)
            .unwrap_or(cfg.waf.enabled);

        if !waf_enabled || ctx.waf_body_inspected || ctx.is_websocket {
            return Ok(());
        }

        let max_body = cfg.waf.max_body_bytes;
        let mut overflow_tail: Option<Bytes> = None;
        if let Some(chunk) = body.take() {
            let remaining = max_body.saturating_sub(ctx.waf_body_buf.len());
            if remaining > 0 {
                let to_copy = chunk.len().min(remaining);
                ctx.waf_body_buf.extend_from_slice(&chunk[..to_copy]);
            }
            if chunk.len() > remaining {
                overflow_tail = Some(chunk.slice(remaining..));
            }
            // If payload exceeds max_body_bytes, inspect the partial buffer immediately,
            // then stream any remaining chunks without unbounded buffering.
            if ctx.waf_body_buf.len() >= max_body && !end_of_stream {
                let inspect_bytes = ctx.waf_body_buf.to_vec();
                let input = self.build_waf_input(session, ctx, Some(inspect_bytes));
                ctx.waf_body_inspected = true;
                match self.waf.inspect(input).await {
                    Ok(dec) => {
                        self.record_waf_matches(ctx, &dec.matches);
                        if dec.blocked {
                            ctx.waf_blocked = true;
                            ctx.waf_block_status = dec.status_code;
                            ctx.waf_block_rule_id =
                                dec.matches.first().map(|m| m.rule_id.clone());
                            return Err(Error::explain(
                                ErrorType::HTTPStatus(dec.status_code),
                                "Blocked by Xenon WAF (request body)",
                            ));
                        }
                    }
                    Err(e) => {
                        warn!(error = %e, "WAF body inspection unavailable; failing closed");
                        return Err(Error::explain(
                            ErrorType::HTTPStatus(503),
                            "WAF inspection unavailable",
                        ));
                    }
                }
                let mut combined = BytesMut::with_capacity(
                    ctx.waf_body_buf.len() + overflow_tail.as_ref().map_or(0, |t| t.len()),
                );
                combined.extend_from_slice(&ctx.waf_body_buf);
                if let Some(tail) = overflow_tail {
                    combined.extend_from_slice(&tail);
                }
                ctx.waf_body_buf.clear();
                *body = Some(combined.freeze());
                return Ok(());
            }
        }

        if end_of_stream {
            ctx.waf_body_inspected = true;
            let buffered = std::mem::take(&mut ctx.waf_body_buf);
            let waf_start = SystemTime::now();
            let input = self.build_waf_input(session, ctx, Some(buffered.to_vec()));
            match self.waf.inspect(input).await {
                Ok(dec) => {
                    self.record_waf_matches(ctx, &dec.matches);
                    ctx.stages.push(StageTiming {
                        name: "waf.body",
                        start: waf_start,
                        end: SystemTime::now(),
                        attributes: vec![
                            ("waf.blocked", dec.blocked.to_string()),
                            ("waf.matches", dec.matches.len().to_string()),
                        ],
                    });
                    if dec.blocked {
                        ctx.waf_blocked = true;
                        ctx.waf_block_status = dec.status_code;
                        ctx.waf_block_rule_id = dec.matches.first().map(|m| m.rule_id.clone());
                        return Err(Error::explain(
                            ErrorType::HTTPStatus(dec.status_code),
                            "Blocked by Xenon WAF (request body)",
                        ));
                    }
                }
                Err(e) => {
                    warn!(error = %e, "WAF body inspection unavailable; failing closed");
                    return Err(Error::explain(
                        ErrorType::HTTPStatus(503),
                        "WAF inspection unavailable",
                    ));
                }
            }
            if let Some(tail) = overflow_tail {
                let mut combined = BytesMut::with_capacity(buffered.len() + tail.len());
                combined.extend_from_slice(&buffered);
                combined.extend_from_slice(&tail);
                *body = Some(combined.freeze());
            } else if !buffered.is_empty() {
                *body = Some(buffered.freeze());
            }
        } else {
            // Hold chunks until end_of_stream (up to max_body_bytes) so upstream never gets a malicious body
            *body = Some(Bytes::new());
        }

        Ok(())
    }

    fn request_cache_filter(&self, session: &mut Session, ctx: &mut Self::CTX) -> Result<()> {
        let cfg = self.config_mgr.get();
        let route_cache_enabled = ctx
            .route
            .as_ref()
            .and_then(|r| r.cache_override.as_ref())
            .map(|o| o.enabled)
            .unwrap_or(true);

        if ctx.is_websocket || !cfg.cache.enabled || !route_cache_enabled {
            return Ok(());
        }
        if !request_cacheable(session.req_header()) {
            return Ok(());
        }

        session.cache.enable(
            self.cache_storage,
            None,
            None,
            Some(global_cache_lock()),
            None,
        );
        session
            .cache
            .set_max_file_size_bytes(cfg.cache.max_object_bytes);
        Ok(())
    }

    fn cache_key_callback(&self, session: &Session, ctx: &mut Self::CTX) -> Result<CacheKey> {
        let scheme = if is_https_request(session, &self.config_mgr.get(), &self.router.load()) {
            "https"
        } else {
            "http"
        };
        let key_str = format!("{scheme}://{}{}", ctx.host, ctx.original_uri);
        ctx.cache_key_str = key_str.clone();
        Ok(CacheKey::new(key_str, ""))
    }

    fn response_cache_filter(
        &self,
        session: &Session,
        resp: &ResponseHeader,
        ctx: &mut Self::CTX,
    ) -> Result<RespCacheable> {
        // Never cache responses carrying Set-Cookie, Vary: *, or Server-Sent Events streams.
        if resp.headers.contains_key("set-cookie") {
            return Ok(RespCacheable::Uncacheable(NoCacheReason::Custom(
                "set-cookie",
            )));
        }
        if is_event_stream(resp) {
            return Ok(RespCacheable::Uncacheable(NoCacheReason::Custom(
                "event-stream",
            )));
        }
        let has_vary_star = resp.headers.get_all("vary").iter().any(|v| {
            v.to_str()
                .is_ok_and(|s| s.split(',').any(|p| p.trim() == "*"))
        });
        if has_vary_star {
            return Ok(RespCacheable::Uncacheable(NoCacheReason::Custom("vary-star")));
        }

        let cfg = self.config_mgr.get();
        let route_ov = ctx
            .route
            .as_ref()
            .and_then(|r| r.cache_override.as_ref());

        let swr = route_ov
            .and_then(|o| o.stale_while_revalidate_secs)
            .unwrap_or(cfg.cache.stale_while_revalidate_secs);
        let sie = route_ov
            .and_then(|o| o.stale_if_error_secs)
            .unwrap_or(cfg.cache.stale_if_error_secs);
        let default_ttl = route_ov
            .and_then(|o| o.default_ttl_secs)
            .unwrap_or(cfg.cache.default_ttl_secs);

        // Build CacheMetaDefaults dynamically via leaked static? No — CacheMetaDefaults takes fn pointer!
        // Use upstream Cache-Control first, then apply route/global fallback TTL when upstream omits it.
        let cc = CacheControl::from_resp_headers(resp);
        let has_auth = session.req_header().headers.contains_key("authorization");
        let defaults = CacheMetaDefaults::new(|status| {
            if status == http::StatusCode::OK || status == http::StatusCode::NON_AUTHORITATIVE_INFORMATION {
                Some(Duration::from_secs(60))
            } else {
                None
            }
        }, swr, sie);

        let mut decision = resp_cacheable(cc.as_ref(), resp.clone(), has_auth, &defaults);
        if let RespCacheable::Cacheable(ref mut meta) = decision {
            // If upstream didn't send max-age/Expires, apply configured default_ttl
            let has_explicit_ttl = cc.as_ref().and_then(|c| c.fresh_duration()).is_some()
                || resp.headers.contains_key("expires");
            if !has_explicit_ttl && default_ttl != 60 {
                let now = SystemTime::now();
                let swr_actual = cc
                    .as_ref()
                    .and_then(|c| c.serve_stale_while_revalidate_duration())
                    .map(|d| d.as_secs().min(u32::MAX as u64) as u32)
                    .unwrap_or(swr);
                let sie_actual = cc
                    .as_ref()
                    .and_then(|c| c.serve_stale_if_error_duration())
                    .map(|d| d.as_secs().min(u32::MAX as u64) as u32)
                    .unwrap_or(sie);
                meta.update_freshness(
                    now + Duration::from_secs(default_ttl),
                    swr_actual,
                    sie_actual,
                );
            }
        }
        let _ = NoCacheReason::OriginNotCache;
        Ok(decision)
    }

    fn cache_vary_filter(
        &self,
        meta: &CacheMeta,
        _ctx: &mut Self::CTX,
        req: &RequestHeader,
    ) -> Option<HashBinary> {
        let mut builder = VarianceBuilder::new();
        for vary_val in meta.headers().get_all("vary") {
            let Ok(s) = vary_val.to_str() else {
                continue;
            };
            for field in s.split(',') {
                let name = field.trim().to_ascii_lowercase();
                if name.is_empty() || name == "*" {
                    continue;
                }
                let mut combined = Vec::new();
                for (i, hv) in req.headers.get_all(&name).iter().enumerate() {
                    if i > 0 {
                        combined.push(0u8);
                    }
                    combined.extend_from_slice(hv.as_bytes());
                }
                builder.add_owned_name_value(name, combined);
            }
        }
        builder.finalize()
    }

    fn cache_not_modified_filter(
        &self,
        session: &Session,
        resp: &ResponseHeader,
        _ctx: &mut Self::CTX,
    ) -> Result<bool> {
        if !self.config_mgr.get().server.etag_enabled {
            return Ok(false);
        }
        Ok(
            pingora_core::protocols::http::conditional_filter::not_modified_filter(
                session.req_header(),
                resp,
            ),
        )
    }

    fn should_serve_stale(
        &self,
        _session: &mut Session,
        _ctx: &mut Self::CTX,
        error: Option<&Error>,
    ) -> bool {
        match error {
            // None = background revalidation (stale-while-revalidate) -> allow serving stale!
            None => true,
            // Some = upstream error (stale-if-error)
            Some(e) => e.esource() == &pingora_error::ErrorSource::Upstream,
        }
    }

    async fn upstream_peer(
        &self,
        _session: &mut Session,
        ctx: &mut Self::CTX,
    ) -> Result<Box<HttpPeer>> {
        let pool_name = ctx
            .upstream_name
            .as_deref()
            .ok_or_else(|| Error::explain(ErrorType::HTTPStatus(502), "No upstream configured"))?;
        let pool = self
            .upstreams
            .get(pool_name)
            .ok_or_else(|| Error::explain(ErrorType::HTTPStatus(502), "Unknown upstream pool"))?;

        // Selection key (used by Ketama consistent hashing)
        let key = format!("{}{}", ctx.client_ip, ctx.original_path);
        let selected = pool.select_peer(key.as_bytes()).ok_or_else(|| {
            Error::explain(ErrorType::HTTPStatus(503), "No healthy upstream servers")
        })?;
        ctx.upstream_addr = Some(selected.raw_addr);
        ctx.inflight_guard = selected.guard;
        ctx.upstream_start = Some(Instant::now());
        Ok(selected.peer)
    }

    async fn upstream_request_filter(
        &self,
        session: &mut Session,
        upstream_request: &mut RequestHeader,
        ctx: &mut Self::CTX,
    ) -> Result<()> {
        if let Some(route) = &ctx.route {
            let rewritten = rewrite_uri(route, &ctx.original_uri);
            if rewritten != ctx.original_uri {
                if let Ok(uri) = rewritten.parse::<http::Uri>() {
                    upstream_request.set_uri(uri);
                }
            }
            for (k, v) in &route.add_headers {
                let _ = upstream_request.insert_header(k.clone(), v.clone());
            }
            for k in &route.remove_headers {
                upstream_request.remove_header(k);
            }
        }
        if let Some(country) = &ctx.geo_country {
            let hdr_name = &self.config_mgr.get().geoip.header_name;
            if !hdr_name.trim().is_empty() {
                let _ = upstream_request.insert_header(hdr_name.clone(), country.clone());
            }
        }
        // Strip untrusted client forwarding headers before setting authoritative values
        upstream_request.remove_header("forwarded");
        upstream_request.remove_header("x-forwarded-host");
        upstream_request.remove_header("x-forwarded-port");
        let proto = if is_https_request(session, &self.config_mgr.get(), &self.router.load()) {
            "https"
        } else {
            "http"
        };
        let _ = upstream_request.insert_header("X-Forwarded-Proto", proto);
        let _ = upstream_request.insert_header("X-Forwarded-For", &ctx.client_ip);
        let _ = upstream_request.insert_header("X-Real-IP", &ctx.client_ip);
        let _ = upstream_request.insert_header("X-Xenon-Request-Id", &ctx.request_id);
        let _ = upstream_request.insert_header("traceparent", ctx.traceparent_header());
        Ok(())
    }

    async fn response_filter(
        &self,
        session: &mut Session,
        upstream_response: &mut ResponseHeader,
        ctx: &mut Self::CTX,
    ) -> Result<()> {
        if should_skip_compression(upstream_response) {
            if let Some(comp) = session
                .downstream_modules_ctx
                .get_mut::<ResponseCompression>()
            {
                comp.adjust_level(0);
            }
        }
        let cfg = self.config_mgr.get();
        let cache_label = match session.cache.phase() {
            CachePhase::Hit => "HIT",
            CachePhase::Stale | CachePhase::StaleUpdating => "STALE",
            CachePhase::Revalidated | CachePhase::RevalidatedNoCache(_) => "REVALIDATED",
            CachePhase::Miss | CachePhase::Expired => "MISS",
            CachePhase::Bypass | CachePhase::Disabled(_) | CachePhase::Uninit | CachePhase::CacheKey => {
                "BYPASS"
            }
        };
        ctx.cache_status = cache_label;

        let _ = upstream_response.insert_header("X-Xenon-Cache", cache_label);
        let _ = upstream_response.insert_header("X-Xenon-Request-Id", &ctx.request_id);

        if cfg.cache.strip_tag_headers {
            for h in &cfg.cache.tag_headers {
                upstream_response.remove_header(h);
            }
        }
        self.apply_security_headers(session, upstream_response);
        Ok(())
    }

    async fn fail_to_proxy(
        &self,
        session: &mut Session,
        e: &Error,
        ctx: &mut Self::CTX,
    ) -> FailToProxy {
        // Never attempt to write headers/error pages if a final response was already committed.
        if session
            .response_written()
            .is_some_and(|r| !r.status.is_informational() || r.status == 101)
        {
            return FailToProxy {
                error_code: 0,
                can_reuse_downstream: false,
            };
        }

        if ctx.waf_blocked {
            let status = if ctx.waf_block_status >= 400 {
                ctx.waf_block_status
            } else {
                403
            };
            let _ = self
                .send_json_response(
                    session,
                    status,
                    serde_json::json!({
                        "error": "Blocked by Xenon WAF",
                        "request_id": ctx.request_id,
                        "rule_id": ctx.waf_block_rule_id,
                    }),
                    &[("X-Xenon-Request-Id", &ctx.request_id)],
                )
                .await;
            ctx.final_status_override = Some(status);
            return FailToProxy {
                error_code: status,
                can_reuse_downstream: false,
            };
        }

        // Mirror Pingora's default ErrorSource handling so dead downstream sockets aren't sent 502.
        let code = match e.etype() {
            ErrorType::HTTPStatus(c) => *c,
            ErrorType::WriteError | ErrorType::ReadError | ErrorType::ConnectionClosed
                if e.esource() == &pingora_error::ErrorSource::Downstream =>
            {
                return FailToProxy {
                    error_code: 0,
                    can_reuse_downstream: false,
                };
            }
            _ => match e.esource() {
                pingora_error::ErrorSource::Downstream => 400,
                pingora_error::ErrorSource::Upstream => 502,
                _ => 500,
            },
        };
        let page = self
            .config_mgr
            .get()
            .error_pages
            .iter()
            .find(|p| p.status == code)
            .map(|p| p.path.clone());
        let html = match page {
            Some(path) => read_cached_page(&path).await,
            None => None,
        };
        match html {
            Some(html) => {
                let is_head = session
                    .req_header()
                    .method
                    .as_str()
                    .eq_ignore_ascii_case("HEAD");
                if let Ok(mut header) = ResponseHeader::build(code, None) {
                    let _ = header.insert_header("Content-Type", "text/html; charset=utf-8");
                    let _ = header.insert_header("Content-Length", html.len().to_string());
                    self.apply_security_headers(session, &mut header);
                    let _ = session
                        .write_response_header(Box::new(header), is_head)
                        .await;
                    if !is_head {
                        let _ = session
                            .write_response_body(Some(Bytes::from(html)), true)
                            .await;
                    }
                }
            }
            None => {
                let _ = session.respond_error(code).await;
            }
        }
        ctx.final_status_override = Some(code);
        FailToProxy {
            error_code: code,
            can_reuse_downstream: false,
        }
    }

    async fn logging(&self, session: &mut Session, _e: Option<&Error>, ctx: &mut Self::CTX) {
        let elapsed = ctx.start_instant.elapsed();
        let duration_ms = elapsed.as_millis() as u64;
        let duration_secs = elapsed.as_secs_f64();

        let status = ctx.final_status_override.unwrap_or_else(|| {
            session
                .response_written()
                .map(|r| r.status.as_u16())
                .unwrap_or(500)
        });

        let route_id = ctx
            .route
            .as_ref()
            .map(|r| r.id.clone())
            .unwrap_or_else(|| "unmatched".to_string());

        let user_agent = session
            .req_header()
            .headers
            .get("user-agent")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        self.access_log.write(
            &self.config_mgr.get().server,
            &AccessLogEntry {
                client_ip: &ctx.client_ip,
                timestamp: Utc::now(),
                method: &ctx.method,
                host: &ctx.host,
                uri: &ctx.original_uri,
                status,
                user_agent,
                duration_ms,
                route_id: &route_id,
            },
        );

        if let Ok(ip) = ctx.client_ip.parse::<IpAddr>() {
            self.bot.record_status(ip, status);
        }

        if let Some(up_start) = ctx.upstream_start {
            if let Some(up_name) = &ctx.upstream_name {
                self.metrics
                    .upstream_duration_seconds
                    .with_label_values(&[up_name])
                    .observe(up_start.elapsed().as_secs_f64());
            }
        }

        // Update cache counters
        let body_bytes = session.body_bytes_sent() as u64;
        match ctx.cache_status {
            "HIT" => self.cache_storage.stats.record_hit(body_bytes),
            "STALE" => self.cache_storage.stats.record_stale_hit(body_bytes),
            "MISS" | "REVALIDATED" => self.cache_storage.stats.record_miss(),
            _ => self.cache_storage.stats.record_bypass(),
        }
        match ctx.cache_status {
            "HIT" => {
                self.metrics
                    .cache_hits_atomic
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            "STALE" => {
                self.metrics
                    .cache_stale_atomic
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            "MISS" | "REVALIDATED" => {
                self.metrics
                    .cache_misses_atomic
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            _ => {}
        }
        self.metrics
            .cache_requests_total
            .with_label_values(&[&ctx.cache_status.to_ascii_lowercase()])
            .inc();

        let status_str = status.to_string();
        let method_label = match ctx.method.as_str() {
            "GET" | "HEAD" | "POST" | "PUT" | "DELETE" | "PATCH" | "OPTIONS" | "TRACE"
            | "CONNECT" => ctx.method.as_str(),
            _ => "OTHER",
        };
        self.metrics
            .requests_total
            .with_label_values(&[&route_id, method_label, &status_str])
            .inc();
        self.metrics
            .request_duration_seconds
            .with_label_values(&[&route_id])
            .observe(duration_secs);

        self.metrics
            .total_requests_atomic
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if status >= 500 {
            self.metrics
                .total_errors_atomic
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }

        let bot_actioned = matches!(ctx.bot_action, BotAction::Block | BotAction::Challenge);
        let trace_record = RequestTraceRecord {
            trace_id_bytes: ctx.trace_id_bytes,
            request_id: ctx.request_id.clone(),
            method: ctx.method.clone(),
            path: ctx.original_path.clone(),
            host: ctx.host.clone(),
            route_id: route_id.clone(),
            upstream: ctx.upstream_name.clone(),
            client_ip: ctx.client_ip.clone(),
            status,
            start_time: ctx.start_time,
            end_time: SystemTime::now(),
            total_ms: duration_ms,
            has_waf_event: ctx.has_waf_event,
            waf_blocked: ctx.waf_blocked,
            bot_blocked_or_challenged: bot_actioned,
            cache_status: ctx.cache_status.to_string(),
            stages: std::mem::take(&mut ctx.stages),
        };
        let otel_decision = self.otel.record_request(&trace_record);

        debug!(
            request_id = %ctx.request_id,
            method = %ctx.method,
            path = %ctx.original_path,
            status = status,
            cache = ctx.cache_status,
            waf = %ctx.waf_status_label,
            otel = otel_decision.as_str(),
            duration_ms = duration_ms,
            "request completed"
        );

        self.event_bus.push_request(RequestSummaryEvent {
            timestamp: Utc::now(),
            request_id: ctx.request_id.clone(),
            method: ctx.method.clone(),
            host: ctx.host.clone(),
            path: ctx.original_path.clone(),
            route_id,
            status,
            duration_ms,
            cache_status: ctx.cache_status.to_string(),
            waf_status: ctx.waf_status_label.clone(),
            bot_score: ctx.bot_score,
            client_ip: ctx.client_ip.clone(),
            otel_decision: otel_decision.as_str().to_string(),
        });
    }
}

/// True when the request arrived on the TLS listener (or was forwarded as HTTPS).
fn is_https_request(session: &Session, cfg: &XenonConfig, router: &Router) -> bool {
    if let (Some(addr), Some(https_addr)) = (session.server_addr(), cfg.server.https_addr.as_deref())
    {
        if let Some(port) = https_addr
            .rsplit(':')
            .next()
            .and_then(|p| p.parse::<u16>().ok())
        {
            if addr.as_inet().is_some_and(|a| a.port() == port) {
                return true;
            }
        }
    }
    let peer_trusted = session
        .client_addr()
        .and_then(|a| a.as_inet())
        .is_some_and(|inet| router.is_trusted_proxy(inet.ip()));
    peer_trusted
        && session
            .req_header()
            .headers
            .get_all("x-forwarded-proto")
            .iter()
            .last()
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.rsplit(',').next())
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("https"))
}

/// Strips an optional port from a `Host` header value, keeping IPv6 brackets.
fn host_without_port(host: &str) -> &str {
    if let Some(rest) = host.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            return &host[..end + 2];
        }
    }
    match host.rsplit_once(':') {
        Some((name, port))
            if !name.contains(':')
                && !port.is_empty()
                && port.chars().all(|c| c.is_ascii_digit()) =>
        {
            name
        }
        _ => host,
    }
}

/// Reads a small HTML page (error/maintenance) with an mtime-checked cache,
/// so a burst of failures does not re-read the file on every request.
async fn read_cached_page(path: &std::path::Path) -> Option<Bytes> {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};
    use std::time::SystemTime;
    use tokio::io::AsyncReadExt;

    const MAX_PAGE_BYTES: u64 = 2 * 1024 * 1024;
    const MAX_CACHED_PAGES: usize = 64;

    static CACHE: OnceLock<Mutex<HashMap<std::path::PathBuf, (SystemTime, Bytes)>>> = OnceLock::new();

    let mut file = tokio::fs::File::open(path).await.ok()?;
    let meta = file.metadata().await.ok()?;
    if !meta.is_file() || meta.len() > MAX_PAGE_BYTES {
        return None;
    }
    let mtime = meta.modified().ok()?;
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(pages) = cache.lock() {
        if let Some((cached_mtime, data)) = pages.get(path) {
            if *cached_mtime == mtime {
                return Some(data.clone());
            }
        }
    }
    let mut buf = Vec::with_capacity(meta.len() as usize);
    file.read_to_end(&mut buf).await.ok()?;
    if buf.len() as u64 > MAX_PAGE_BYTES {
        return None;
    }
    let data = Bytes::from(buf);
    if let Ok(mut pages) = cache.lock() {
        if pages.len() >= MAX_CACHED_PAGES && !pages.contains_key(path) {
            pages.clear();
        }
        pages.insert(path.to_path_buf(), (mtime, data.clone()));
    }
    Some(data)
}

fn response_media_type(resp: &ResponseHeader) -> Option<&str> {
    resp.headers
        .get(http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.split(';').next().unwrap_or(s).trim())
}

fn is_event_stream(resp: &ResponseHeader) -> bool {
    response_media_type(resp).is_some_and(|ct| ct.eq_ignore_ascii_case("text/event-stream"))
}

fn has_no_transform(resp: &ResponseHeader) -> bool {
    resp.headers
        .get_all(http::header::CACHE_CONTROL)
        .iter()
        .any(|v| {
            v.to_str().is_ok_and(|s| {
                s.split(',')
                    .any(|dir| dir.trim().eq_ignore_ascii_case("no-transform"))
            })
        })
}

/// Guards against Pingora's broad `MIME_CHECK` (`^text/` / `^application/` / `binary/octet-stream`),
/// which would otherwise compress/buffer SSE, gRPC frames, opaque binary downloads, or `no-transform` responses.
fn should_skip_compression(resp: &ResponseHeader) -> bool {
    let status = resp.status;
    if status == http::StatusCode::SWITCHING_PROTOCOLS
        || status == http::StatusCode::PARTIAL_CONTENT
        || status == http::StatusCode::NO_CONTENT
        || status == http::StatusCode::NOT_MODIFIED
        || resp.headers.contains_key(http::header::CONTENT_RANGE)
        || has_no_transform(resp)
    {
        return true;
    }
    response_media_type(resp).is_some_and(|ct| {
        ct.eq_ignore_ascii_case("text/event-stream")
            || ct.eq_ignore_ascii_case("application/grpc")
            || ct
                .as_bytes()
                .get(.."application/grpc+".len())
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"application/grpc+"))
            || ct.eq_ignore_ascii_case("application/octet-stream")
            || ct.eq_ignore_ascii_case("binary/octet-stream")
            || ct.eq_ignore_ascii_case("application/pdf")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn cached_page_is_invalidated_when_the_file_changes() {
        let dir = std::env::temp_dir().join(format!("xenon-page-cache-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("502.html");
        std::fs::write(&path, b"<h1>first</h1>").unwrap();
        assert_eq!(read_cached_page(&path).await.unwrap(), Bytes::from_static(b"<h1>first</h1>"));
        std::fs::write(&path, b"<h1>second version</h1>").unwrap();
        assert_eq!(
            read_cached_page(&path).await.unwrap(),
            Bytes::from_static(b"<h1>second version</h1>")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn conn_guard_releases_its_slot() {
        let ip: IpAddr = "203.0.113.9".parse().unwrap();
        *active_conns().entry(ip).or_insert(0) += 1;
        {
            let _guard = ConnGuard { ip };
            assert_eq!(active_conns().get(&ip).map(|c| *c), Some(1));
        }
        assert!(active_conns().get(&ip).is_none(), "slot must be released on drop");
    }

    #[test]
    fn host_without_port_keeps_ipv6_brackets() {
        assert_eq!(host_without_port("example.com:8080"), "example.com");
        assert_eq!(host_without_port("example.com"), "example.com");
        assert_eq!(host_without_port("[::1]:8080"), "[::1]");
        assert_eq!(host_without_port("[2001:db8::1]"), "[2001:db8::1]");
        assert_eq!(host_without_port("2001:db8::1"), "2001:db8::1");
    }

    #[test]
    fn compression_and_sse_guards_skip_streaming_and_no_transform() {
        let mut sse = ResponseHeader::build(200, None).unwrap();
        sse.insert_header("content-type", "text/event-stream; charset=utf-8")
            .unwrap();
        assert!(is_event_stream(&sse));
        assert!(should_skip_compression(&sse));

        let mut no_tx = ResponseHeader::build(200, None).unwrap();
        no_tx.insert_header("content-type", "text/plain").unwrap();
        no_tx
            .insert_header("cache-control", "public, max-age=60, no-transform")
            .unwrap();
        assert!(should_skip_compression(&no_tx));

        let mut grpc = ResponseHeader::build(200, None).unwrap();
        grpc.insert_header("content-type", "application/grpc+proto")
            .unwrap();
        assert!(should_skip_compression(&grpc));

        let mut pdf = ResponseHeader::build(200, None).unwrap();
        pdf.insert_header("content-type", "application/pdf")
            .unwrap();
        assert!(should_skip_compression(&pdf));

        let mut json = ResponseHeader::build(200, None).unwrap();
        json.insert_header("content-type", "application/json")
            .unwrap();
        assert!(!is_event_stream(&json));
        assert!(!should_skip_compression(&json));

        let mut partial = ResponseHeader::build(206, None).unwrap();
        partial.insert_header("content-type", "text/plain").unwrap();
        assert!(should_skip_compression(&partial));
    }
}
