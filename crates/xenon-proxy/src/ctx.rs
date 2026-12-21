use crate::balancer::InflightGuard;
use crate::proxy::ConnGuard;
use bytes::BytesMut;
use std::time::{Instant, SystemTime};
use xenon_bot::BotAction;
use xenon_config::RouteConfig;
use xenon_telemetry::StageTiming;

/// Per-request context carried across all Pingora `ProxyHttp` filter stages.
pub struct XenonCtx {
    pub request_id: String,
    pub trace_id_bytes: [u8; 16],
    pub start_instant: Instant,
    pub start_time: SystemTime,
    pub client_ip: String,
    pub host: String,
    pub method: String,
    pub original_uri: String,
    pub original_path: String,
    pub route: Option<std::sync::Arc<RouteConfig>>,
    pub upstream_name: Option<String>,
    pub upstream_addr: Option<String>,
    pub upstream_start: Option<Instant>,
    /// Keeps the least-connections in-flight counter held until the request ends.
    pub inflight_guard: Option<InflightGuard>,
    /// Keeps the per-IP concurrent-request counter held until the request ends.
    pub conn_guard: Option<ConnGuard>,

    // Security & WAF state
    pub waf_body_buf: BytesMut,
    pub waf_body_inspected: bool,
    pub waf_blocked: bool,
    pub waf_block_status: u16,
    pub waf_block_rule_id: Option<String>,
    pub has_waf_event: bool,
    pub waf_status_label: String,

    // Bot state
    pub bot_score: u8,
    pub bot_action: BotAction,

    // Cache & early response state
    pub is_websocket: bool,
    pub geo_country: Option<String>,
    pub early_responded: bool,
    pub final_status_override: Option<u16>,
    pub cache_status: &'static str,
    pub cache_key_str: String,
    pub stages: Vec<StageTiming>,
}

impl XenonCtx {
    pub fn new() -> Self {
        let mut trace_id_bytes = [0u8; 16];
        let u = uuid::Uuid::new_v4();
        trace_id_bytes.copy_from_slice(u.as_bytes());
        Self {
            request_id: u.simple().to_string(),
            trace_id_bytes,
            start_instant: Instant::now(),
            start_time: SystemTime::now(),
            client_ip: "127.0.0.1".to_string(),
            host: String::new(),
            method: "GET".to_string(),
            original_uri: "/".to_string(),
            original_path: "/".to_string(),
            route: None,
            upstream_name: None,
            upstream_addr: None,
            upstream_start: None,
            inflight_guard: None,
            conn_guard: None,
            waf_body_buf: BytesMut::new(),
            waf_body_inspected: false,
            waf_blocked: false,
            waf_block_status: 403,
            waf_block_rule_id: None,
            has_waf_event: false,
            waf_status_label: "clean".to_string(),
            bot_score: 0,
            bot_action: BotAction::Allow,
            is_websocket: false,
            geo_country: None,
            early_responded: false,
            final_status_override: None,
            cache_status: "BYPASS",
            cache_key_str: String::new(),
            stages: Vec::with_capacity(6),
        }
    }

    pub fn traceparent_header(&self) -> String {
        let trace_hex = hex_encode(&self.trace_id_bytes);
        let span_hex = hex_encode(&self.trace_id_bytes[0..8]);
        format!("00-{trace_hex}-{span_hex}-01")
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}
