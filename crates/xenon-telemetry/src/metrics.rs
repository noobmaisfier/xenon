use prometheus::{
    Encoder, HistogramOpts, HistogramVec, IntCounterVec, IntGaugeVec, Opts, Registry, TextEncoder,
};
use std::sync::atomic::AtomicU64;
use std::sync::Arc;

/// Central Prometheus metrics registry and fast atomic counters for dashboard KPIs.
pub struct XenonMetrics {
    pub registry: Registry,
    pub requests_total: IntCounterVec,
    pub request_duration_seconds: HistogramVec,
    pub upstream_duration_seconds: HistogramVec,
    pub cache_requests_total: IntCounterVec,
    pub waf_events_total: IntCounterVec,
    pub bot_decisions_total: IntCounterVec,
    pub ratelimit_blocked_total: IntCounterVec,
    pub otel_traces_total: IntCounterVec,
    pub upstreams_healthy: IntGaugeVec,

    // Fast lock-free atomic counters for /api/overview
    pub total_requests_atomic: AtomicU64,
    pub total_errors_atomic: AtomicU64,
    pub waf_blocked_atomic: AtomicU64,
    pub waf_monitored_atomic: AtomicU64,
    pub bot_blocked_atomic: AtomicU64,
    pub bot_challenged_atomic: AtomicU64,
    pub cache_hits_atomic: AtomicU64,
    pub cache_stale_atomic: AtomicU64,
    pub cache_misses_atomic: AtomicU64,
    pub otel_sampled_atomic: AtomicU64,
    pub otel_dropped_atomic: AtomicU64,
}

impl XenonMetrics {
    pub fn new() -> Arc<Self> {
        let registry = Registry::new();

        let requests_total = IntCounterVec::new(
            Opts::new("xenon_requests_total", "Total HTTP requests processed by Xenon"),
            &["route", "method", "status"],
        )
        .unwrap();

        let request_duration_seconds = HistogramVec::new(
            HistogramOpts::new(
                "xenon_request_duration_seconds",
                "Total request latency in seconds",
            )
            .buckets(vec![0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0]),
            &["route"],
        )
        .unwrap();

        let upstream_duration_seconds = HistogramVec::new(
            HistogramOpts::new(
                "xenon_upstream_duration_seconds",
                "Upstream latency in seconds",
            )
            .buckets(vec![0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5]),
            &["upstream"],
        )
        .unwrap();

        let cache_requests_total = IntCounterVec::new(
            Opts::new("xenon_cache_requests_total", "Cache outcomes by status"),
            &["status"],
        )
        .unwrap();

        let waf_events_total = IntCounterVec::new(
            Opts::new("xenon_waf_events_total", "WAF matches by action, category, and rule id"),
            &["action", "category", "rule_id"],
        )
        .unwrap();

        let bot_decisions_total = IntCounterVec::new(
            Opts::new("xenon_bot_decisions_total", "Bot detection decisions"),
            &["action"],
        )
        .unwrap();

        let ratelimit_blocked_total = IntCounterVec::new(
            Opts::new("xenon_ratelimit_blocked_total", "Requests rejected by rate limiter"),
            &["route"],
        )
        .unwrap();

        let otel_traces_total = IntCounterVec::new(
            Opts::new("xenon_otel_traces_total", "OpenTelemetry conditional sampling outcomes"),
            &["decision"],
        )
        .unwrap();

        let upstreams_healthy = IntGaugeVec::new(
            Opts::new("xenon_upstreams_healthy", "Health status of upstream servers (1=healthy, 0=unhealthy)"),
            &["upstream", "server"],
        )
        .unwrap();

        registry.register(Box::new(requests_total.clone())).unwrap();
        registry.register(Box::new(request_duration_seconds.clone())).unwrap();
        registry.register(Box::new(upstream_duration_seconds.clone())).unwrap();
        registry.register(Box::new(cache_requests_total.clone())).unwrap();
        registry.register(Box::new(waf_events_total.clone())).unwrap();
        registry.register(Box::new(bot_decisions_total.clone())).unwrap();
        registry.register(Box::new(ratelimit_blocked_total.clone())).unwrap();
        registry.register(Box::new(otel_traces_total.clone())).unwrap();
        registry.register(Box::new(upstreams_healthy.clone())).unwrap();

        Arc::new(Self {
            registry,
            requests_total,
            request_duration_seconds,
            upstream_duration_seconds,
            cache_requests_total,
            waf_events_total,
            bot_decisions_total,
            ratelimit_blocked_total,
            otel_traces_total,
            upstreams_healthy,
            total_requests_atomic: AtomicU64::new(0),
            total_errors_atomic: AtomicU64::new(0),
            waf_blocked_atomic: AtomicU64::new(0),
            waf_monitored_atomic: AtomicU64::new(0),
            bot_blocked_atomic: AtomicU64::new(0),
            bot_challenged_atomic: AtomicU64::new(0),
            cache_hits_atomic: AtomicU64::new(0),
            cache_stale_atomic: AtomicU64::new(0),
            cache_misses_atomic: AtomicU64::new(0),
            otel_sampled_atomic: AtomicU64::new(0),
            otel_dropped_atomic: AtomicU64::new(0),
        })
    }

    pub fn render_prometheus(&self) -> String {
        let encoder = TextEncoder::new();
        let families = self.registry.gather();
        let mut buf = Vec::with_capacity(8192);
        let _ = encoder.encode(&families, &mut buf);
        String::from_utf8_lossy(&buf).into_owned()
    }
}
