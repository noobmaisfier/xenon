use prometheus::{
    core::Collector, Encoder, HistogramOpts, HistogramVec, IntCounter, IntCounterVec, IntGaugeVec,
    Opts, Registry, TextEncoder,
};
use serde::Serialize;
use std::collections::BTreeMap;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, OnceLock};

#[derive(Debug, Clone, Serialize)]
pub struct WafCategoryCount {
    pub category: String,
    pub blocked: u64,
    pub monitored: u64,
    pub total: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct WafRuleCount {
    pub rule_id: String,
    pub category: String,
    pub blocked: u64,
    pub monitored: u64,
    pub total: u64,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct WafMetricsSummary {
    pub total_blocked: u64,
    pub total_monitored: u64,
    pub by_category: Vec<WafCategoryCount>,
    pub top_rules: Vec<WafRuleCount>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BotActionCount {
    pub action: String,
    pub count: u64,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct BotMetricsSummary {
    pub total_evaluated: u64,
    pub by_action: Vec<BotActionCount>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RouteTrafficCount {
    pub route: String,
    pub requests: u64,
    pub errors_4xx: u64,
    pub errors_5xx: u64,
    pub rate_limited: u64,
    pub avg_latency_ms: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct UpstreamTrafficCount {
    pub upstream: String,
    pub requests: u64,
    pub avg_latency_ms: f64,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct TrafficMetricsSummary {
    pub by_route: Vec<RouteTrafficCount>,
    pub by_upstream: Vec<UpstreamTrafficCount>,
}

#[derive(Debug, Clone, Serialize)]
pub struct GeoIpCountryCount {
    pub country: String,
    pub allowed: u64,
    pub blocked: u64,
    pub total: u64,
}

#[derive(Debug, Clone, Serialize, serde::Deserialize, Default)]
pub struct OverviewCountersSnapshot {
    pub total_requests: u64,
    pub total_errors: u64,
    pub waf_blocked: u64,
    pub waf_monitored: u64,
    pub bot_blocked: u64,
    pub bot_challenged: u64,
    pub cache_hits: u64,
    pub cache_stale: u64,
    pub cache_misses: u64,
    pub otel_sampled: u64,
    pub otel_dropped: u64,
    pub ip_acl_blocked_global: u64,
    pub ip_acl_blocked_route: u64,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct GeoIpMetricsSummary {
    pub total_allowed: u64,
    pub total_blocked: u64,
    pub by_country: Vec<GeoIpCountryCount>,
}

/// Process-wide access-log drop counter.
///
/// The access-log writer has no handle on a `XenonMetrics` instance (it only
/// sees the server config), so the counter is a singleton: the writer
/// increments it and every `XenonMetrics` registry exposes the same series at
/// `/metrics`.
pub fn access_log_dropped_counter() -> &'static IntCounter {
    static COUNTER: OnceLock<IntCounter> = OnceLock::new();
    COUNTER.get_or_init(|| {
        IntCounter::with_opts(Opts::new(
            "xenon_access_log_dropped_total",
            "Access log lines dropped because the writer queue was full",
        ))
        .unwrap()
    })
}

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
    pub certificate_expiry_seconds: IntGaugeVec,
    pub geoip_requests_total: IntCounterVec,
    pub ip_acl_blocked_total: IntCounterVec,
    pub access_log_dropped_total: IntCounter,
    pub store_dropped_total: IntCounter,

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
    pub ip_acl_blocked_global_atomic: AtomicU64,
    pub ip_acl_blocked_route_atomic: AtomicU64,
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

        let certificate_expiry_seconds = IntGaugeVec::new(
            Opts::new(
                "xenon_certificate_expiry_seconds",
                "TLS certificate expiry as a Unix timestamp",
            ),
            &["source", "domains"],
        )
        .unwrap();

        let geoip_requests_total = IntCounterVec::new(
            Opts::new("xenon_geoip_requests_total", "GeoIP lookups by country and decision"),
            &["country", "decision"],
        )
        .unwrap();

        let ip_acl_blocked_total = IntCounterVec::new(
            Opts::new("xenon_ip_acl_blocked_total", "Requests blocked by IP ACL policy"),
            &["scope", "reason"],
        )
        .unwrap();

        let access_log_dropped_total = access_log_dropped_counter().clone();
        let store_dropped_total = IntCounter::with_opts(Opts::new(
            "xenon_store_dropped_total",
            "SQLite operational store writes dropped because the writer queue was full",
        ))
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
        registry.register(Box::new(certificate_expiry_seconds.clone())).unwrap();
        registry.register(Box::new(geoip_requests_total.clone())).unwrap();
        registry.register(Box::new(ip_acl_blocked_total.clone())).unwrap();
        registry.register(Box::new(access_log_dropped_total.clone())).unwrap();
        registry.register(Box::new(store_dropped_total.clone())).unwrap();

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
            certificate_expiry_seconds,
            geoip_requests_total,
            ip_acl_blocked_total,
            access_log_dropped_total,
            store_dropped_total,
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
            ip_acl_blocked_global_atomic: AtomicU64::new(0),
            ip_acl_blocked_route_atomic: AtomicU64::new(0),
        })
    }

    pub fn render_prometheus(&self) -> String {
        let encoder = TextEncoder::new();
        let families = self.registry.gather();
        let mut buf = Vec::with_capacity(8192);
        let _ = encoder.encode(&families, &mut buf);
        String::from_utf8_lossy(&buf).into_owned()
    }

    pub fn snapshot_overview_counters(&self) -> OverviewCountersSnapshot {
        use std::sync::atomic::Ordering;
        OverviewCountersSnapshot {
            total_requests: self.total_requests_atomic.load(Ordering::Relaxed),
            total_errors: self.total_errors_atomic.load(Ordering::Relaxed),
            waf_blocked: self.waf_blocked_atomic.load(Ordering::Relaxed),
            waf_monitored: self.waf_monitored_atomic.load(Ordering::Relaxed),
            bot_blocked: self.bot_blocked_atomic.load(Ordering::Relaxed),
            bot_challenged: self.bot_challenged_atomic.load(Ordering::Relaxed),
            cache_hits: self.cache_hits_atomic.load(Ordering::Relaxed),
            cache_stale: self.cache_stale_atomic.load(Ordering::Relaxed),
            cache_misses: self.cache_misses_atomic.load(Ordering::Relaxed),
            otel_sampled: self.otel_sampled_atomic.load(Ordering::Relaxed),
            otel_dropped: self.otel_dropped_atomic.load(Ordering::Relaxed),
            ip_acl_blocked_global: self.ip_acl_blocked_global_atomic.load(Ordering::Relaxed),
            ip_acl_blocked_route: self.ip_acl_blocked_route_atomic.load(Ordering::Relaxed),
        }
    }

    pub fn restore_overview_counters(&self, snap: &OverviewCountersSnapshot) {
        use std::sync::atomic::Ordering;
        self.total_requests_atomic.store(snap.total_requests, Ordering::Relaxed);
        self.total_errors_atomic.store(snap.total_errors, Ordering::Relaxed);
        self.waf_blocked_atomic.store(snap.waf_blocked, Ordering::Relaxed);
        self.waf_monitored_atomic.store(snap.waf_monitored, Ordering::Relaxed);
        self.bot_blocked_atomic.store(snap.bot_blocked, Ordering::Relaxed);
        self.bot_challenged_atomic.store(snap.bot_challenged, Ordering::Relaxed);
        self.cache_hits_atomic.store(snap.cache_hits, Ordering::Relaxed);
        self.cache_stale_atomic.store(snap.cache_stale, Ordering::Relaxed);
        self.cache_misses_atomic.store(snap.cache_misses, Ordering::Relaxed);
        self.otel_sampled_atomic.store(snap.otel_sampled, Ordering::Relaxed);
        self.otel_dropped_atomic.store(snap.otel_dropped, Ordering::Relaxed);
        self.ip_acl_blocked_global_atomic
            .store(snap.ip_acl_blocked_global, Ordering::Relaxed);
        self.ip_acl_blocked_route_atomic
            .store(snap.ip_acl_blocked_route, Ordering::Relaxed);
    }

    /// Aggregate cumulative WAF detections by category and rule ID from Prometheus counters.
    pub fn waf_summary(&self) -> WafMetricsSummary {
        let mut cat_map: BTreeMap<String, (u64, u64)> = BTreeMap::new();
        let mut rule_map: BTreeMap<(String, String), (u64, u64)> = BTreeMap::new();
        let mut total_blocked = 0u64;
        let mut total_monitored = 0u64;

        for family in self.waf_events_total.collect() {
            for metric in family.get_metric() {
                let val = metric.get_counter().value.unwrap_or(0.0) as u64;
                if val == 0 {
                    continue;
                }
                let mut action = "";
                let mut category = "";
                let mut rule_id = "";
                for lp in metric.get_label() {
                    match lp.name() {
                        "action" => action = lp.value(),
                        "category" => category = lp.value(),
                        "rule_id" => rule_id = lp.value(),
                        _ => {}
                    }
                }
                let is_blocked = action == "blocked";
                let cat_entry = cat_map.entry(category.to_string()).or_insert((0, 0));
                let rule_entry = rule_map
                    .entry((rule_id.to_string(), category.to_string()))
                    .or_insert((0, 0));
                if is_blocked {
                    cat_entry.0 += val;
                    rule_entry.0 += val;
                    total_blocked += val;
                } else {
                    cat_entry.1 += val;
                    rule_entry.1 += val;
                    total_monitored += val;
                }
            }
        }

        let mut by_category: Vec<WafCategoryCount> = cat_map
            .into_iter()
            .map(|(category, (blocked, monitored))| WafCategoryCount {
                category,
                blocked,
                monitored,
                total: blocked + monitored,
            })
            .collect();
        by_category.sort_by(|a, b| b.total.cmp(&a.total).then_with(|| a.category.cmp(&b.category)));

        let mut top_rules: Vec<WafRuleCount> = rule_map
            .into_iter()
            .map(|((rule_id, category), (blocked, monitored))| WafRuleCount {
                rule_id,
                category,
                blocked,
                monitored,
                total: blocked + monitored,
            })
            .collect();
        top_rules.sort_by(|a, b| b.total.cmp(&a.total).then_with(|| a.rule_id.cmp(&b.rule_id)));
        top_rules.truncate(25);

        WafMetricsSummary {
            total_blocked,
            total_monitored,
            by_category,
            top_rules,
        }
    }

    /// Aggregate cumulative bot decisions by action (`allow`, `verified_bot`, `monitor`, `challenge`, `block`).
    pub fn bot_summary(&self) -> BotMetricsSummary {
        let mut by_action_map: BTreeMap<String, u64> = BTreeMap::new();
        let mut total_evaluated = 0u64;
        for family in self.bot_decisions_total.collect() {
            for metric in family.get_metric() {
                let val = metric.get_counter().value.unwrap_or(0.0) as u64;
                if val == 0 {
                    continue;
                }
                let action = metric
                    .get_label()
                    .iter()
                    .find(|lp| lp.name() == "action")
                    .map(|lp| lp.value())
                    .unwrap_or("unknown");
                *by_action_map.entry(action.to_string()).or_insert(0) += val;
                total_evaluated += val;
            }
        }
        let mut by_action: Vec<BotActionCount> = by_action_map
            .into_iter()
            .map(|(action, count)| BotActionCount { action, count })
            .collect();
        by_action.sort_by(|a, b| b.count.cmp(&a.count));
        BotMetricsSummary {
            total_evaluated,
            by_action,
        }
    }

    /// Aggregate per-route and per-upstream traffic & average latency from Prometheus counters/histograms.
    pub fn traffic_summary(&self) -> TrafficMetricsSummary {
        let mut route_map: BTreeMap<String, (u64, u64, u64, u64, f64, u64)> = BTreeMap::new();
        // tuple: (requests, errors_4xx, errors_5xx, rate_limited, dur_sum_s, dur_cnt)
        for family in self.requests_total.collect() {
            for metric in family.get_metric() {
                let val = metric.get_counter().value.unwrap_or(0.0) as u64;
                if val == 0 {
                    continue;
                }
                let mut route = "";
                let mut status_num = 0u16;
                for lp in metric.get_label() {
                    match lp.name() {
                        "route" => route = lp.value(),
                        "status" => status_num = lp.value().parse::<u16>().unwrap_or(0),
                        _ => {}
                    }
                }
                let entry = route_map.entry(route.to_string()).or_insert((0, 0, 0, 0, 0.0, 0));
                entry.0 += val;
                if (400..500).contains(&status_num) {
                    entry.1 += val;
                } else if status_num >= 500 {
                    entry.2 += val;
                }
            }
        }
        for family in self.ratelimit_blocked_total.collect() {
            for metric in family.get_metric() {
                let val = metric.get_counter().value.unwrap_or(0.0) as u64;
                if val == 0 {
                    continue;
                }
                let route = metric
                    .get_label()
                    .iter()
                    .find(|lp| lp.name() == "route")
                    .map(|lp| lp.value())
                    .unwrap_or("unmatched");
                let entry = route_map.entry(route.to_string()).or_insert((0, 0, 0, 0, 0.0, 0));
                entry.3 += val;
            }
        }
        for family in self.request_duration_seconds.collect() {
            for metric in family.get_metric() {
                let h = metric.get_histogram();
                let cnt = h.get_sample_count();
                let sum = h.get_sample_sum();
                let route = metric
                    .get_label()
                    .iter()
                    .find(|lp| lp.name() == "route")
                    .map(|lp| lp.value())
                    .unwrap_or("unmatched");
                let entry = route_map.entry(route.to_string()).or_insert((0, 0, 0, 0, 0.0, 0));
                entry.4 += sum;
                entry.5 += cnt;
            }
        }

        let mut by_route: Vec<RouteTrafficCount> = route_map
            .into_iter()
            .map(|(route, (requests, errors_4xx, errors_5xx, rate_limited, sum_s, cnt))| {
                let avg_latency_ms = if cnt > 0 {
                    ((sum_s / (cnt as f64)) * 1000.0 * 100.0).round() / 100.0
                } else {
                    0.0
                };
                RouteTrafficCount {
                    route,
                    requests,
                    errors_4xx,
                    errors_5xx,
                    rate_limited,
                    avg_latency_ms,
                }
            })
            .collect();
        by_route.sort_by(|a, b| b.requests.cmp(&a.requests));

        let mut upstream_map: BTreeMap<String, (u64, f64)> = BTreeMap::new();
        for family in self.upstream_duration_seconds.collect() {
            for metric in family.get_metric() {
                let h = metric.get_histogram();
                let cnt = h.get_sample_count();
                let sum = h.get_sample_sum();
                let upstream = metric
                    .get_label()
                    .iter()
                    .find(|lp| lp.name() == "upstream")
                    .map(|lp| lp.value())
                    .unwrap_or("unknown");
                let entry = upstream_map.entry(upstream.to_string()).or_insert((0, 0.0));
                entry.0 += cnt;
                entry.1 += sum;
            }
        }
        let mut by_upstream: Vec<UpstreamTrafficCount> = upstream_map
            .into_iter()
            .map(|(upstream, (requests, sum_s))| {
                let avg_latency_ms = if requests > 0 {
                    ((sum_s / (requests as f64)) * 1000.0 * 100.0).round() / 100.0
                } else {
                    0.0
                };
                UpstreamTrafficCount {
                    upstream,
                    requests,
                    avg_latency_ms,
                }
            })
            .collect();
        by_upstream.sort_by(|a, b| b.requests.cmp(&a.requests));

        TrafficMetricsSummary {
            by_route,
            by_upstream,
        }
    }

    /// Aggregate GeoIP lookups by country and decision (`allowed`, `blocked`).
    pub fn geoip_summary(&self) -> GeoIpMetricsSummary {
        let mut map: BTreeMap<String, (u64, u64)> = BTreeMap::new();
        let mut total_allowed = 0u64;
        let mut total_blocked = 0u64;
        for family in self.geoip_requests_total.collect() {
            for metric in family.get_metric() {
                let val = metric.get_counter().value.unwrap_or(0.0) as u64;
                if val == 0 {
                    continue;
                }
                let mut country = "UNKNOWN";
                let mut decision = "allowed";
                for lp in metric.get_label() {
                    match lp.name() {
                        "country" => country = lp.value(),
                        "decision" => decision = lp.value(),
                        _ => {}
                    }
                }
                let entry = map.entry(country.to_string()).or_insert((0, 0));
                if decision == "blocked" {
                    entry.1 += val;
                    total_blocked += val;
                } else {
                    entry.0 += val;
                    total_allowed += val;
                }
            }
        }
        let mut by_country: Vec<GeoIpCountryCount> = map
            .into_iter()
            .map(|(country, (allowed, blocked))| GeoIpCountryCount {
                country,
                allowed,
                blocked,
                total: allowed + blocked,
            })
            .collect();
        by_country.sort_by(|a, b| b.total.cmp(&a.total).then_with(|| a.country.cmp(&b.country)));
        GeoIpMetricsSummary {
            total_allowed,
            total_blocked,
            by_country,
        }
    }
}
