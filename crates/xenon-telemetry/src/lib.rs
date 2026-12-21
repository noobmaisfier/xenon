pub mod event_bus;
pub mod metrics;
pub mod otel;
pub mod sampler;

pub use event_bus::{
    BotEventRecord, EventBus, EventPersistSink, IpAclEventRecord, LiveEvent, PurgeEventRecord,
    RequestSummaryEvent, TimeseriesBucket, WafEventRecord,
};
pub use metrics::{
    BotActionCount, BotMetricsSummary, GeoIpCountryCount, GeoIpMetricsSummary,
    OverviewCountersSnapshot, RouteTrafficCount, TrafficMetricsSummary, UpstreamTrafficCount,
    WafCategoryCount, WafMetricsSummary, WafRuleCount, XenonMetrics,
};
pub use otel::ConditionalOtelExporter;
pub use sampler::{ConditionalSampler, RequestTraceRecord, SampleDecision, StageTiming};

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::SystemTime;
    use xenon_config::ConditionalSamplingConfig;

    fn make_record(status: u16, total_ms: u64, has_waf: bool, bot: bool, seed: u64) -> RequestTraceRecord {
        let mut trace_id_bytes = [0u8; 16];
        trace_id_bytes[8..16].copy_from_slice(&seed.to_le_bytes());
        RequestTraceRecord {
            trace_id_bytes,
            request_id: format!("req-{seed}"),
            method: "GET".to_string(),
            path: "/items".to_string(),
            host: "localhost".to_string(),
            route_id: "default".to_string(),
            upstream: Some("demo".to_string()),
            client_ip: "127.0.0.1".to_string(),
            status,
            start_time: SystemTime::now(),
            end_time: SystemTime::now(),
            total_ms,
            has_waf_event: has_waf,
            waf_blocked: false,
            bot_blocked_or_challenged: bot,
            cache_status: "MISS".to_string(),
            stages: Vec::new(),
        }
    }

    #[test]
    fn conditional_sampler_keeps_all_errors_slow_waf_and_samples_5_percent_healthy() {
        let cfg = ConditionalSamplingConfig {
            always_sample_errors: true,
            error_status_min: 500,
            always_sample_waf_events: true,
            always_sample_bot_blocks: true,
            slow_request_threshold_ms: 500,
            healthy_sample_rate: 0.05,
        };

        assert_eq!(
            ConditionalSampler::decide(&make_record(502, 10, false, false, 1), &cfg),
            SampleDecision::SampledError
        );
        assert_eq!(
            ConditionalSampler::decide(&make_record(200, 650, false, false, 2), &cfg),
            SampleDecision::SampledSlow
        );
        assert_eq!(
            ConditionalSampler::decide(&make_record(200, 12, true, false, 3), &cfg),
            SampleDecision::SampledWaf
        );
        assert_eq!(
            ConditionalSampler::decide(&make_record(403, 5, false, true, 4), &cfg),
            SampleDecision::SampledBot
        );

        let mut sampled = 0usize;
        let total = 10_000usize;
        for i in 0..total {
            // Spread 64-bit space uniformly with splitmix64-like multiplier
            let hashed = (i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
            let dec = ConditionalSampler::decide(&make_record(200, 15, false, false, hashed), &cfg);
            if dec == SampleDecision::SampledHealthy {
                sampled += 1;
            } else {
                assert_eq!(dec, SampleDecision::Dropped);
            }
        }
        let ratio = (sampled as f64) / (total as f64);
        assert!(
            (0.035..=0.065).contains(&ratio),
            "expected ~5% healthy sampling, got {ratio:.4}"
        );
    }

    #[test]
    fn waf_summary_aggregates_by_category_and_rule() {
        let m = XenonMetrics::new();
        m.waf_events_total.with_label_values(&["blocked", "xss", "941100"]).inc_by(5);
        m.waf_events_total.with_label_values(&["monitored", "sqli", "942100"]).inc_by(3);
        m.waf_events_total.with_label_values(&["blocked", "sqli", "942140"]).inc_by(2);

        let sum = m.waf_summary();
        assert_eq!(sum.total_blocked, 7);
        assert_eq!(sum.total_monitored, 3);
        assert_eq!(sum.by_category.len(), 2);
        assert_eq!(sum.top_rules[0].rule_id, "941100");
        assert_eq!(sum.top_rules[0].blocked, 5);

        m.bot_decisions_total.with_label_values(&["allow"]).inc_by(10);
        m.bot_decisions_total.with_label_values(&["block"]).inc_by(2);
        let bsum = m.bot_summary();
        assert_eq!(bsum.total_evaluated, 12);

        m.requests_total.with_label_values(&["api", "GET", "200"]).inc_by(8);
        m.requests_total.with_label_values(&["api", "GET", "502"]).inc_by(2);
        m.request_duration_seconds.with_label_values(&["api"]).observe(0.05);
        m.upstream_duration_seconds.with_label_values(&["pool_a"]).observe(0.02);
        let tsum = m.traffic_summary();
        assert_eq!(tsum.by_route[0].requests, 10);
        assert_eq!(tsum.by_route[0].errors_5xx, 2);
        assert_eq!(tsum.by_upstream[0].upstream, "pool_a");

        m.geoip_requests_total.with_label_values(&["FR", "allowed"]).inc_by(7);
        m.geoip_requests_total.with_label_values(&["KP", "blocked"]).inc_by(1);
        let gsum = m.geoip_summary();
        assert_eq!(gsum.total_allowed, 7);
        assert_eq!(gsum.total_blocked, 1);
    }
}
