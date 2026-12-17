use std::time::SystemTime;
use xenon_config::ConditionalSamplingConfig;

/// Outcome of the tail-based conditional OpenTelemetry sampler.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SampleDecision {
    SampledError,
    SampledSlow,
    SampledWaf,
    SampledBot,
    SampledHealthy,
    Dropped,
}

impl SampleDecision {
    pub fn is_sampled(self) -> bool {
        !matches!(self, Self::Dropped)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::SampledError => "sampled_error",
            Self::SampledSlow => "sampled_slow",
            Self::SampledWaf => "sampled_waf",
            Self::SampledBot => "sampled_bot",
            Self::SampledHealthy => "sampled_healthy",
            Self::Dropped => "dropped",
        }
    }
}

/// Lightweight per-stage span timing captured during a request without allocating full OTel spans
/// until the tail sampler decides to keep the trace.
#[derive(Debug, Clone)]
pub struct StageTiming {
    pub name: &'static str,
    pub start: SystemTime,
    pub end: SystemTime,
    pub attributes: Vec<(&'static str, String)>,
}

/// Complete request summary evaluated by `ConditionalSampler` at the end of a request.
#[derive(Debug, Clone)]
pub struct RequestTraceRecord {
    pub trace_id_bytes: [u8; 16],
    pub request_id: String,
    pub method: String,
    pub path: String,
    pub host: String,
    pub route_id: String,
    pub upstream: Option<String>,
    pub client_ip: String,
    pub status: u16,
    pub start_time: SystemTime,
    pub end_time: SystemTime,
    pub total_ms: u64,
    pub has_waf_event: bool,
    pub waf_blocked: bool,
    pub bot_blocked_or_challenged: bool,
    pub cache_status: String,
    pub stages: Vec<StageTiming>,
}

/// Tail-based conditional sampler:
/// 1) 100% of error requests (status >= error_status_min)
/// 2) 100% of WAF events (blocked or monitored)
/// 3) 100% of Bot blocks/challenges
/// 4) 100% of slow requests (total_ms >= slow_request_threshold_ms)
/// 5) Configured fraction (e.g. 5%) of healthy fast requests via deterministic trace-id hashing.
pub struct ConditionalSampler;

impl ConditionalSampler {
    pub fn decide(record: &RequestTraceRecord, cfg: &ConditionalSamplingConfig) -> SampleDecision {
        if cfg.always_sample_errors && record.status >= cfg.error_status_min {
            return SampleDecision::SampledError;
        }
        if cfg.always_sample_waf_events && record.has_waf_event {
            return SampleDecision::SampledWaf;
        }
        if cfg.always_sample_bot_blocks && record.bot_blocked_or_challenged {
            return SampleDecision::SampledBot;
        }
        if record.total_ms >= cfg.slow_request_threshold_ms {
            return SampleDecision::SampledSlow;
        }

        let rate = cfg.healthy_sample_rate.clamp(0.0, 1.0);
        if rate <= 0.0 {
            return SampleDecision::Dropped;
        }
        if rate >= 1.0 {
            return SampleDecision::SampledHealthy;
        }

        // Deterministic uniform hash over the low 64 bits of trace_id
        let v = u64::from_le_bytes(record.trace_id_bytes[8..16].try_into().unwrap_or([0; 8]));
        let normalized = (v as f64) / (u64::MAX as f64);
        if normalized < rate {
            SampleDecision::SampledHealthy
        } else {
            SampleDecision::Dropped
        }
    }
}
