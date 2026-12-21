use crate::metrics::XenonMetrics;
use crate::sampler::{ConditionalSampler, RequestTraceRecord, SampleDecision};
use arc_swap::ArcSwap;
use opentelemetry::trace::{
    Span, SpanContext, SpanId, Status, TraceContextExt, TraceFlags, TraceId, TraceState, Tracer,
    TracerProvider,
};
use opentelemetry::{Context, KeyValue};
use opentelemetry_otlp::{Protocol, WithExportConfig, WithHttpConfig};
use opentelemetry_sdk::trace::SdkTracerProvider;
use opentelemetry_sdk::Resource;
use std::collections::HashMap;
use std::sync::Arc;
use tracing::{info, warn};
use xenon_config::OtelConfig;

/// Tail-sampled OpenTelemetry OTLP exporter.
/// Only builds and exports OTel spans for requests selected by `ConditionalSampler`.
pub struct ConditionalOtelExporter {
    config: ArcSwap<OtelConfig>,
    provider: parking_lot::RwLock<Option<SdkTracerProvider>>,
    metrics: Arc<XenonMetrics>,
}

impl ConditionalOtelExporter {
    pub fn new(initial: OtelConfig, metrics: Arc<XenonMetrics>) -> Arc<Self> {
        let exporter = Arc::new(Self {
            config: ArcSwap::from_pointee(initial.clone()),
            provider: parking_lot::RwLock::new(None),
            metrics,
        });
        exporter.reconfigure(&initial);
        exporter
    }

    pub fn reconfigure(&self, cfg: &OtelConfig) {
        let prev = self.config.load_full();
        let needs_rebuild = self.provider.read().is_none()
            || prev.enabled != cfg.enabled
            || prev.endpoint != cfg.endpoint
            || prev.service_name != cfg.service_name
            || prev.headers != cfg.headers;

        self.config.store(Arc::new(cfg.clone()));

        if !needs_rebuild {
            return;
        }

        let old_provider = self.provider.write().take();
        if let Some(old) = old_provider {
            // Drop the write lock before blocking HTTP flush/shutdown so request threads never stall.
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn_blocking(move || {
                    let _ = old.shutdown();
                });
            } else {
                let _ = old.shutdown();
            }
        }

        if !cfg.enabled {
            return;
        }

        let endpoint = normalize_otlp_traces_endpoint(&cfg.endpoint);
        let mut builder = opentelemetry_otlp::SpanExporter::builder()
            .with_http()
            .with_protocol(Protocol::HttpBinary)
            .with_endpoint(endpoint.clone());
        if !cfg.headers.is_empty() {
            let hdrs: HashMap<String, String> =
                cfg.headers.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
            builder = builder.with_headers(hdrs);
        }
        match builder.build() {
            Ok(span_exporter) => {
                let resource = Resource::builder()
                    .with_service_name(cfg.service_name.clone())
                    .build();
                let provider = SdkTracerProvider::builder()
                    .with_batch_exporter(span_exporter)
                    .with_resource(resource)
                    .build();
                *self.provider.write() = Some(provider);
                info!(endpoint = %endpoint, "Initialized OpenTelemetry conditional OTLP exporter");
            }
            Err(e) => {
                warn!(error = %e, endpoint = %endpoint, "Failed to initialize OpenTelemetry OTLP exporter");
            }
        }
    }

    /// Evaluate conditional sampling on the completed request and export spans if kept.
    pub fn record_request(&self, record: &RequestTraceRecord) -> SampleDecision {
        let cfg = self.config.load();
        if !cfg.enabled {
            return SampleDecision::Dropped;
        }
        let decision = ConditionalSampler::decide(record, &cfg.conditional_sampling);
        self.metrics
            .otel_traces_total
            .with_label_values(&[decision.as_str()])
            .inc();

        if !decision.is_sampled() {
            self.metrics
                .otel_dropped_atomic
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            return decision;
        }

        self.metrics
            .otel_sampled_atomic
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);

        let provider_guard = self.provider.read();
        let Some(provider) = provider_guard.as_ref() else {
            return decision;
        };

        let tracer = provider.tracer("xenon-proxy");
        let trace_id = TraceId::from_bytes(record.trace_id_bytes);
        let root_parent_span_id =
            SpanId::from_bytes(record.trace_id_bytes[0..8].try_into().unwrap_or([1; 8]));

        let incoming_ctx = Context::new().with_remote_span_context(SpanContext::new(
            trace_id,
            root_parent_span_id,
            TraceFlags::SAMPLED,
            true,
            TraceState::default(),
        ));

        let mut root = tracer
            .span_builder(format!("{} {}", record.method, record.route_id))
            .with_start_time(record.start_time)
            .with_attributes(vec![
                KeyValue::new("http.request.method", record.method.clone()),
                KeyValue::new("url.path", record.path.clone()),
                KeyValue::new("server.address", record.host.clone()),
                KeyValue::new("http.response.status_code", record.status as i64),
                KeyValue::new("client.address", record.client_ip.clone()),
                KeyValue::new("xenon.route", record.route_id.clone()),
                KeyValue::new("xenon.request_id", record.request_id.clone()),
                KeyValue::new("xenon.cache.status", record.cache_status.clone()),
                KeyValue::new("xenon.waf.event", record.has_waf_event),
                KeyValue::new("xenon.waf.blocked", record.waf_blocked),
                KeyValue::new("xenon.bot.actioned", record.bot_blocked_or_challenged),
                KeyValue::new("xenon.otel.sample_reason", decision.as_str()),
                KeyValue::new("xenon.duration_ms", record.total_ms as i64),
            ])
            .start_with_context(&tracer, &incoming_ctx);

        if record.status >= 500 {
            root.set_status(Status::error(format!("HTTP {}", record.status)));
        }
        let root_sc = root.span_context().clone();
        root.end_with_timestamp(record.end_time);

        let parent_ctx = Context::new().with_remote_span_context(root_sc);

        for stage in &record.stages {
            let attrs: Vec<KeyValue> = stage
                .attributes
                .iter()
                .map(|(k, v)| KeyValue::new(*k, v.clone()))
                .collect();
            let mut child = tracer
                .span_builder(stage.name)
                .with_start_time(stage.start)
                .with_attributes(attrs)
                .start_with_context(&tracer, &parent_ctx);
            child.end_with_timestamp(stage.end);
        }

        decision
    }

    pub fn shutdown(&self) {
        if let Some(p) = self.provider.write().take() {
            let _ = p.shutdown();
        }
    }
}

fn normalize_otlp_traces_endpoint(raw: &str) -> String {
    let trimmed = raw.trim_end_matches('/');
    if trimmed.ends_with("/v1/traces") {
        trimmed.to_string()
    } else {
        format!("{trimmed}/v1/traces")
    }
}
