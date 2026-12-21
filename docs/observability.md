# Xenon Observability

Everything Xenon exposes to observe a deployment: logs, Prometheus metrics,
OpenTelemetry traces, events, timeseries history, the admin API and the
embedded dashboard.

> One port to remember: the admin listener (`server.admin_addr`, `:9090` by
> default) serves `/metrics`, `/healthz`, the API and the dashboard. Proxied
> traffic uses `server.http_addr` / `server.https_addr`.

## Overview

```
request ──► Pingora worker ──► XenonCtx (request_id, trace_id, stages, status…)
              │                    │
              │                    ├─► Prometheus metrics (counters/histograms/gauges)
              │                    ├─► event bus (WAF, bot, ACL, request traces) ──► dashboard SSE
              │                    ├─► OTel trace (conditional sampling)
              │                    └─► access log file (async writer)
              └─► /metrics  ◄── Prometheus scrape
```

## 1. Application logs

- Written with `tracing` to **stdout** (text format).
- Filter with `RUST_LOG`, default `info,pingora=warn`:
  ```bash
  RUST_LOG=info,xenon_proxy=debug,pingora=warn xenon run --config xenon.yaml
  ```
- No structured JSON output and no shipping to a collector: this is the known
  gap (see §10).

## 2. Access log

A nginx-style "combined" text log written by a dedicated writer thread (the
request path only enqueues; it never performs disk I/O).

```yaml
server:
  access_log:
    path: "/var/log/xenon/access.log"
    max_size_mb: 100    # rotate at that size (null = never)
    keep_files: 5       # access.log.1 … access.log.5
    min_status: null    # e.g. 400 = only log errors
```

Produced line:

```
127.0.0.1 - - [18/Dec/2026:14:31:23 +0000] "GET shop.example/items?page=2 HTTP/1.1" 200 - "-" "curl/8.24.0" rt=3ms route=main
```

| Field | Meaning |
|---|---|
| `127.0.0.1` | Real client IP (X-Forwarded-For honoured when the peer is trusted) |
| `[date]` | UTC timestamp |
| `"GET host/uri HTTP/1.1"` | Method, Host, full URI |
| `200` | Final status (early responses included: WAF, 429, maintenance…) |
| `-` | Response body bytes (not tracked) |
| `"-"` | Referer (not tracked) |
| `"curl/8.24.0"` | User-Agent |
| `rt=3ms` | Total duration |
| `route=main` | Matched route id (`unmatched` otherwise) |

Notes:
- Interpolated fields are escaped (quotes → apostrophes, control characters →
  spaces): a malicious URI cannot forge a log line.
- If the writer queue (4,096 lines) is full, the line is dropped and
  `xenon_access_log_dropped_total` is incremented.
- Rotation is built in; if you use `logrotate` instead, prefer `copytruncate`
  (the writer keeps the file open).

## 3. Prometheus metrics

`GET /metrics` on the admin listener, toggled by `telemetry.prometheus_enabled`
(default `true`).

| Metric | Type | Labels |
|---|---|---|
| `xenon_requests_total` | counter | `route`, `method`, `status` |
| `xenon_request_duration_seconds` | histogram | `route` |
| `xenon_upstream_duration_seconds` | histogram | `upstream` |
| `xenon_cache_requests_total` | counter | status (`hit`, `miss`, `stale`, `bypass`…) |
| `xenon_waf_events_total` | counter | `action` (`blocked`/`monitored`), `category`, `rule_id` |
| `xenon_bot_decisions_total` | counter | `action` (`allow`, `challenge`, `block`…) |
| `xenon_ratelimit_blocked_total` | counter | `route` |
| `xenon_otel_traces_total` | counter | `decision` (sampled/dropped outcome) |
| `xenon_upstreams_healthy` | gauge | `upstream`, `server` (1/0) |
| `xenon_certificate_expiry_seconds` | gauge | `source`, `domains` — **Unix timestamp** of expiry |
| `xenon_geoip_requests_total` | counter | `country`, `decision` |
| `xenon_ip_acl_blocked_total` | counter | `scope`, `reason` |
| `xenon_access_log_dropped_total` | counter | — |
| `xenon_store_dropped_total` | counter | — |

Internal atomic counters feed `/api/overview` (total requests, 5xx, WAF
blocked/monitored, bots blocked/challenged, cache hit/stale/miss, OTel traces
sampled/dropped, IP ACL).

## 4. OpenTelemetry traces

```yaml
telemetry:
  otel:
    enabled: false
    endpoint: "http://127.0.0.1:4318/v1/traces"
    service_name: "xenon"
    headers: {}                 # e.g. Authorization: Bearer ...
    conditional_sampling:
      always_sample_errors: true
      error_status_min: 500
      always_sample_waf_events: true
      always_sample_bot_blocks: true
      slow_request_threshold_ms: 500
      healthy_sample_rate: 0.05
```

- OTLP HTTP exporter; every request carries a W3C `traceparent` propagated to
  upstreams.

### Conditional sampling (tail-based)

The decision is made **at the end** of the request, once the outcome is known,
not at the start like a classic head sampler. During the request Xenon only
records lightweight `StageTiming` entries (name, start, end, attributes); at
the end `ConditionalSampler::decide` evaluates the full `RequestTraceRecord`
and OTel spans are materialized and exported **only if the trace is kept**.

Decision priority:

| # | Condition | Decision |
|---|---|---|
| 1 | status ≥ `error_status_min` (500) and `always_sample_errors` | kept (`sampled_error`) |
| 2 | WAF event (blocked or monitored) and `always_sample_waf_events` | kept (`sampled_waf`) |
| 3 | bot blocked/challenged and `always_sample_bot_blocks` | kept (`sampled_bot`) |
| 4 | duration ≥ `slow_request_threshold_ms` (500 ms) | kept (`sampled_slow`) |
| 5 | healthy traffic | kept if `hash(trace_id) < healthy_sample_rate` (5 %), else `dropped` |

The healthy draw is **deterministic**: 64 bits of the `trace_id` normalized to
[0,1], so the distribution is uniform and the same trace always gets the same
decision, with no state to store. Outcomes are counted in
`xenon_otel_traces_total{decision}`.

Trade-offs:
- latency percentiles computed from traces are biased (slow requests are
  over-represented) → use the Prometheus histograms for those;
- the decision is per service: in a multi-service chain Xenon may keep a
  trace another service drops;
- `healthy_sample_rate: 0` drops all healthy traffic, `1.0` keeps everything.

If the traces go through an OTel collector that also does tail sampling, the
two stages stack for the healthy baseline (e.g. 5 % × 10 % = 0.5 % effective),
while errors/WAF/slow traces stay at 100 %. Pick one stage for the baseline:
either Xenon's `healthy_sample_rate` or the collector's probabilistic policy.

## 5. Event bus, SQLite store and history

- In-memory event rings: request traces, WAF, bot, IP ACL.
- Live stream: `GET /api/events/stream` (SSE).
- **SQLite operational store** (`storage.enabled: true` by default):
  `<storage.data_dir>/xenon.db` (`/var/lib/xenon/xenon.db`, WAL mode, bounded
  queue `storage.queue_capacity`) stores:
  - `config_versions` — versioned YAML history for diff/rollback;
  - `audit_log` — admin actions and cache purges;
  - `security_events` — bounded raw WAF/bot/IP-ACL events (`retention_days` / `max_security_events`);
  - `security_hourly_stats` — compact hourly security aggregates (`stats_retention_days`);
  - `timeseries_buckets` — 1m/1h buckets (flushed every 60 s and on shutdown);
  - `kv_state` — overview counters snapshot hydrated on startup.
  Queue overflows increment `xenon_store_dropped_total`.
- **Fallback**: if `storage.enabled: false` or SQLite fails to open, Xenon falls
  back to `<storage.data_dir>/timeseries-history.json` (written atomically
  every 60 s and on shutdown).

## 6. Admin API (observability & storage)

| Endpoint | Content |
|---|---|
| `GET /healthz` | liveness |
| `GET /metrics` | Prometheus |
| `GET /api/overview` | aggregated counters (requests, errors, WAF, bots, cache) |
| `GET /api/events/stream` | live events over SSE |
| `GET /api/waf/status` · `/api/waf/rules` · `/api/waf/events` | WAF state, loaded rules, events |
| `GET /api/bot/stats` · `/api/bot/events` | bot summary and events |
| `GET /api/cache/stats` | L1/L2 cache |
| `GET /api/geoip/status` | per-country breakdown |
| `GET /api/ip-acl/status` · `/api/ip-acl/events` | IP ACL |
| `GET /api/tls/status` | loaded certificates + expiry |
| `GET /api/routes` · `/api/upstreams/health` | routes and backend health |
| `GET /api/security/stats` | SQLite hourly security aggregates |
| `GET /api/storage/status` | SQLite database size, row counts, retention, dropped writes |
| `GET /api/audit` | admin & cache-purge audit log (`config:read`) |
| `GET /api/config/history` · `/api/config/history/{id}` | config revision history (`config:read`) |

Admin authentication uses `admin.password_hash` (Argon2id PHC; when empty,
password login is disabled) and/or `admin.api_keys`. All read observability
endpoints above require `metrics:read` unless noted otherwise.

## 7. Dashboard

Embedded React interface on the admin listener: live charts (traffic, latency,
cache), WAF/bot/IP-ACL views, GeoIP map + 3D globe, storage/history/audit panel,
visual/YAML config editor with hot reload, EN/FR i18n.

## 8. Quick start

Only `/healthz` and `/metrics` are public (while `admin.enabled: true`): every
`/api/*` route requires admin authentication (API key `Authorization: Bearer …`
or `X-API-Key: …` with the required scope, e.g. `metrics:read`, or a JWT
session cookie).

```bash
# Metrics (public)
curl -s http://127.0.0.1:9090/metrics | grep '^xenon_'

# Summary (authenticated)
curl -s -H "Authorization: Bearer $XENON_API_KEY" http://127.0.0.1:9090/api/overview

# Live events (authenticated, SSE)
curl -N -H "Authorization: Bearer $XENON_API_KEY" http://127.0.0.1:9090/api/events/stream
```

Prometheus scrape:

```yaml
scrape_configs:
  - job_name: xenon
    static_configs:
      - targets: ["127.0.0.1:9090"]
    metrics_path: /metrics
```

PromQL examples:

```promql
# 5xx rate per route
sum by (route) (rate(xenon_requests_total{status=~"5.."}[5m]))

# p95 latency
histogram_quantile(0.95, sum by (le, route) (rate(xenon_request_duration_seconds_bucket[5m])))

# top WAF-blocking rules over 15 min
topk(10, sum by (rule_id) (rate(xenon_waf_events_total{action="blocked"}[15m])))

# certificate expiring within 14 days
xenon_certificate_expiry_seconds - time() < 14 * 24 * 3600

# access-log lines being dropped
rate(xenon_access_log_dropped_total[5m]) > 0
```

## 9. Best practices

- Scrape the admin listener internally only (it also serves the write API).
- Alert on: `xenon_certificate_expiry_seconds` (14 d), 5xx rate,
  `xenon_upstreams_healthy == 0`, `xenon_access_log_dropped_total`, Redis
  saturation when used.
- Keep labels bounded: `rule_id`/`route` come from configuration, not from the
  client, so cardinality stays controlled.
- Keep `RUST_LOG` at `info` in production: `debug` on `pingora` is very noisy.

## 10. Known limits / roadmap

- Application logs: no structured JSON, no export to Loki/ES/Fluent.
- No replayable request/response forensic capture yet (TODO).
- No Grafana dashboards or alert rules shipped.
- `xenon_certificate_expiry_seconds` holds a Unix timestamp despite its
  `_seconds` suffix (to be renamed `_timestamp_seconds` eventually).
