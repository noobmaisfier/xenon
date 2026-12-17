# Xenon — Production-Ready Pingora Reverse Proxy & WAF

Xenon is a high-performance reverse proxy and Web Application Firewall (WAF) built on the official **Cloudflare Pingora (`0.9.1`)** crates, **`libmodsecurity v3` + OWASP CRS v4**, **Redis**, and an embedded **React + Radix UI Dashboard**.

## Features

- **Reverse Proxy & Load Balancing (`pingora-proxy`, `pingora-load-balancing`, `pingora-ketama`)**: Host routing (exact & wildcard), Radix Tree `matchit`, regex matching, URL rewriting, `round_robin`, `weighted`, `ketama`, and `random` strategies, WebSocket (`101`) upgrades, automatic `gzip`/`brotli`/`zstd` compression, RFC 9110 `ETag` (`304 Not Modified`), IP CIDR ACLs, GeoIP country filtering, and per-route JWT / API Key authentication, plus active HTTP/TCP health checks and passive failover.
- **WAF `libmodsecurity v3` + OWASP CRS v4**:
  - Per-category toggles (`block` | `monitor` | `off` — PHP, Java, NoSQL MongoDB, and HTTP header injection can be disabled in one click) plus **dedicated per-category CRS Rule Explorer pages** with full rule details (`phase`, `targets`, `operator`, `transforms`, `tags`, raw `SecRule`) and per-rule overrides (`waf.rule_overrides`), as well as interactive **Paranoia Level (`PL1`–`PL4`)**, anomaly thresholds, and body limit settings.
  - **Granular Monitoring Mode** for noisy rules (`libinjection` SQLi `942100`, JSON SQLi, JSON Shell / Linux commands `932xxx`, OS file access / LFI `930xxx`) without disabling blocking on other rules.
  - **Per-endpoint Exclusions** (`path_exact`, `path_prefix`, `path_regex`, HTTP methods).
  - **3 Ways to Add Custom Rules**: simple YAML/UI rules (`custom_rules`), inline SecLang (`custom_seclang_before_crs` / `custom_seclang_after_crs`), and external `.conf` directories (`custom_rules_dir`).
- **Distributed Cache (`pingora-cache` Storage)**: L1 RAM (`moka` TinyLFU) + L2 Redis (`zstd` + `bincode`) + multi-node Pub/Sub invalidation, **Stale-While-Revalidate (SWR)**, **Stale-If-Error (SIE)**, **tag invalidation (`Surrogate-Key` / `Cache-Tag`)**, and exact URL / prefix / global purge.
- **Multi-Layer Bot Detection**: TLS/HTTP header fingerprinting, FCrDNS verification for good bots (Googlebot, Bingbot, Applebot, DuckDuckBot + spoofing rejection), velocity & behavior scoring, and self-hosted HMAC-signed **SHA-256 JS Proof-of-Work** challenge.
- **Rate Limiting (`pingora-limits`)**: ultra-fast local sliding window + optional distributed Redis backend.
- **Automatic TLS (`instant-acme` + Pingora OpenSSL `TlsAccept`)**: built-in Let's Encrypt HTTP-01 / DNS-01 webhook, automatic certificate renewal, and `self_signed` dev mode.
- **Observability & OpenTelemetry Conditional Sampling**: Prometheus `/metrics` + OTLP exporter capturing **100% of errors, slow requests, and WAF/Bot events**, and **5% of healthy requests**.
- **Embedded React + Radix UI Dashboard** on `:9090` (Argon2/JWT auth + scoped API keys, EN/FR i18n, Dark & Light themes, real-time Recharts analytics across Overview, WAF, Cache/Purge, Bot, Routes/Upstreams, an interactive **GeoIP World Map (`d3-geo` + `world-atlas`) & 3D Globe (`cobe`)**, and visual editors for Upstreams, Routes, Rate Limits, WAF, Compression/ETag, GeoIP & OTel custom headers) + **Zero-Downtime Hot-Reload** (`xenon.yaml` file watcher + `SIGHUP` + Admin API/UI). See [configuration.md](./configuration.md) for the complete reference.
- **Hardened Distroless Containers**: `xenon` runs on `gcr.io/distroless/cc-debian13:nonroot` (`UID 65532`, zero shell/package manager) and the demo backends run on `gcr.io/distroless/nodejs24-debian13:nonroot`.

## Quick Start (Docker Compose)

```bash
# Optional: customize host ports (XENON_HTTP_PORT, XENON_HTTPS_PORT, XENON_ADMIN_PORT, JAEGER_UI_PORT) or RUST_LOG
cp .env.example .env

docker compose up -d --build
```

- **HTTP Proxy**: `http://localhost:8080`
- **HTTPS Proxy (dev self-signed TLS)**: `https://localhost:8443`
- **Admin Dashboard & API**: `http://localhost:9090` (demo credentials: `admin` / `xenon-admin`, API key: `xnn_demo_purge_key_12345`)
- **Jaeger UI (OTel Traces)**: `http://localhost:16686`

## Tests

```bash
# Unit & integration tests (with real libmodsecurity v3 + OWASP CRS v4)
docker build --target test -t xenon:test .

# End-to-End tests against the full Docker Compose stack
./scripts/e2e-test.sh
```
