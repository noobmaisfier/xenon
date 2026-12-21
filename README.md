<div align="center">
  <img src="./assets/logo.svg" alt="Xenon Plasma Logo" width="150" height="150" />
  <h1>Xenon — High-Performance Pingora Reverse Proxy &amp; WAF</h1>
</div>

Xenon is a high-performance reverse proxy and Web Application Firewall (WAF) built on the official **Cloudflare Pingora (`0.9.1`)** crates, **`zentinel-modsec` (pure-Rust SecLang engine) + OWASP CRS v4**, optional **Redis**, and an embedded **React + Radix UI Dashboard**.

<div align="center">
  <img src="./assets/dashboard-demo.webp" alt="Xenon admin dashboard tour" width="900" />
</div>

## Features

- **Reverse Proxy & Load Balancing**: Host/Radix/regex routing, URL rewriting, static file serving (`static_root`, `Range`/`ETag`), load balancing (`round_robin`, `weighted`, `ketama`, `random`, `least_conn`), WebSockets, health checks, `gzip`/`brotli`/`zstd` compression, and RFC 9110 `ETag`.
- **WAF (`zentinel-modsec` + OWASP CRS v4)**: Per-category and per-rule toggles (`block` | `monitor` | `off`), Paranoia Level (`PL1`–`PL4`), anomaly thresholds, endpoint exclusions, and custom YAML/SecLang rules.
- **Distributed Cache**: L1 RAM (`moka`) + L2 Redis (`zstd`) with Pub/Sub invalidation, SWR/SIE, and URL/prefix/tag (`Surrogate-Key` / `Cache-Tag`) purge.
- **Traffic Security & ACLs**: Bot detection (fingerprinting, FCrDNS, SHA-256 JS Proof-of-Work), IP CIDR allow/deny ACLs, GeoIP country filtering, per-route JWT/API Key/**HTTP Basic** auth, forced HTTPS redirects, and sliding-window rate limiting keyed by IP, route, header, cookie, query parameter or country.
- **Automatic TLS**: Built-in Let's Encrypt ACME (HTTP-01 / DNS-01 with native Cloudflare or manual providers and zone discovery, custom directory URL) with automatic renewal, `self_signed` dev mode, a configurable post-quantum key exchange (`tls.post_quantum`: `prefer` / `require` / `off`, hybrid X25519MLKEM768) and optional HSTS.
- **Admin Dashboard & Observability**: Embedded control plane on `:9090` (EN/FR, Dark/Light) with live charts, GeoIP map & 3D globe, visual/YAML config editor with zero-downtime hot-reload, nginx-style access log with rotation, Prometheus `/metrics` (including certificate expiry), and OpenTelemetry tracing.
- **Operations**: Maintenance mode with a custom page, per-status custom error pages, and a config validated at load time.
- **Hardened Containers**: Multi-arch (`linux/amd64`, `linux/arm64`) Distroless non-root runtime (`UID 65532`).

See [configuration.md](./docs/configuration.md) for the full configuration reference.

## Quick Start (Docker Compose)

```bash
# Optional: customize host ports (XENON_HTTP_PORT, XENON_HTTPS_PORT, XENON_ADMIN_PORT, JAEGER_UI_PORT) or RUST_LOG
cp .env.example .env

# Full local demo stack (Xenon + demo backends + Redis + Jaeger UI on :16686)
docker compose up -d --build
```

### Pre-built Multi-Arch Image (GHCR — `linux/amd64` & `linux/arm64`)

```bash
docker pull ghcr.io/noobmaisfier/xenon:latest

# Standalone production Compose using GHCR (L1 RAM cache & local rate limit by default; Redis optional)
cp xenon.example.yaml xenon.yaml
docker compose -f docker-compose.ghcr.yml up -d
```

> Redis is **optional**: `xenon.example.yaml` defaults to `cache.backend: "memory"` and `rate_limit.backend: "local"`. To enable Redis L2 caching or distributed rate limiting, set `backend` to `"tiered"` / `"redis"` and configure `redis_url` (or `REDIS_URL` in `.env`).

- **HTTP Proxy**: `http://localhost:8080`
- **HTTPS Proxy (dev self-signed TLS)**: `https://localhost:8443`
- **Admin Dashboard & API**: `http://localhost:9090` (demo API key: `xnn_demo_purge_key_12345`; password login is disabled while `admin.password_hash` is empty — generate one with `xenon hash-password --password ...`)

## Tests

```bash
# Unit & integration tests (with the real OWASP CRS v4)
docker build --target test -t xenon:test .

# End-to-End tests against the full Docker Compose stack
./scripts/e2e-test.sh
```
