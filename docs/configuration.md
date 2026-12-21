# Xenon Configuration Reference

Xenon is configured through a single YAML file (default path: `/etc/xenon/xenon.yaml`). Every top-level section is optional and falls back to safe defaults when omitted.

See [xenon.example.yaml](../xenon.example.yaml) for a ready-to-use template and [xenon.docker.yaml](../xenon.docker.yaml) for the Docker Compose demo configuration.

---

## Table of Contents

1. [CLI Commands & Validation](#1-cli-commands--validation)
2. [Environment Variable Substitution](#2-environment-variable-substitution)
3. [Zero-Downtime Hot-Reload](#3-zero-downtime-hot-reload)
4. [`server` — Listeners & Runtime](#4-server--listeners--runtime)
5. [`tls` — Automatic ACME, Static & Self-Signed TLS](#5-tls--automatic-acme-static--self-signed-tls)
6. [`upstreams` — Load Balancing & Health Checks](#6-upstreams--load-balancing--health-checks)
7. [`routes` — Routing, Rewriting & Per-Route Overrides](#7-routes--routing-rewriting--per-route-overrides)
8. [`cache` — L1 RAM / L2 Redis Cache, SWR & Tag Invalidation](#8-cache--l1-ram--l2-redis-cache-swr--tag-invalidation)
9. [`waf` — zentinel-modsec & OWASP CRS v4](#9-waf--zentinel-modsec--owasp-crs-v4)
10. [`bot_detection` — Multi-Layer Bot Protection & JS PoW](#10-bot_detection--multi-layer-bot-protection--js-pow)
11. [`rate_limit` — Local & Distributed Rate Limiting](#11-rate_limit--local--distributed-rate-limiting)
12. [`telemetry` — Prometheus & OpenTelemetry Conditional Sampling](#12-telemetry--prometheus--opentelemetry-conditional-sampling)
13. [`admin` — Dashboard, Auth, API Keys & Control Plane Endpoints](#13-admin--dashboard-auth-api-keys--control-plane-endpoints)
14. [`geoip` — GeoIP Country Header & Access Control](#14-geoip--geoip-country-header--access-control)
15. [`storage` — Bounded SQLite Operational Store](#15-storage--bounded-sqlite-operational-store)
16. [Validation Rules](#16-validation-rules)

---

## 1. CLI Commands & Validation

```bash
# Start Xenon with a configuration file
xenon run --config /etc/xenon/xenon.yaml

# Validate YAML syntax, schema invariants, and compile OWASP CRS / ModSecurity rules
xenon validate --config /etc/xenon/xenon.yaml

# Generate an Argon2id PHC hash for admin.password_hash
xenon hash-password --password "your-strong-password"

# Generate a random API key and its SHA-256 hex digest for admin.api_keys
xenon gen-api-key
```

---

## 2. Environment Variable Substitution

Before YAML deserialization, Xenon expands placeholders anywhere in the file:

| Syntax | Behavior |
|---|---|
| `${VAR}` | Replaced by the value of `VAR`, or empty string if unset. |
| `${VAR:-default}` | Replaced by the value of `VAR` when set and non-empty; otherwise replaced by `default`. |

Example:

```yaml
cache:
  redis_url: "${REDIS_URL:-redis://127.0.0.1:6379}"

admin:
  jwt_secret: "${XENON_JWT_SECRET:-change-me-in-production-min-32-chars}"
```

### Docker Compose & Runtime Environment Variables

| Variable | Default | Scope | Description |
|---|---|---|---|
| `XENON_HTTP_PORT` | `8080` | `docker-compose.yml` | Host port mapped to container HTTP listener (`8080`). |
| `XENON_HTTPS_PORT` | `8443` | `docker-compose.yml` | Host port mapped to container HTTPS listener (`8443`). |
| `XENON_ADMIN_PORT` | `9090` | `docker-compose.yml` | Host port mapped to container Admin Dashboard & API (`9090`). |
| `JAEGER_UI_PORT` | `16686` | `docker-compose.yml` | Host port mapped to Jaeger UI (`16686`). |
| `RUST_LOG` | `info,pingora=warn` | Binary runtime | Rust `tracing_subscriber::EnvFilter` directive. |

Any additional variables defined in `.env` are automatically passed into the `xenon` container by Docker Compose (`env_file: .env`, optional) so they can be referenced inside `xenon.yaml` via `${VAR:-default}`.

---

## 3. Zero-Downtime Hot-Reload

Xenon supports live configuration updates without dropping active connections:

1. **Filesystem watcher**: Watches the directory containing `xenon.yaml` (debounced) and reloads on modification.
2. **`SIGHUP` signal**: Send `kill -HUP <pid>` to trigger a reload from disk.
3. **Admin API & Dashboard UI**:
   - `PUT /api/config` — Validates, compiles WAF rules, persists atomically (or applies in memory with a warning if the mounted config file is read-only), and swaps all subsystems atomically.
   - `POST /api/config/reload` — Reloads and validates from disk.
   - `PUT /api/waf/config` & `PUT /api/bot/config` — Live subsystem updates from the UI.

**Safety guarantee**: Every candidate configuration is parsed, validated, and compiled against `zentinel-modsec` **before** swapping. If anything fails, Xenon rejects the update and keeps the previous generation active.

**Hot-reloaded subsystems**: Router, Upstreams & Health Checks, WAF (`zentinel-modsec` dual rulesets), Cache config, Bot Detection, Rate Limiter, TLS certificates, and OpenTelemetry conditional sampling rules.  
*(Note: Changing listener sockets `server.http_addr`, `server.https_addr`, `server.admin_addr`, `server.threads`, `tls.post_quantum`, `tls.mode: "disabled" -> *`, or `tls.mode: "acme"` requires a process restart.)*

---

## 4. `server` — Listeners & Runtime

```yaml
server:
  http_addr: "0.0.0.0:8080"
  https_addr: "0.0.0.0:8443"
  admin_addr: "127.0.0.1:9090"
  threads: 4
  trusted_proxies:
    - "127.0.0.1/32"
    - "10.0.0.0/8"
    - "172.16.0.0/12"
    - "192.168.0.0/16"
  graceful_shutdown_secs: 15
  add_security_headers: true
  etag_enabled: true
  # access_log:
  #   path: "/var/log/xenon/access.log"
  #   max_size_mb: 100     # rotation (null = never)
  #   keep_files: 5        # access.log.1 .. .5
  #   min_status: null     # e.g. 400 = errors only
  ip_allow: []
  ip_deny: []
  compression:
    enabled: true
    gzip_level: 4
    brotli_level: 4
    zstd_level: 3
    decompress_upstream: false
    preserve_etag: false
```

| Field | Type | Default | Description |
|---|---|---|---|
| `http_addr` | `string` | `"0.0.0.0:8080"` | Plain HTTP proxy listen address. Also serves ACME HTTP-01 challenges (`/.well-known/acme-challenge/*`). |
| `https_addr` | `string \| null` | `"0.0.0.0:8443"` | HTTPS proxy listen address. Set to `null` (or `tls.mode: "disabled"`) to disable HTTPS. |
| `admin_addr` | `string` | `"127.0.0.1:9090"` | Dedicated bind address for Admin API, embedded React Dashboard, `/healthz`, and `/metrics`. Defaults to loopback; keep internal / firewalled in production. |
| `threads` | `integer` | `4` | Pingora worker threads (must be `>= 1`). |
| `trusted_proxies` | `string[]` | RFC1918 + loopback CIDRs | CIDRs allowed to supply `X-Forwarded-For` / `X-Real-IP` for real client IP resolution. |
| `ip_allow` | `string[]` | `[]` | Global IP/CIDR allowlist (when non-empty, non-matching client IPs receive `403`). |
| `ip_deny` | `string[]` | `[]` | Global IP/CIDR blocklist (`403`). Evaluated before `ip_allow`. |
| `graceful_shutdown_secs` | `integer` | `15` | Drain timeout during graceful shutdown. |
| `add_security_headers` | `boolean` | `true` | Injects default security response headers (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, etc.) when absent. |
| `etag_enabled` | `boolean` | `true` | Enables RFC 9110 conditional `ETag` / `If-None-Match` evaluation (`304 Not Modified`) directly from cache. |
| `access_log` | `AccessLogConfig \| null` | `null` | When set, appends one nginx combined-like line per request to `access_log.path` (parent directories are created; hot-reloadable). Options: `max_size_mb` (rotate at that size, `null` = never), `keep_files` (rotated files kept as `<path>.1..N`, default `5`), `min_status` (only log responses at or above that status, e.g. `400` for errors only). |
| `hsts_max_age_secs` | `integer \| null` | `null` | Adds `Strict-Transport-Security: max-age=…` when set (e.g. `15552000` for 180 days). |
| `hsts_include_subdomains` | `boolean` | `true` | Appends `includeSubDomains` to the HSTS header. |
| `max_connections_per_ip` | `integer \| null` | `null` | Caps concurrent requests per client IP (nginx `limit_conn` equivalent); extra requests get `503` + `Retry-After: 1`. Must be `> 0` when set. |
| `max_conn_rate_per_ip` | `integer \| null` | `null` | Caps new TCP connections accepted per second per IP, at accept time before TLS (slowloris guard). Uses the TCP peer IP, so behind a reverse proxy or load balancer (even when listed in `trusted_proxies`) all clients share that proxy's bucket. Complements `max_connections_per_ip`. Must be `> 0` when set. |
| `compression.enabled` | `boolean` | `true` | Enables automatic `gzip` / `brotli` / `zstd` response compression (never double-compresses responses already carrying `Content-Encoding`). |
| `compression.gzip_level` | `integer` (`0..=9`) | `4` | Gzip compression level (`0` disables Gzip). |
| `compression.brotli_level` | `integer` (`0..=11`) | `4` | Brotli compression level (`0` disables Brotli). |
| `compression.zstd_level` | `integer` (`0..=22`) | `3` | Zstd compression level (`0` disables Zstd). |
| `compression.decompress_upstream` | `boolean` | `false` | Decompress upstream responses before re-encoding if client requests a different encoding. |
| `compression.preserve_etag` | `boolean` | `false` | Keep strong `ETag` untouched instead of weakening to `W/"..."` when compressing. |

### `maintenance` and `error_pages` (top-level)

```yaml
maintenance:
  enabled: false
  status: 503
  page: null            # optional HTML file served with the maintenance status
  retry_after_secs: null # optional Retry-After header

error_pages:            # custom HTML body for a status, replaces the default JSON
  - status: 404
    path: "/etc/xenon/errors/404.html"
```

| Field | Type | Default | Description |
|---|---|---|---|
| `maintenance.enabled` | `boolean` | `false` | When true, every request (except ACME HTTP-01) is answered with `maintenance.status` and the optional page. Hot-reloadable. |
| `maintenance.status` | `integer` | `503` | Status code returned in maintenance mode. |
| `maintenance.page` | `string \| null` | `null` | HTML file served as the maintenance body (falls back to JSON if unreadable). |
| `maintenance.retry_after_secs` | `integer \| null` | `null` | Adds a `Retry-After` header. |
| `error_pages[].status` | `integer` | — | Status code whose default JSON body is replaced. |
| `error_pages[].path` | `string` | — | HTML file served instead (the ACME/bot PoW challenge responses are never replaced). |

---

## 5. `tls` — Automatic ACME, Static & Self-Signed TLS

```yaml
tls:
  mode: "acme" # "acme" | "static" | "self_signed" | "disabled"
  acme:
    email: "ops@example.com"
    staging: false
    challenge: "http-01" # "http-01" | "dns-01"
    dns_webhook_url: null
    # Native DNS-01 provider (takes precedence over the webhook):
    # dns_provider:
    #   kind: "manual"        # "manual" | "cloudflare"
    #   zone: null            # discovered from NS records when unset
    #   api_token: "${CF_API_TOKEN}"
    #   propagation_timeout_secs: 120
    #   propagation_poll_secs: 5
    domains:
      - "app.example.com"
      - "api.example.com"
    storage_dir: "/var/lib/xenon/certs"
    renew_before_days: 30
  static_certs:
    - domains: ["legacy.example.com"]
      cert_path: "/etc/xenon/certs/legacy.crt"
      key_path: "/etc/xenon/certs/legacy.key"
```

### Top-level `tls`

| Field | Type | Default | Description |
|---|---|---|---|
| `mode` | `enum` | `"self_signed"` | One of `"acme"`, `"static"`, `"self_signed"`, `"disabled"`. |
| `post_quantum` | `enum` | `"prefer"` | Key-exchange groups for the downstream listener: `"prefer"` (X25519MLKEM768 first, classic fallback), `"require"` (hybrid only; classic clients fail), `"off"` (classic only). Needs OpenSSL with ML-KEM support; `require` refuses to start otherwise. |
| `static_certs` | `StaticCert[]` | `[]` | Required when `mode: "static"`. Each entry defines `domains` (`string[]`), `cert_path`, and `key_path`. |
| `acme` | `AcmeConfig` | see below | Let's Encrypt / ACME settings used when `mode: "acme"`. |

### `tls.acme`

| Field | Type | Default | Description |
|---|---|---|---|
| `email` | `string` | `"admin@example.com"` | Contact email registered with the ACME CA. |
| `staging` | `boolean` | `true` | Uses Let's Encrypt staging directory when `true`. Set `false` for production certificates. |
| `challenge` | `enum` | `"http-01"` | `"http-01"` (handled automatically by Xenon on `http_addr`) or `"dns-01"` (TXT record via `dns_provider`, else `dns_webhook_url`, else only logged). |
| `dns_webhook_url` | `string \| null` | `null` | Webhook endpoint invoked for `dns-01` challenge provisioning when no `dns_provider` is set. |
| `directory_url` | `string \| null` | `null` | Custom ACME directory (ZeroSSL, internal CA…); overrides `staging` when set. |
| `dns_provider.kind` | `enum` | `"manual"` | `"manual"` (prints the TXT record and waits) or `"cloudflare"` (creates/deletes the record with `api_token`). |
| `dns_provider.zone` | `string \| null` | `null` | Authoritative zone; discovered by walking NS records when unset (wildcards supported). |
| `dns_provider.api_token` | `string \| null` | `null` | Provider API token (Cloudflare: `Zone.DNS: Edit`); supports `${ENV_VAR}` expansion. |
| `dns_provider.propagation_timeout_secs` | `integer` | `120` | How long to poll public DNS for the TXT record before failing. |
| `dns_provider.propagation_poll_secs` | `integer` | `5` | Delay between TXT lookups while waiting. |
| `domains` | `string[]` | `["localhost"]` | Domains to request and automatically renew (must be non-empty when `mode: "acme"`). |
| `storage_dir` | `path` | `"/var/lib/xenon/certs"` | Directory where issued PEM certificates and account keys are stored. |
| `renew_before_days` | `integer` | `30` | Trigger automatic renewal when remaining certificate validity drops below this threshold. |

---

## 6. `upstreams` — Load Balancing & Health Checks

`upstreams` is a map of named backend pools referenced by `routes[].upstream`.

```yaml
upstreams:
  api_pool:
    strategy: "weighted" # "round_robin" | "weighted" | "ketama" | "random" | "least_conn"
    health_check:
      enabled: true
      kind: "http" # "http" | "tcp"
      path: "/health"
      interval_secs: 5
      timeout_ms: 1500
      unhealthy_threshold: 2
      healthy_threshold: 1
    servers:
      - addr: "10.0.1.10:8000"
        weight: 3
        tls: false
      - addr: "10.0.1.11:8000"
        weight: 1
        tls: true
        sni: "backend-2.internal"
```

### Pool fields (`upstreams.<pool_name>`)

| Field | Type | Default | Description |
|---|---|---|---|
| `strategy` | `enum` | `"round_robin"` | `"round_robin"`, `"weighted"`, `"ketama"` (consistent hashing via `pingora-ketama`), `"random"`, or `"least_conn"` (fewest weight-adjusted in-flight requests). |
| `health_check` | `HealthCheck` | see below | Active health check settings. |
| `servers` | `UpstreamServer[]` | `[]` | Must contain at least one server. |

### `health_check`

| Field | Type | Default | Description |
|---|---|---|---|
| `enabled` | `boolean` | `true` | Enable active periodic health probes. |
| `kind` | `enum` | `"http"` | `"http"` (`GET <path>`, expects `2xx`/`3xx`) or `"tcp"` (TCP connect check). |
| `path` | `string` | `"/health"` | Request path for `http` health checks. |
| `interval_secs` | `integer` | `5` | Probe interval in seconds. |
| `timeout_ms` | `integer` | `1500` | Per-probe timeout in milliseconds. |
| `unhealthy_threshold` | `integer` | `2` | Consecutive failures before marking a server unhealthy. |
| `healthy_threshold` | `integer` | `1` | Consecutive successes before marking a server healthy again. |

### `servers[]`

| Field | Type | Default | Description |
|---|---|---|---|
| `addr` | `string` | `"127.0.0.1:8000"` | Upstream `host:port` (DNS hostnames are resolved automatically). |
| `weight` | `integer` | `1` | Relative server weight (must be `>= 1`). |
| `tls` | `boolean` | `false` | Connect to upstream over HTTPS/TLS. |
| `sni` | `string \| null` | `null` | Optional TLS SNI hostname sent to the upstream server. |

---

## 7. `routes` — Routing, Rewriting & Per-Route Overrides

Routes are evaluated with exact paths taking precedence over prefix and regex matches.

```yaml
routes:
  - id: "api-v1"
    hosts: ["api.example.com", "*.api.example.com"]
    path_prefix: "/v1/"
    methods: ["GET", "POST", "PUT", "DELETE"]
    upstream: "api_pool"
    strip_prefix: "/v1"
    add_headers:
      X-Edge-Proxy: "xenon"
    remove_headers:
      - "X-Powered-By"
    cache_override:
      enabled: true
      default_ttl_secs: 30
      stale_while_revalidate_secs: 120
      stale_if_error_secs: 600
    waf_override: true
    bot_override: true
    rate_limit_override:
      name: "api_v1_rl"
      rps: 50
      burst: 100
      window_secs: 10
      key_by: "ip_and_route"
```

| Field | Type | Default | Description |
|---|---|---|---|
| `id` | `string` | `"default"` | Unique route identifier (duplicates fail validation). |
| `hosts` | `string[]` | `[]` | Allowed `Host` values (`"*"` or empty matches all; supports wildcards like `"*.example.com"`). |
| `path_exact` | `string \| null` | `null` | Match an exact URI path (e.g. `"/health"`). |
| `path_prefix` | `string \| null` | `"/"` | Match a URI prefix (Radix tree matching). |
| `path_regex` | `string \| null` | `null` | Match a regular expression against the URI path. |
| `methods` | `string[]` | `[]` | Allowed HTTP methods (empty matches all methods). |
| `upstream` | `string` | `""` | Target pool name; must exist under `upstreams` (optional when `static_root` is set). |
| `force_https` | `boolean` | `false` | Redirects plain-HTTP requests to `https://<host><uri>` with a `301` (requests already on the TLS listener pass through). |
| `static_root` | `string \| null` | `null` | Serve files from this directory instead of proxying (directories use `index.html`; `strip_prefix` is applied first; traversal outside the root is refused with `403`). |
| `spa_fallback` | `string \| null` | `null` | File served (relative to `static_root`) when the requested path is missing, e.g. `index.html` for a single-page app. Must be a non-empty relative path. |
| `strip_prefix` | `string \| null` | `null` | Prefix removed from the URI before forwarding upstream. |
| `rewrite` | `string \| null` | `null` | Static or rewritten target path sent to the upstream. |
| `add_headers` | `map<string, string>` | `{}` | Headers added/overwritten on forwarded upstream requests. |
| `remove_headers` | `string[]` | `[]` | Headers stripped from responses/requests on this route. |
| `ip_allow` | `string[]` | `[]` | Per-route IP/CIDR allowlist. |
| `ip_deny` | `string[]` | `[]` | Per-route IP/CIDR blocklist. |
| `auth` | `RouteAuthConfig \| null` | `null` | Per-route authentication (`enabled`, `jwt_secret`, `jwt_issuer`, `jwt_audience`, `api_keys` SHA-256 hashes, `api_key_header`, `basic_users` with Argon2id PHC hashes). |
| `auth.basic_users[].username` | `string` | — | HTTP Basic username (unique per route, non-empty). |
| `auth.basic_users[].password_hash` | `string` | — | Argon2id PHC hash (`xenon hash-password --password …`). |
| `compression_override` | `boolean \| null` | `null` | Force response compression on (`true`) or off (`false`) for this route. |
| `cache_override` | `RouteCacheOverride \| null` | `null` | Per-route `enabled`, `default_ttl_secs`, `stale_while_revalidate_secs`, `stale_if_error_secs`. |
| `waf_override` | `boolean \| null` | `null` | Force WAF on (`true`) or off (`false`) for this route. |
| `bot_override` | `boolean \| null` | `null` | Force Bot Detection on (`true`) or off (`false`) for this route. |
| `rate_limit_override` | `RateLimitRule \| null` | `null` | Route-specific rate limit rule overriding the global policy. |

---

## 8. `cache` — L1 RAM / L2 Redis Cache, SWR & Tag Invalidation

Built on `pingora-cache::storage::Storage` with a lock-free L1 `moka` (TinyLFU) cache and an **optional** compressed L2 Redis layer (`zstd` + `bincode`) with Redis Pub/Sub (`xenon:purge`) for multi-node invalidation. Single-node deployments can use `backend: "memory"` with no Redis instance at all (even in `"tiered"` mode, Xenon falls back to L1 RAM if Redis is unreachable).

```yaml
cache:
  enabled: true
  backend: "tiered" # "memory" | "redis" | "tiered"
  memory_max_mb: 256
  redis_url: "${REDIS_URL:-redis://127.0.0.1:6379}"
  key_prefix: "xenon:cache:"
  default_ttl_secs: 60
  stale_while_revalidate_secs: 300
  stale_if_error_secs: 3600
  tag_headers:
    - "Surrogate-Key"
    - "Cache-Tag"
  strip_tag_headers: false
  max_object_bytes: 16777216
  compress_min_bytes: 1024
```

| Field | Type | Default | Description |
|---|---|---|---|
| `enabled` | `boolean` | `true` | Enable HTTP response caching. |
| `backend` | `enum` | `"tiered"` | `"memory"` (L1 RAM only), `"redis"` (L2 Redis only), or `"tiered"` (L1 RAM + L2 Redis). |
| `memory_max_mb` | `integer` | `256` | Maximum L1 in-memory cache budget in MiB. |
| `redis_url` | `string` | `"redis://127.0.0.1:6379"` | Redis connection URI (`redis://` or `rediss://`). |
| `key_prefix` | `string` | `"xenon:cache:"` | Redis namespace prefix for cached objects and tag indexes. |
| `default_ttl_secs` | `integer` | `60` | Fallback freshness TTL when upstream omits `Cache-Control: max-age` / `s-maxage`. |
| `stale_while_revalidate_secs` | `integer` | `300` | Fallback SWR window (seconds) to serve stale content while revalidating in background. |
| `stale_if_error_secs` | `integer` | `3600` | Fallback SIE window (seconds) to serve stale content when upstream returns `5xx` or fails. |
| `tag_headers` | `string[]` | `["Surrogate-Key", "Cache-Tag"]` | Upstream response headers parsed (space/comma-delimited) to associate cache entries with tags. |
| `strip_tag_headers` | `boolean` | `false` | Remove `tag_headers` from client-facing responses after indexing. |
| `max_object_bytes` | `integer` | `16777216` (16 MiB) | Maximum cacheable response body size in bytes. |
| `compress_min_bytes` | `integer` | `1024` | Minimum body size (bytes) before applying `zstd` compression in Redis L2. |

**Purging cache via API (`POST /api/cache/purge`, requires scope `cache:purge`):**

```bash
# Purge by Surrogate-Key / Cache-Tag
curl -X POST http://127.0.0.1:9090/api/cache/purge \
  -H "X-API-Key: <your-api-key>" \
  -H "Content-Type: application/json" \
  -d '{"kind":"tags","targets":["catalog","product-42"]}'

# Other supported kinds: "url", "prefix", "all"
```

---

## 9. `waf` — zentinel-modsec & OWASP CRS v4

Xenon embeds the pure-Rust **`zentinel-modsec`** SecLang engine with **OWASP CRS v4** using a dual-ruleset architecture:
- **Enforce ruleset** (`SecRuleEngine On`) for blocking categories and custom block rules.
- **Monitor ruleset** (`SecRuleEngine DetectionOnly`) for shadow/monitoring categories and noisy-rule overrides — logs detections and emits metrics/traces without ever blocking traffic.

```yaml
waf:
  enabled: true
  crs_dir: "/etc/xenon/crs"
  paranoia_level: 1
  anomaly_threshold_inbound: 5
  anomaly_threshold_outbound: 4
  max_body_bytes: 1048576
  inspect_response_body: false
  block_status: 403
  categories:
    protocol_enforcement: "block"   # CRS 920
    header_injection: "off"         # CRS 921
    os_file_access: "monitor"       # CRS 930 (LFI)
    rfi: "block"                    # CRS 931
    rce_native: "monitor"           # CRS 932 (Linux / Shell RCE)
    php: "off"                      # CRS 933
    generic_nodejs: "block"         # CRS 934
    xss: "block"                    # CRS 941
    sqli: "block"                   # CRS 942
    session_fixation: "block"       # CRS 943
    java: "off"                     # CRS 944
    nosql_mongodb: "off"            # CRS 942290 / NoSQL
  rule_overrides:
    "942100": "monitor"             # Override a single CRS rule ("block" | "monitor" | "off")
  monitoring_overrides:
    - name: "libinjection_sqli"
      enabled: true
      rule_ids: ["942100"]
    - name: "sqli_json_payloads"
      enabled: true
      rule_ids: ["942100-942560"]
      content_types: ["application/json"]
      targets: ["ARGS_NAMES", "ARGS"]
    - name: "shell_json_and_linux_cmd"
      enabled: true
      rule_ids: ["932100-932260"]
    - name: "os_file_access"
      enabled: true
      rule_ids: ["930100-930130"]
  exclusions:
    - name: "webhooks_bypass"
      path_prefix: "/api/webhooks/"
      methods: ["POST"]
      action: "bypass_all"
    - name: "cms_rich_text"
      path_prefix: "/api/articles"
      methods: ["POST", "PUT"]
      action: "disable_rules"
      disable_rules: ["941100", "941160"]
      disable_targets:
        - rule_id: "942100"
          target: "ARGS:html_body"
  custom_rules:
    - id: 100001
      name: "Block .env and .git access"
      enabled: true
      phase: "before_crs" # "before_crs" | "after_crs"
      action: "block"     # "block" | "monitor" | "allow"
      status: 403
      match:
        path_regex: "(?i)/\\.(env|git)"
  custom_seclang_before_crs: |
    SecRule REQUEST_HEADERS:User-Agent "@rx (?i)sqlmap" "id:101001,phase:1,deny,status:403,log,msg:'Block sqlmap'"
  custom_seclang_after_crs: ""
  custom_rules_dir: "/etc/xenon/rules.d"
```

### Core `waf` fields

| Field | Type | Default | Description |
|---|---|---|---|
| `enabled` | `boolean` | `true` | Master WAF toggle. |
| `crs_dir` | `path` | `"/etc/xenon/crs"` | Path to the OWASP CRS v4 directory containing `crs-setup.conf` and `rules/`. |
| `paranoia_level` | `integer` | `1` | OWASP CRS Paranoia Level (`1` to `4`). Higher levels are stricter with more false positives. |
| `anomaly_threshold_inbound` | `integer` | `5` | CRS inbound anomaly score threshold required to block. |
| `anomaly_threshold_outbound` | `integer` | `4` | CRS outbound anomaly score threshold (when `inspect_response_body: true`). |
| `max_body_bytes` | `integer` | `1048576` (1 MiB) | Maximum request body buffered for WAF inspection (must be `> 0`). |
| `inspect_response_body` | `boolean` | `false` | Inspect upstream response bodies (adds latency/memory overhead). |
| `skip_waf_on_cache_hit` | `boolean` | `false` | Skip WAF inspection on bodyless `GET`/`HEAD` requests when a fresh L1 RAM cache hit is present, global and route caching are enabled, and the request carries no `Authorization`, `Cache-Control: no-cache`/`no-store`, or `Pragma: no-cache` header. |
| `block_status` | `integer` | `403` | HTTP status code returned on WAF block. |

### `waf.categories`

Every category supports `"block"`, `"monitor"`, or `"off"`:

| Category | OWASP CRS Rules | Default |
|---|---|---|
| `protocol_enforcement` | CRS 920 | `"block"` |
| `header_injection` | CRS 921 | `"off"` |
| `os_file_access` | CRS 930 (LFI) | `"monitor"` |
| `rfi` | CRS 931 | `"block"` |
| `rce_native` | CRS 932 (Linux / Shell) | `"monitor"` |
| `php` | CRS 933 | `"off"` |
| `generic_nodejs` | CRS 934 | `"block"` |
| `xss` | CRS 941 | `"block"` |
| `sqli` | CRS 942 | `"block"` |
| `session_fixation` | CRS 943 | `"block"` |
| `java` | CRS 944 | `"off"` |
| `nosql_mongodb` | CRS 942290 / NoSQL | `"off"` |

### `waf.rule_overrides`

Per-rule overrides keyed by exact OWASP CRS rule ID (`"block"`, `"monitor"`, or `"off"`). Overrides the parent category mode (even enabling a single rule from an `"off"` category or disabling/monitoring a noisy rule in a `"block"` category). Can also be edited interactively from the Dashboard **WAF -> OWASP CRS v4 Rule Explorer**.

### `waf.monitoring_overrides[]`

Moves specific CRS rule IDs or ranges (e.g. `"942100"`, `"942100-942560"`) out of the blocking ruleset into the shadow monitoring ruleset, optionally scoped to `content_types` and ModSecurity `targets` (e.g. `ARGS`, `ARGS_NAMES`).

### `waf.exclusions[]`

| Field | Type | Default | Description |
|---|---|---|---|
| `name` | `string` | `"unnamed"` | Descriptive label. |
| `path_exact` / `path_prefix` / `path_regex` | `string \| null` | `null` | URI matching criterion. |
| `methods` | `string[]` | `[]` | Limit exclusion to specific HTTP methods (empty = all). |
| `action` | `enum` | `"bypass_all"` | `"bypass_all"` (skip WAF completely) or `"disable_rules"` (selectively disable rules/targets). |
| `disable_rules` | `string[]` | `[]` | CRS rule IDs/ranges to disable when `action: "disable_rules"`. |
| `disable_targets` | `{ rule_id, target }[]` | `[]` | Fine-grained `SecRuleUpdateTargetById` exclusions (e.g. skip `ARGS:html_body` on rule `942100`). |

### Custom Rules (3 Mechanisms)

1. **Simple YAML / Dashboard rules (`waf.custom_rules[]`)**:
   - `id`: unique integer **`>= 100000`** (avoids CRS collisions).
   - `phase`: `"before_crs"` or `"after_crs"`.
   - `action`: `"block"`, `"monitor"`, or `"allow"`.
   - `status`: HTTP status code for `"block"` (default `403`).
   - `match`: supports `path_exact`, `path_prefix`, `path_regex`, `methods`, `ip_cidrs`, `header: { name, regex }`, `query_regex`, `body_regex`, `user_agent_regex`.
2. **Inline SecLang (`waf.custom_seclang_before_crs` / `waf.custom_seclang_after_crs`)**: Raw ModSecurity SecLang directives loaded before or after OWASP CRS.
3. **External `.conf` directory (`waf.custom_rules_dir`)**: Place `.conf` SecLang files inside `<custom_rules_dir>/before/` and `<custom_rules_dir>/after/`. They are loaded in lexicographical order.

---

## 10. `bot_detection` — Multi-Layer Bot Protection & JS PoW

```yaml
bot_detection:
  enabled: true
  mode: "enforce" # "enforce" | "monitor"
  verified_bots_allow: ["googlebot", "bingbot", "applebot", "duckduckbot"]
  challenge_threshold: 60
  block_threshold: 85
  challenge_difficulty: 16
  challenge_cookie_ttl_secs: 1800
  hmac_secret: "${XENON_BOT_HMAC_SECRET:-replace-with-32-byte-random-secret}"
  velocity_rps_threshold: 30.0
  error_ratio_threshold: 0.5
  bypass_paths:
    - "/health"
    - "/.well-known/acme-challenge/"
  dns_verification_enabled: true
```

| Field | Type | Default | Description |
|---|---|---|---|
| `enabled` | `boolean` | `true` | Enable multi-layer bot scoring engine. |
| `mode` | `enum` | `"enforce"` | `"enforce"` (challenge/block bots) or `"monitor"` (score and log only). |
| `verified_bots_allow` | `string[]` | `["googlebot", "bingbot", "applebot", "duckduckbot"]` | Crawlers allowed after FCrDNS verification; spoofed User-Agents are rejected with `403`. |
| `challenge_threshold` | `integer` (`0..=100`) | `60` | Score `>= challenge_threshold` triggers the SHA-256 JS Proof-of-Work challenge (must be `<= block_threshold`). |
| `block_threshold` | `integer` (`0..=100`) | `85` | Score `>= block_threshold` blocks the request immediately with `403`. |
| `challenge_difficulty` | `integer` | `16` | Leading zero bits required for the SHA-256 JS PoW challenge (`16` ≈ instant for browsers, costly for scrapers). |
| `challenge_cookie_ttl_secs` | `integer` | `1800` | Lifetime (seconds) of the HMAC-signed pass cookie issued after solving PoW. |
| `hmac_secret` | `string` | `""` | Secret key used to sign PoW tokens and cookies. **Always set a strong random value via env var in production** (an empty secret triggers a startup warning). |
| `velocity_rps_threshold` | `float` | `30.0` | Sustained per-IP RPS threshold that adds behavioral suspicion points. |
| `error_ratio_threshold` | `float` | `0.5` | Per-IP 4xx/5xx error ratio (`0.0..=1.0`) indicating scanning/fuzzing behavior. |
| `bypass_paths` | `string[]` | `["/health", "/.well-known/acme-challenge/"]` | Path prefixes exempted from bot checks. |
| `dns_verification_enabled` | `boolean` | `true` | Perform live reverse + forward DNS checks for claimed good bots (`false` rejects claimed bots unless bypassed, useful in offline test labs). |

---

## 11. `rate_limit` — Local & Distributed Rate Limiting

```yaml
rate_limit:
  enabled: true
  backend: "local" # "local" (pingora-limits) | "redis"
  redis_url: "${REDIS_URL:-redis://127.0.0.1:6379}"
  default_rps: 100
  default_burst: 200
  window_secs: 5
  key_by: "ip" # "ip" | "route" | "header" | "ip_and_route" | "cookie" | "query" | "country"
  header_name: null
  cookie_name: null   # used when key_by: "cookie"
  query_param: null   # used when key_by: "query"
  rules:
    - name: "login_protection"
      path_prefix: "/api/login"
      rps: 5
      burst: 10
      window_secs: 60
      key_by: "ip"
```

| Field | Type | Default | Description |
|---|---|---|---|
| `enabled` | `boolean` | `true` | Enable rate limiting (`429 Too Many Requests` with `Retry-After`). |
| `backend` | `enum` | `"local"` | `"local"` (`pingora-limits` lock-free sliding window) or `"redis"` (atomic Redis Lua script across nodes). |
| `redis_url` | `string` | `"redis://127.0.0.1:6379"` | Redis URI when `backend: "redis"`. |
| `default_rps` | `integer` | `100` | Default allowed requests per second. |
| `default_burst` | `integer` | `200` | Default burst capacity within `window_secs`. |
| `window_secs` | `integer` | `1` | Sliding window duration in seconds. |
| `key_by` | `enum` | `"ip"` | Bucket key strategy: `"ip"`, `"route"`, `"header"`, `"ip_and_route"`, `"cookie"`, `"query"`, or `"country"` (GeoIP). |
| `header_name` | `string \| null` | `null` | Header name used when `key_by: "header"` (e.g. `"X-API-Key"`). |
| `cookie_name` | `string \| null` | `null` | Cookie name used when `key_by: "cookie"` (falls back to the client IP when absent). |
| `query_param` | `string \| null` | `null` | Query parameter used when `key_by: "query"` (falls back to the client IP when absent). |
| `rules` | `RateLimitRule[]` | `[]` | Path-scoped rules matching `path_prefix` with their own `rps`, `burst`, `window_secs`, `key_by`, `header_name`, `cookie_name` (defaults to `"session"`), and `query_param` (defaults to `"id"`). |

---

## 12. `telemetry` — Prometheus & OpenTelemetry Conditional Sampling

Xenon implements **tail-based conditional sampling** directly in the proxy: spans are evaluated at request completion so every error, slow request, WAF alert, or bot block is exported at 100%, while fast healthy traffic is sampled at a configurable percentage (e.g. 5%).

```yaml
telemetry:
  prometheus_enabled: true
  otel:
    enabled: true
    endpoint: "${OTEL_ENDPOINT:-http://jaeger:4318/v1/traces}"
    service_name: "xenon"
    conditional_sampling:
      always_sample_errors: true
      error_status_min: 500
      always_sample_waf_events: true
      always_sample_bot_blocks: true
      slow_request_threshold_ms: 500
      healthy_sample_rate: 0.05
```

| Field | Type | Default | Description |
|---|---|---|---|
| `prometheus_enabled` | `boolean` | `true` | Expose Prometheus metrics at `http://<admin_addr>/metrics`. |
| `otel.enabled` | `boolean` | `false` | Enable OpenTelemetry OTLP/HTTP trace exporting. |
| `otel.endpoint` | `string` | `"http://127.0.0.1:4318/v1/traces"` | OTLP HTTP/Protobuf collector endpoint (Jaeger, Tempo, OTel Collector, OpenObserve, etc.). |
| `otel.service_name` | `string` | `"xenon"` | OpenTelemetry `service.name` resource attribute. |
| `otel.headers` | `map<string, string>` | `{}` | Custom HTTP headers attached to OTLP/HTTP export requests (e.g., `Authorization`, `stream-name` for OpenObserve). |
| `otel.conditional_sampling.always_sample_errors` | `boolean` | `true` | Always export requests with status `>= error_status_min`. |
| `otel.conditional_sampling.error_status_min` | `integer` | `500` | Minimum HTTP status code considered an error (`400` to capture 4xx too). |
| `otel.conditional_sampling.always_sample_waf_events` | `boolean` | `true` | Always export requests that triggered a WAF block or shadow monitoring match. |
| `otel.conditional_sampling.always_sample_bot_blocks` | `boolean` | `true` | Always export requests blocked or challenged by Bot Detection. |
| `otel.conditional_sampling.slow_request_threshold_ms` | `integer` | `500` | Always export requests whose total latency meets or exceeds this threshold (ms). |
| `otel.conditional_sampling.healthy_sample_rate` | `float` | `0.05` | Sampling probability in `[0.0, 1.0]` for fast, healthy requests (`0.05` = 5%). |

### Example: Using OpenTelemetry Collector (e.g. forwarding to OpenObserve / Tempo)

Point Xenon to your OpenTelemetry Collector OTLP/HTTP receiver (`4318`):

```yaml
telemetry:
  prometheus_enabled: true
  otel:
    enabled: true
    endpoint: "http://otel-collector:4318/v1/traces"
    service_name: "xenon"
    conditional_sampling:
      always_sample_errors: true
      error_status_min: 500
      always_sample_waf_events: true
      always_sample_bot_blocks: true
      slow_request_threshold_ms: 500
      healthy_sample_rate: 0.05
```

Example `otel-collector-config.yaml` receiving OTLP traces from Xenon (and scraping `/metrics`) and forwarding them to **OpenObserve** (or any OTLP backend):

```yaml
receivers:
  otlp:
    protocols:
      http:
        endpoint: 0.0.0.0:4318
  prometheus:
    config:
      scrape_configs:
        - job_name: xenon
          scrape_interval: 15s
          static_configs:
            - targets: ["xenon:9090"]

processors:
  batch:
    timeout: 2s

exporters:
  otlphttp/openobserve:
    endpoint: "https://your-openobserve-host/api/default"
    headers:
      Authorization: "Basic <base64(email:token)>"
      stream-name: "default"

service:
  pipelines:
    traces:
      receivers: [otlp]
      processors: [batch]
      exporters: [otlphttp/openobserve]
    metrics:
      receivers: [prometheus]
      processors: [batch]
      exporters: [otlphttp/openobserve]
```

---

## 13. `admin` — Dashboard, Auth, API Keys & Control Plane Endpoints

```yaml
admin:
  enabled: true
  jwt_secret: "${XENON_JWT_SECRET:-replace-with-32-byte-random-secret}"
  username: "admin"
  # Generate via: xenon hash-password --password "your-password"
  password_hash: "$argon2id$v=19$m=19456,t=2,p=1$..."
  session_ttl_secs: 86400
  api_keys:
    - name: "ci-cd-purge"
      # Generate via: xenon gen-api-key
      key_hash: "d5d8cccfbcf91061de94e9c1090a818625b043d467e99a57125b807b841c268a"
      scopes:
        - "cache:purge"
        - "metrics:read"
```

| Field | Type | Default | Description |
|---|---|---|---|
| `enabled` | `boolean` | `true` | Start the Admin HTTP server (`server.admin_addr`) serving the embedded EN/FR React Dashboard, Control Plane API, `/healthz`, and `/metrics`. Setting `false` disables the entire admin listener. |
| `jwt_secret` | `string` | `""` | Signing secret for `HttpOnly` JWT session cookies. Must be at least 16 characters and must not equal the legacy placeholder; otherwise password login returns `503`. **Always set via env var in production.** |
| `username` | `string` | `"admin"` | Dashboard login username. |
| `password_hash` | `string` | `""` | Argon2id PHC hash. If left empty, **password login is disabled** (`403 Forbidden`; API keys remain active). |
| `session_ttl_secs` | `integer` | `86400` | JWT session validity in seconds (default 24h). |
| `api_keys[]` | `ApiKeyConfig[]` | `[]` | Programmatic keys sent via `X-API-Key: <raw_key>` or `Authorization: Bearer <raw_key>`. Store only the SHA-256 hex digest in `key_hash`. |

### Available API Key Scopes

| Scope | Grants access to |
|---|---|
| `cache:purge` | `POST /api/cache/purge` |
| `metrics:read` | `GET /api/overview`, `GET /api/events/stream`, `GET /api/waf/status`, `GET /api/waf/rules`, `GET /api/waf/events`, `GET /api/cache/stats`, `GET /api/bot/stats`, `GET /api/bot/events`, `GET /api/routes`, `GET /api/upstreams/health`, `GET /api/geoip/status`, `GET /api/ip-acl/status`, `GET /api/ip-acl/events`, `POST /api/ip-acl/check`, `GET /api/tls/status`, `GET /api/security/stats`, `GET /api/storage/status` |
| `config:read` | `GET /api/config`, `GET /api/config/history`, `GET /api/config/history/{id}`, `GET /api/audit`, `POST /api/waf/validate` *(also accepts `config:write`)* |
| `config:write` | `PUT /api/config`, `PUT /api/config/structured`, `POST /api/config/reload`, `POST /api/config/rollback/{id}`, `PUT /api/waf/config`, `POST /api/waf/validate`, `PUT /api/bot/config`, `PUT /api/geoip/config`, `PUT /api/ip-acl/config`, `POST /api/ip-acl/action` |

### Admin Endpoints Summary

- **Unauthenticated**: `GET /healthz`, `GET /metrics`, `POST /api/auth/login`, `POST /api/auth/logout`, `GET /` (embedded Dashboard static assets)
- **Authenticated (JWT cookie or API key with required scope)**:
  - `GET /api/auth/me`, `GET /api/overview`, `GET /api/events/stream` (SSE)
  - `GET /api/waf/status` (includes cumulative `summary`), `GET /api/waf/rules` (OWASP CRS v4 rule catalog + metadata), `GET /api/waf/events`, `PUT /api/waf/config`, `POST /api/waf/validate`
  - `GET /api/cache/stats`, `POST /api/cache/purge`
  - `GET /api/bot/stats` (includes cumulative `summary`), `GET /api/bot/events`, `PUT /api/bot/config`
  - `GET /api/ip-acl/status`, `GET /api/ip-acl/events`, `PUT /api/ip-acl/config`, `POST /api/ip-acl/action`, `POST /api/ip-acl/check`
  - `GET /api/routes` (includes `traffic` stats), `GET /api/upstreams/health`, `GET /api/tls/status`
  - `GET /api/geoip/status`, `PUT /api/geoip/config`
  - `GET /api/config`, `PUT /api/config`, `PUT /api/config/structured`, `POST /api/config/reload`
  - `GET /api/config/history`, `GET /api/config/history/{id}`, `POST /api/config/rollback/{id}`
  - `GET /api/audit`, `GET /api/security/stats`, `GET /api/storage/status`

---

## 14. `geoip` — GeoIP Country Header & Access Control

```yaml
geoip:
  enabled: true
  db_path: "/etc/xenon/GeoLite2-Country.mmdb" # optional MaxMind Country DB
  header_name: "X-Geo-Country"
  allow_countries: []
  block_countries: ["KP"]
  custom_cidrs:
    INTERNAL: ["10.0.0.0/8", "192.168.0.0/16"]
```

| Field | Type | Default | Description |
|---|---|---|---|
| `enabled` | `boolean` | `false` | Enable GeoIP country resolution and allow/block enforcement. |
| `db_path` | `path \| null` | `null` | Optional path to a MaxMind `GeoLite2-Country.mmdb` file loaded into RAM. |
| `header_name` | `string` | `"X-Geo-Country"` | Request header injected upstream with the resolved ISO country code. |
| `allow_countries` | `string[]` | `[]` | If non-empty, only listed ISO country codes are permitted (`403` otherwise). |
| `block_countries` | `string[]` | `[]` | Blocked ISO country codes (`403`). |
| `custom_cidrs` | `map<string, string[]>` | `{}` | Custom CIDR-to-country overrides checked before the `.mmdb` lookup. |

---

## 15. `storage` — Bounded SQLite Operational Store

Xenon persists operational state in a bounded **SQLite (WAL)** database (`<storage.data_dir>/xenon.db`) via a dedicated writer thread with a bounded queue. It stores configuration history (`config_versions`), admin/purge audit entries (`audit_log`), raw security events (`security_events`), compact hourly aggregates (`security_hourly_stats`), timeseries buckets (`timeseries_buckets`), and key/value counters (`kv_state`).

If `storage.enabled` is `false` or SQLite fails to open, Xenon falls back to in-memory storage plus `<storage.data_dir>/timeseries-history.json` for timeseries snapshots.

```yaml
storage:
  enabled: true
  data_dir: "/var/lib/xenon"
  retention_days: 7
  stats_retention_days: 30
  config_history_limit: 100
  max_security_events: 100000
  queue_capacity: 4096
  purge_interval_secs: 3600
```

| Field | Type | Default | Description |
|---|---|---|---|
| `enabled` | `boolean` | `true` | Enable the SQLite operational store (`xenon.db`). |
| `data_dir` | `path` | `"/var/lib/xenon"` | Directory holding `xenon.db` (and fallback `timeseries-history.json`). |
| `retention_days` | `integer` | `7` | Retention period for raw `security_events` (WAF / bot / IP ACL). |
| `stats_retention_days` | `integer` | `30` | Retention period for compact hourly aggregates (`security_hourly_stats`). |
| `config_history_limit` | `integer` | `100` | Maximum number of `config_versions` snapshots kept for history/rollback. |
| `max_security_events` | `integer` | `100000` | Hard row cap on `security_events` to bound disk usage under floods. |
| `queue_capacity` | `integer` | `4096` | Bounded queue capacity for the dedicated SQLite writer thread (drops increment `xenon_store_dropped_total`). |
| `purge_interval_secs` | `integer` | `3600` | Interval between retention purge and incremental vacuum/checkpoint passes. |

---

## 16. Validation Rules

`xenon validate` and every hot-reload enforce the following invariants before committing a configuration:

- `server.threads >= 1` and all `server.trusted_proxies` entries are valid IP/CIDR notations.
- `tls.static_certs` is non-empty when `tls.mode: "static"`; `tls.acme.domains` is non-empty when `tls.mode: "acme"`.
- Every pool in `upstreams` has at least one server, and every server has `weight >= 1`.
- Every route has a unique `id`, references an existing pool in `upstreams` (unless `static_root` is set), and has a valid `path_regex` if specified.
- `waf.paranoia_level` is between `1` and `4`, `waf.max_body_bytes > 0`, and all keys in `waf.rule_overrides` are numeric CRS rule IDs.
- Every custom WAF rule has a unique `id >= 100000`, valid CIDRs in `ip_cidrs`, and valid regexes (`path_regex`, `query_regex`, `body_regex`, `user_agent_regex`, `header.regex`).
- All compiled OWASP CRS v4 + custom SecLang rules must pass real `zentinel-modsec` compilation without errors.
- `bot_detection.challenge_threshold <= bot_detection.block_threshold`.
- `telemetry.otel.conditional_sampling.healthy_sample_rate` is within `[0.0, 1.0]`.
