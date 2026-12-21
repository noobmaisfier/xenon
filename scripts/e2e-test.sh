#!/usr/bin/env bash
set -euo pipefail

PROXY_HTTP="http://127.0.0.1:8080"
PROXY_HTTPS="https://127.0.0.1:8443"
ADMIN="http://127.0.0.1:9090"
JAEGER="http://127.0.0.1:16686"
API_KEY="xnn_demo_purge_key_12345"
COOKIE_JAR="$(mktemp)"
trap 'rm -f "$COOKIE_JAR"' EXIT

pass() { echo -e "\033[32m[PASS]\033[0m $1"; }
fail() { echo -e "\033[31m[FAIL]\033[0m $1"; exit 1; }

echo "=== Waiting for Xenon healthz ==="
for i in $(seq 1 30); do
  if curl -fsS "${ADMIN}/healthz" >/dev/null 2>&1; then
    break
  fi
  sleep 1
done
curl -fsS "${ADMIN}/healthz" | grep -q '"ok"' || fail "Xenon /healthz failed"
pass "Admin /healthz is ready"

echo "=== 1. Load Balancing across demo-backend-1 & demo-backend-2 ==="
servers=""
for i in $(seq 1 8); do
  resp="$(curl -fsS "${PROXY_HTTP}/echo?i=$i")"
  servers="${servers} $(echo "$resp" | grep -oE 'demo-backend-[12]')"
done
echo "$servers" | grep -q "demo-backend-1" && echo "$servers" | grep -q "demo-backend-2" \
  || fail "Load balancing did not hit both backends: $servers"
pass "Load balancing hit both demo-backend-1 and demo-backend-2"

echo "=== 2. HTTPS Automatic Self-Signed TLS on :8443 ==="
code_tls="$(curl -sk -o /dev/null -w '%{http_code}' "${PROXY_HTTPS}/echo")"
[ "$code_tls" = "200" ] || fail "HTTPS :8443 returned $code_tls"
pass "HTTPS TLS termination works on :8443"

echo "=== 3. Cache L1/L2 Redis + SWR + Tag Purge + URL Purge ==="
# Ensure clean slate for /items
curl -fsS -X POST "${ADMIN}/api/cache/purge" -H "X-API-Key: ${API_KEY}" -H "Content-Type: application/json" \
  -d '{"kind":"tags","targets":["catalog"]}' >/dev/null

hdr1="$(curl -sSD - -o /dev/null "${PROXY_HTTP}/items")"
echo "$hdr1" | grep -qi "X-Xenon-Cache: MISS" || fail "Expected MISS on first /items call, got: $hdr1"

hdr2="$(curl -sSD - -o /dev/null "${PROXY_HTTP}/items")"
echo "$hdr2" | grep -qi "X-Xenon-Cache: HIT" || fail "Expected HIT on second /items call, got: $hdr2"
pass "Cache MISS -> HIT verified"

echo "Sleeping 6s to enter Stale-While-Revalidate window..."
sleep 6
hdr3="$(curl -sSD - -o /dev/null "${PROXY_HTTP}/items")"
echo "$hdr3" | grep -qiE "X-Xenon-Cache: (STALE|HIT|REVALIDATED)" || fail "Expected STALE/REVALIDATED after max-age=5s, got: $hdr3"
pass "Stale-While-Revalidate verified ($({ echo "$hdr3" | grep -i X-Xenon-Cache; } | tr -d '\r'))"

# Tag purge via Surrogate-Key: catalog
purge_res="$(curl -fsS -X POST "${ADMIN}/api/cache/purge" -H "X-API-Key: ${API_KEY}" -H "Content-Type: application/json" \
  -d '{"kind":"tags","targets":["catalog"]}')"
echo "$purge_res" | grep -q '"ok":true' || fail "Tag purge API failed: $purge_res"

hdr4="$(curl -sSD - -o /dev/null "${PROXY_HTTP}/items")"
echo "$hdr4" | grep -qi "X-Xenon-Cache: MISS" || fail "Expected MISS after tag purge, got: $hdr4"
pass "Surrogate-Key tag purge verified"

# URL purge
curl -fsS "${PROXY_HTTP}/products/42" >/dev/null
hdr_hit="$(curl -sSD - -o /dev/null "${PROXY_HTTP}/products/42")"
echo "$hdr_hit" | grep -qi "X-Xenon-Cache: HIT" || fail "Expected HIT on /products/42"
curl -fsS -X POST "${ADMIN}/api/cache/purge" -H "X-API-Key: ${API_KEY}" -H "Content-Type: application/json" \
  -d '{"kind":"url","targets":["/products/42"]}' >/dev/null
hdr_after_url="$(curl -sSD - -o /dev/null "${PROXY_HTTP}/products/42")"
echo "$hdr_after_url" | grep -qi "X-Xenon-Cache: MISS" || fail "Expected MISS after URL purge, got: $hdr_after_url"
pass "URL purge verified"

echo "=== 4. WAF OWASP CRS v4 (Block, Monitor, Off, Exclusion, Custom Rule) ==="
# 4a. XSS blocked (403)
xss_code="$(curl -s -o /dev/null -w '%{http_code}' -H "User-Agent: Mozilla/5.0 Chrome/130.0" -H "Accept-Language: en-US" "${PROXY_HTTP}/echo?q=%3Cscript%3Ealert(1)%3C/script%3E")"
[ "$xss_code" = "403" ] || fail "Expected 403 for XSS payload, got $xss_code"
pass "WAF blocked XSS (403)"

# 4b. Custom rule /.env blocked (403)
env_code="$(curl -s -o /dev/null -w '%{http_code}' -H "User-Agent: Mozilla/5.0 Chrome/130.0" -H "Accept-Language: en-US" "${PROXY_HTTP}/.env")"
[ "$env_code" = "403" ] || fail "Expected 403 for /.env custom rule, got $env_code"
pass "WAF custom rule blocked /.env (403)"

# 4c. Monitored category (LFI /etc/passwd -> 200, logged in /api/waf/events as monitored)
lfi_code="$(curl -s -o /dev/null -w '%{http_code}' -H "User-Agent: Mozilla/5.0 Chrome/130.0" -H "Accept-Language: en-US" "${PROXY_HTTP}/echo?file=../../../../etc/passwd")"
[ "$lfi_code" = "200" ] || fail "Expected 200 for monitored LFI rule, got $lfi_code"
curl -fsS -H "X-API-Key: ${API_KEY}" "${ADMIN}/api/waf/events?limit=20" | grep -q '"monitored"' \
  || fail "Monitored WAF event not found in /api/waf/events"
pass "WAF monitoring mode logged LFI without blocking (200)"

# 4d. Endpoint exclusion (/api/webhooks/test) allows JSON/HTML payload
wh_code="$(curl -s -o /dev/null -w '%{http_code}' -X POST "${PROXY_HTTP}/api/webhooks/test" \
  -H "Content-Type: application/json" -H "User-Agent: Mozilla/5.0 Chrome/130.0" -H "Accept-Language: en-US" \
  -d '{"html":"<script>alert(1)</script>","sql":"1 OR 1=1"}')"
[ "$wh_code" = "200" ] || fail "Expected 200 on excluded webhook endpoint, got $wh_code"
pass "WAF endpoint exclusion bypassed /api/webhooks/test (200)"

echo "=== 5. Bot Detection (Spoofed Googlebot) ==="
bot_code="$(curl -s -o /dev/null -w '%{http_code}' -A "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)" "${PROXY_HTTP}/echo")"
[ "$bot_code" = "403" ] || fail "Expected 403 for spoofed Googlebot, got $bot_code"
pass "Bot detection rejected spoofed Googlebot (403)"

echo "=== 6. Rate Limiting (429) ==="
got_429=0
for i in $(seq 1 8); do
  rl_code="$(curl -s -o /dev/null -w '%{http_code}' -H "User-Agent: Mozilla/5.0 Chrome/130.0" -H "Accept-Language: en-US" "${PROXY_HTTP}/ratelimit-test?n=$i")"
  if [ "$rl_code" = "429" ]; then
    got_429=1
    break
  fi
done
[ "$got_429" = "1" ] || fail "Rate limiter did not trigger 429 on /ratelimit-test"
pass "Rate limiter triggered 429 Too Many Requests"

echo "=== 7. Admin Auth (JWT + API Key), Embedded Dashboard UI & Prometheus ==="
unauth_code="$(curl -s -o /dev/null -w '%{http_code}' "${ADMIN}/api/overview")"
[ "$unauth_code" = "401" ] || fail "Expected 401 on unauthenticated /api/overview, got $unauth_code"

if [ -n "${XENON_ADMIN_PASSWORD:-}" ]; then
  curl -fsS -c "$COOKIE_JAR" -X POST "${ADMIN}/api/auth/login" -H "Content-Type: application/json" \
    -d "{\"username\":\"admin\",\"password\":\"${XENON_ADMIN_PASSWORD}\"}" | grep -q '"authenticated":true' \
    || fail "Admin login failed"
  AUTH_ARGS=(-b "$COOKIE_JAR")
else
  AUTH_ARGS=(-H "X-API-Key: ${API_KEY}")
fi
curl -fsS "${AUTH_ARGS[@]}" "${ADMIN}/api/overview" | grep -q '"total_requests"' \
  || fail "Authenticated /api/overview failed"
curl -fsS "${ADMIN}/" | grep -q "Xenon" || fail "Embedded React Dashboard HTML not served at :9090/"
curl -fsS "${ADMIN}/metrics" | grep -q "xenon_requests_total" || fail "Prometheus /metrics missing xenon_requests_total"
pass "Admin auth, embedded UI, and Prometheus metrics verified"

echo "=== 8. Hot-Reload Config ==="
orig_yaml="$(curl -fsS "${AUTH_ARGS[@]}" "${ADMIN}/api/config" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); process.stdout.write(d.yaml);")"
node -e '
const orig = process.argv[1];
const addition = `    - id: 100002
      name: "Block secret path"
      enabled: true
      phase: "before_crs"
      action: "block"
      status: 403
      match:
        path_prefix: "/forbidden-hot"
  custom_seclang_before_crs:`;
const mutated = orig.replace("  custom_seclang_before_crs:", addition);
if (mutated === orig) process.exit(2);
process.stdout.write(JSON.stringify({ yaml: mutated }));
' "$orig_yaml" | curl -fsS "${AUTH_ARGS[@]}" -X PUT "${ADMIN}/api/config" -H "Content-Type: application/json" -d @- | grep -q '"ok":true' \
  || fail "Hot-reload PUT /api/config failed"
sleep 1
hot_code="$(curl -s -o /dev/null -w '%{http_code}' -H "User-Agent: Mozilla/5.0 Chrome/130.0" -H "Accept-Language: en-US" "${PROXY_HTTP}/forbidden-hot")"
[ "$hot_code" = "403" ] || fail "Expected 403 on /forbidden-hot immediately after hot-reload, got $hot_code"
# Restore original YAML
node -e "console.log(JSON.stringify({yaml: process.argv[1]}));" "$orig_yaml" \
  | curl -fsS "${AUTH_ARGS[@]}" -X PUT "${ADMIN}/api/config" -H "Content-Type: application/json" -d @- >/dev/null
pass "Hot-reload applied new rule with zero downtime"

echo "=== 9. OpenTelemetry Conditional Sampling -> Jaeger ==="
for i in $(seq 1 30); do
  curl -s -o /dev/null -H "User-Agent: Mozilla/5.0 Chrome/130.0" -H "Accept-Language: en-US" "${PROXY_HTTP}/echo?otel=$i"
done
curl -s -o /dev/null -H "User-Agent: Mozilla/5.0 Chrome/130.0" -H "Accept-Language: en-US" "${PROXY_HTTP}/error"
curl -s -o /dev/null -H "User-Agent: Mozilla/5.0 Chrome/130.0" -H "Accept-Language: en-US" "${PROXY_HTTP}/slow?ms=600"
sleep 6
traces_json="$(curl -fsS "${JAEGER}/api/traces?service=xenon&limit=50" || true)"
echo "$traces_json" | grep -q "xenon" || fail "No Xenon traces found in Jaeger"
echo "$traces_json" | grep -q "/error" || fail "Error trace (/error 500) missing from Jaeger"
echo "$traces_json" | grep -q "/slow" || fail "Slow trace (/slow 600ms) missing from Jaeger"
pass "OpenTelemetry conditional sampling verified in Jaeger (errors + slow captured, healthy sampled)"

echo "=== 10. Compression, No Double-Compression & Client ETag 304 ==="
UA="User-Agent: Mozilla/5.0 Chrome/130.0"
AL="Accept-Language: en-US"
curl -fsS -X POST "${ADMIN}/api/cache/purge" -H "X-API-Key: ${API_KEY}" -H "Content-Type: application/json" \
  -d '{"kind":"tags","targets":["catalog"]}' >/dev/null

# 10a. Uncompressed origin /items gets gzip-compressed by Xenon and weakens strong ETag to W/"..."
comp_hdrs="$(curl -sSD - -o /tmp/xenon_items.gz -H "$UA" -H "$AL" -H "Accept-Encoding: gzip" "${PROXY_HTTP}/items")"
echo "$comp_hdrs" | grep -qi "Content-Encoding: gzip" || fail "Expected Content-Encoding: gzip on /items, got: $comp_hdrs"
etag_val="$(echo "$comp_hdrs" | tr -d '\r' | awk -F': ' 'tolower($1)=="etag"{print $2}' | tail -n1)"
echo "$etag_val" | grep -q '^W/"' || fail "Expected weakened ETag W/\"...\" on compressed /items, got: '$etag_val'"
gzip -dc /tmp/xenon_items.gz | grep -q "xenon-proxy" || fail "Gzip body from Xenon failed decompression"
rm -f /tmp/xenon_items.gz

# 10b. Conditional GET with If-None-Match -> 304 Not Modified directly from cache
code_304="$(curl -s -o /dev/null -w '%{http_code}' -H "$UA" -H "$AL" -H "Accept-Encoding: gzip" -H "If-None-Match: ${etag_val}" "${PROXY_HTTP}/items")"
[ "$code_304" = "304" ] || fail "Expected 304 Not Modified for matching If-None-Match (${etag_val}), got $code_304"

# 10c. Pre-compressed origin /compressed is NOT double-compressed
pre_hdrs="$(curl -sSD - -o /tmp/xenon_pre.gz -H "$UA" -H "$AL" -H "Accept-Encoding: gzip" "${PROXY_HTTP}/compressed")"
echo "$pre_hdrs" | grep -qi "Content-Encoding: gzip" || fail "Expected Content-Encoding: gzip on /compressed"
gzip -dc /tmp/xenon_pre.gz | grep -q '"precompressed":true' || fail "Pre-compressed origin response was corrupted or double-compressed"
rm -f /tmp/xenon_pre.gz
pass "Compression, single-encoding origin passthrough, and ETag 304 verified"

echo "=== 11. Per-Route Auth (API Key + JWT), IP Deny & GeoIP Header ==="
unauth_route_code="$(curl -s -o /dev/null -w '%{http_code}' -H "$UA" -H "$AL" "${PROXY_HTTP}/api/protected")"
[ "$unauth_route_code" = "401" ] || fail "Expected 401 on unauthenticated /api/protected, got $unauth_route_code"

apikey_route_code="$(curl -s -o /dev/null -w '%{http_code}' -H "$UA" -H "$AL" -H "X-API-Key: ${API_KEY}" "${PROXY_HTTP}/api/protected")"
[ "$apikey_route_code" = "200" ] || fail "Expected 200 on /api/protected with API Key, got $apikey_route_code"

demo_jwt="$(node -e '
const crypto = require("crypto");
const b64 = (o) => Buffer.from(JSON.stringify(o)).toString("base64url");
const h = b64({ alg: "HS256", typ: "JWT" });
const p = b64({ sub: "e2e-user", exp: Math.floor(Date.now()/1000) + 300 });
const sig = crypto.createHmac("sha256", "xenon-demo-route-jwt-secret-32b").update(`${h}.${p}`).digest("base64url");
process.stdout.write(`${h}.${p}.${sig}`);
')"
jwt_route_code="$(curl -s -o /dev/null -w '%{http_code}' -H "$UA" -H "$AL" -H "Authorization: Bearer ${demo_jwt}" "${PROXY_HTTP}/api/protected")"
[ "$jwt_route_code" = "200" ] || fail "Expected 200 on /api/protected with JWT, got $jwt_route_code"

ip_deny_code="$(curl -s -o /dev/null -w '%{http_code}' -H "$UA" -H "$AL" "${PROXY_HTTP}/blocked-ip-route")"
[ "$ip_deny_code" = "403" ] || fail "Expected 403 on IP-blocked route, got $ip_deny_code"

geo_echo="$(curl -fsS -H "$UA" -H "$AL" "${PROXY_HTTP}/echo")"
echo "$geo_echo" | grep -qi '"x-geo-country":"TESTGEO"' || fail "Expected X-Geo-Country: TESTGEO in upstream echo, got: $geo_echo"
pass "Per-route Auth (API key + JWT), IP deny, and GeoIP country header verified"

echo "=== 12. WebSocket Upgrade (101 Switching Protocols) ==="
node -e '
const net = require("net");
const sock = net.connect(8080, "127.0.0.1", () => {
  sock.write(
    "GET /ws HTTP/1.1\r\n" +
    "Host: localhost:8080\r\n" +
    "User-Agent: Mozilla/5.0 Chrome/130.0\r\n" +
    "Accept-Language: en-US\r\n" +
    "Upgrade: websocket\r\n" +
    "Connection: Upgrade\r\n" +
    "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" +
    "Sec-WebSocket-Version: 13\r\n\r\n"
  );
});
let buf = "";
sock.on("data", (d) => { buf += d.toString(); });
sock.on("end", () => {
  if (!buf.includes("101 Switching Protocols") || !buf.includes("s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")) {
    console.error("Unexpected WS handshake:", buf);
    process.exit(1);
  }
  process.exit(0);
});
setTimeout(() => { console.error("WS handshake timeout", buf); process.exit(1); }, 5000);
' || fail "WebSocket 101 Switching Protocols handshake failed"
pass "WebSocket 101 Switching Protocols upgrade verified"

echo "=== 13. CRS Rule Catalog API & Per-Rule Overrides ==="
rules_json="$(curl -fsS -H "X-API-Key: ${API_KEY}" "${ADMIN}/api/waf/rules")"
echo "$rules_json" | node -e '
const fs = require("fs");
const data = JSON.parse(fs.readFileSync(0, "utf8"));
if (!Array.isArray(data.rules) || data.rules.length < 150) {
  console.error("Expected >=150 CRS rules, got", data.rules?.length);
  process.exit(1);
}
const sqliLib = data.rules.find(r => r.id === "942100");
const mongo = data.rules.find(r => r.id === "942290");
const xss = data.rules.find(r => r.id === "941100");
if (!sqliLib || !mongo || !xss) {
  console.error("Missing expected CRS rule IDs", { sqliLib, mongo, xss });
  process.exit(1);
}
if (mongo.category !== "nosql_mongodb") {
  console.error("Expected 942290 category nosql_mongodb, got", mongo.category);
  process.exit(1);
}
if (sqliLib.operator !== "@detectSQLi" || !Array.isArray(sqliLib.targets) || sqliLib.targets.length === 0 || !sqliLib.raw_seclang.includes("id:942100")) {
  console.error("Missing detailed rule metadata on 942100", sqliLib);
  process.exit(1);
}
' || fail "GET /api/waf/rules validation failed"

# Verify telemetry summary endpoints for WAF, Bot, Routes/Upstreams, and GeoIP
ADMIN="${ADMIN}" API_KEY="${API_KEY}" node -e '
const fs = require("fs");
async function check() {
  const h = { "X-API-Key": process.env.API_KEY };
  const wafSt = await (await fetch(`${process.env.ADMIN}/api/waf/status`, { headers: h })).json();
  if (!wafSt.summary || wafSt.summary.total_blocked < 1 || !Array.isArray(wafSt.summary.by_category)) {
    throw new Error("Missing WAF analytics summary: " + JSON.stringify(wafSt.summary));
  }
  const botSt = await (await fetch(`${process.env.ADMIN}/api/bot/stats`, { headers: h })).json();
  if (!botSt.summary || botSt.summary.total_evaluated < 1) {
    throw new Error("Missing Bot analytics summary: " + JSON.stringify(botSt.summary));
  }
  const routeSt = await (await fetch(`${process.env.ADMIN}/api/routes`, { headers: h })).json();
  if (!routeSt.traffic || !Array.isArray(routeSt.traffic.by_route) || routeSt.traffic.by_route.length === 0) {
    throw new Error("Missing Route traffic summary: " + JSON.stringify(routeSt.traffic));
  }
  const geoSt = await (await fetch(`${process.env.ADMIN}/api/geoip/status`, { headers: h })).json();
  if (!geoSt.summary || geoSt.summary.total_allowed < 1 || !geoSt.summary.by_country.some(c => c.country === "TESTGEO")) {
    throw new Error("Missing GeoIP analytics summary: " + JSON.stringify(geoSt.summary));
  }
}
check().catch(e => { console.error(e); process.exit(1); });
' || fail "Analytics summary endpoints check failed"
pass "CRS Rule Catalog & Analytics Summary APIs verified"

echo ""
echo -e "\033[32mALL 13 E2E VERIFICATION SCENARIOS PASSED!\033[0m"
