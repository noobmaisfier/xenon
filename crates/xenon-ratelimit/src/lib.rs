pub mod local;
pub mod redis_rl;

use arc_swap::ArcSwap;
use local::LocalRateLimiter;
use redis_rl::RedisRateLimiter;
use std::sync::Arc;
use xenon_config::{RateLimitBackendKind, RateLimitConfig, RateLimitKeyBy, RateLimitRule};

/// Request data that the extra rate-limit key dimensions can draw from.
#[derive(Debug, Clone, Copy, Default)]
pub struct RateLimitExtras<'a> {
    pub cookie_header: Option<&'a str>,
    pub query: Option<&'a str>,
    pub country: Option<&'a str>,
}

#[derive(Debug, Clone)]
pub struct RateLimitResult {
    pub allowed: bool,
    pub limit: u64,
    pub remaining: u64,
    pub reset_secs: u64,
}

pub struct RateLimiter {
    config: ArcSwap<RateLimitConfig>,
    local: LocalRateLimiter,
    redis: RedisRateLimiter,
}

impl RateLimiter {
    pub fn new(initial: RateLimitConfig) -> Arc<Self> {
        Arc::new(Self {
            config: ArcSwap::from_pointee(initial),
            local: LocalRateLimiter::new(),
            redis: RedisRateLimiter::new(),
        })
    }

    pub async fn init_redis(&self) {
        let cfg = self.config.load();
        if cfg.enabled && cfg.backend == RateLimitBackendKind::Redis {
            self.redis.connect(&cfg.redis_url).await;
        }
    }

    pub fn reconfigure(&self, cfg: RateLimitConfig) {
        self.config.store(Arc::new(cfg));
    }

    pub fn config(&self) -> Arc<RateLimitConfig> {
        self.config.load_full()
    }

    pub async fn check(
        &self,
        client_ip: &str,
        route_id: &str,
        path: &str,
        header_lookup: impl Fn(&str) -> Option<String>,
        extras: RateLimitExtras<'_>,
        route_override: Option<&RateLimitRule>,
    ) -> RateLimitResult {
        let cfg = self.config.load();
        if !cfg.enabled {
            return RateLimitResult {
                allowed: true,
                limit: 0,
                remaining: 0,
                reset_secs: 0,
            };
        }

        let matched_rule = route_override.or_else(|| {
            cfg.rules.iter().find(|r| {
                r.path_prefix
                    .as_ref()
                    .is_some_and(|p| path.starts_with(p.as_str()))
            })
        });

        let (scope_tag, limit, window_secs, key_by, header_name, cookie_name, query_param) =
            if let Some(rule) = matched_rule {
                let tag = if let Some(prefix) = &rule.path_prefix {
                    format!("rule:{}", key_digest(prefix))
                } else {
                    format!("route:{}", key_digest(route_id))
                };
                (
                    tag,
                    rule.burst.max(rule.rps),
                    rule.window_secs.max(1),
                    rule.key_by,
                    rule.header_name.as_deref(),
                    rule.cookie_name.as_deref(),
                    rule.query_param.as_deref(),
                )
            } else {
                (
                    "default".to_string(),
                    cfg.default_burst.max(cfg.default_rps),
                    cfg.window_secs.max(1),
                    cfg.key_by,
                    cfg.header_name.as_deref(),
                    cfg.cookie_name.as_deref(),
                    cfg.query_param.as_deref(),
                )
            };

        let key = match key_by {
            RateLimitKeyBy::Ip => format!("{scope_tag}:ip:{client_ip}"),
            RateLimitKeyBy::Route => format!("{scope_tag}:route:{route_id}"),
            RateLimitKeyBy::IpAndRoute => format!("{scope_tag}:ip_route:{client_ip}:{route_id}"),
            RateLimitKeyBy::Header => match header_name.and_then(&header_lookup) {
                Some(val) => format!(
                    "{scope_tag}:hdr:{}:val:{}",
                    header_name.unwrap_or(""),
                    key_digest(&val)
                ),
                None => format!(
                    "{scope_tag}:hdr:{}:ip:{client_ip}",
                    header_name.unwrap_or("")
                ),
            },
            RateLimitKeyBy::Cookie => {
                let name = cookie_name.unwrap_or("session");
                match extras
                    .cookie_header
                    .and_then(|header| cookie_value(header, name))
                {
                    Some(val) => format!("{scope_tag}:cookie:{name}:val:{}", key_digest(&val)),
                    None => format!("{scope_tag}:cookie:{name}:ip:{client_ip}"),
                }
            }
            RateLimitKeyBy::Query => {
                let name = query_param.unwrap_or("id");
                match extras.query.and_then(|query| query_value(query, name)) {
                    Some(val) => format!("{scope_tag}:query:{name}:val:{}", key_digest(&val)),
                    None => format!("{scope_tag}:query:{name}:ip:{client_ip}"),
                }
            }
            RateLimitKeyBy::Country => {
                format!("{scope_tag}:country:{}", extras.country.unwrap_or("UNKNOWN"))
            }
        };

        if cfg.backend == RateLimitBackendKind::Redis {
            if let Some((allowed, remaining, reset_secs)) =
                self.redis.check(&key, limit, window_secs).await
            {
                return RateLimitResult {
                    allowed,
                    limit,
                    remaining,
                    reset_secs,
                };
            }
        }

        let (allowed, remaining) = self.local.check(&key, limit, window_secs);
        RateLimitResult {
            allowed,
            limit,
            remaining,
            reset_secs: window_secs,
        }
    }
}

/// Deterministic FNV-1a 64-bit digest to bound dynamic rate-limit key lengths
/// and prevent separator injection across both local memory and Redis.
fn key_digest(value: &str) -> String {
    let mut hash: u64 = 0xcbf29ce484222325;
    for byte in value.bytes() {
        hash ^= byte as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    format!("{hash:016x}")
}

/// Decodes `%XX` escapes and `+` as space in query string keys/values.
fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                let hex = |b: u8| (b as char).to_digit(16);
                if let (Some(hi), Some(lo)) = (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                    out.push((hi * 16 + lo) as u8);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Extracts one cookie value out of a `Cookie:` header.
fn cookie_value(header: &str, name: &str) -> Option<String> {
    header.split(';').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        (k.trim() == name).then(|| v.trim().to_string())
    })
}

/// Extracts one parameter out of a raw query string (`a=1&b=2`), percent-decoding
/// both the key and the value.
fn query_value(query: &str, name: &str) -> Option<String> {
    query.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        (percent_decode(k) == name).then(|| percent_decode(v))
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn extracts_cookie_and_query_values() {
        let cookies = "a=1; session=abc123; b=2";
        assert_eq!(cookie_value(cookies, "session"), Some("abc123".to_string()));
        assert_eq!(cookie_value(cookies, "missing"), None);
        let query = "page=2&q=hello+world&%69d=foo%20bar&flag";
        assert_eq!(query_value(query, "q"), Some("hello world".to_string()));
        assert_eq!(query_value(query, "id"), Some("foo bar".to_string()));
        assert_eq!(query_value(query, "flag"), Some(String::new()));
        assert_eq!(query_value(query, "missing"), None);
    }

    #[test]
    fn key_digest_is_fixed_length_and_deterministic() {
        let a = key_digest("short");
        let b = key_digest(&"x".repeat(4096));
        assert_eq!(a.len(), 16);
        assert_eq!(b.len(), 16);
        assert_eq!(a, key_digest("short"));
        assert_ne!(a, key_digest("other"));
    }

    use super::*;

    #[tokio::test]
    async fn local_rate_limiter_enforces_burst_limit() {
        let limiter = RateLimiter::new(RateLimitConfig {
            enabled: true,
            backend: RateLimitBackendKind::Local,
            default_rps: 3,
            default_burst: 3,
            window_secs: 5,
            ..Default::default()
        });

        for i in 0..3 {
            let res = limiter
                .check(
                    "10.0.0.1",
                    "r1",
                    "/api",
                    |_| None,
                    RateLimitExtras::default(),
                    None,
                )
                .await;
            assert!(res.allowed, "request {i} should be allowed");
        }
        let blocked = limiter
            .check(
                "10.0.0.1",
                "r1",
                "/api",
                |_| None,
                RateLimitExtras::default(),
                None,
            )
            .await;
        assert!(!blocked.allowed, "4th request should hit 429");
        assert_eq!(blocked.remaining, 0);
    }

    #[tokio::test]
    async fn rules_with_same_window_have_isolated_counters() {
        use xenon_config::RateLimitRule;
        let limiter = RateLimiter::new(RateLimitConfig {
            enabled: true,
            backend: RateLimitBackendKind::Local,
            default_rps: 10,
            default_burst: 10,
            window_secs: 60,
            rules: vec![
                RateLimitRule {
                    name: "rule_a".to_string(),
                    path_prefix: Some("/api/a".to_string()),
                    rps: 1,
                    burst: 1,
                    window_secs: 60,
                    key_by: RateLimitKeyBy::Ip,
                    header_name: None,
                    cookie_name: None,
                    query_param: None,
                },
                RateLimitRule {
                    name: "rule_b".to_string(),
                    path_prefix: Some("/api/b".to_string()),
                    rps: 1,
                    burst: 1,
                    window_secs: 60,
                    key_by: RateLimitKeyBy::Ip,
                    header_name: None,
                    cookie_name: None,
                    query_param: None,
                },
            ],
            ..Default::default()
        });

        let a1 = limiter
            .check("10.0.0.9", "r", "/api/a", |_| None, RateLimitExtras::default(), None)
            .await;
        let a2 = limiter
            .check("10.0.0.9", "r", "/api/a", |_| None, RateLimitExtras::default(), None)
            .await;
        let b1 = limiter
            .check("10.0.0.9", "r", "/api/b", |_| None, RateLimitExtras::default(), None)
            .await;
        assert!(a1.allowed);
        assert!(!a2.allowed);
        assert!(b1.allowed, "rule /api/b must not share counter with /api/a");
    }
}
