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

        let (limit, window_secs, key_by, header_name, cookie_name, query_param) =
            if let Some(rule) = matched_rule {
                (
                    rule.burst.max(rule.rps),
                    rule.window_secs.max(1),
                    rule.key_by,
                    rule.header_name.as_deref(),
                    rule.cookie_name.as_deref(),
                    rule.query_param.as_deref(),
                )
            } else {
                (
                    cfg.default_burst.max(cfg.default_rps),
                    cfg.window_secs.max(1),
                    cfg.key_by,
                    cfg.header_name.as_deref(),
                    cfg.cookie_name.as_deref(),
                    cfg.query_param.as_deref(),
                )
            };

        let key = match key_by {
            RateLimitKeyBy::Ip => format!("ip:{client_ip}"),
            RateLimitKeyBy::Route => format!("route:{route_id}"),
            RateLimitKeyBy::IpAndRoute => format!("ip_route:{client_ip}:{route_id}"),
            RateLimitKeyBy::Header => {
                let val = header_name
                    .and_then(&header_lookup)
                    .unwrap_or_else(|| client_ip.to_string());
                format!("hdr:{val}")
            }
            RateLimitKeyBy::Cookie => {
                let name = cookie_name.unwrap_or("session");
                let val = extras
                    .cookie_header
                    .and_then(|header| cookie_value(header, name))
                    .unwrap_or_else(|| client_ip.to_string());
                format!("cookie:{name}={val}")
            }
            RateLimitKeyBy::Query => {
                let name = query_param.unwrap_or("id");
                let val = extras
                    .query
                    .and_then(|query| query_value(query, name))
                    .unwrap_or_else(|| client_ip.to_string());
                format!("query:{name}={val}")
            }
            RateLimitKeyBy::Country => {
                format!("country:{}", extras.country.unwrap_or("UNKNOWN"))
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

/// Extracts one cookie value out of a `Cookie:` header.
fn cookie_value(header: &str, name: &str) -> Option<String> {
    header.split(';').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        (k.trim() == name).then(|| v.trim().to_string())
    })
}

/// Extracts one parameter out of a raw query string (`a=1&b=2`).
fn query_value(query: &str, name: &str) -> Option<String> {
    query.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        (k == name).then(|| v.to_string())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_cookie_and_query_values() {
        let cookies = "a=1; session=abc123; b=2";
        assert_eq!(cookie_value(cookies, "session"), Some("abc123".to_string()));
        assert_eq!(cookie_value(cookies, "missing"), None);
        let query = "page=2&q=hello&flag";
        assert_eq!(query_value(query, "q"), Some("hello".to_string()));
        assert_eq!(query_value(query, "flag"), Some(String::new()));
        assert_eq!(query_value(query, "missing"), None);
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
}
