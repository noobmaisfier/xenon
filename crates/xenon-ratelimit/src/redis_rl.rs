use parking_lot::RwLock;
use redis::aio::ConnectionManager;
use redis::Script;
use tracing::warn;

const SLIDING_WINDOW_LUA: &str = r#"
local current = redis.call('INCR', KEYS[1])
if current == 1 then
    redis.call('EXPIRE', KEYS[1], tonumber(ARGV[1]))
end
local ttl = redis.call('TTL', KEYS[1])
return {current, ttl}
"#;

pub struct RedisRateLimiter {
    conn: RwLock<Option<ConnectionManager>>,
    script: Script,
}

impl RedisRateLimiter {
    pub fn new() -> Self {
        Self {
            conn: RwLock::new(None),
            script: Script::new(SLIDING_WINDOW_LUA),
        }
    }

    pub async fn connect(&self, redis_url: &str) {
        match redis::Client::open(redis_url) {
            Ok(client) => match ConnectionManager::new(client).await {
                Ok(mgr) => {
                    *self.conn.write() = Some(mgr);
                }
                Err(e) => {
                    warn!(error = %e, "Failed to connect Redis rate limiter; falling back to local");
                }
            },
            Err(e) => {
                warn!(error = %e, "Invalid Redis URL for rate limiter");
            }
        }
    }

    pub async fn check(&self, key: &str, limit: u64, window_secs: u64) -> Option<(bool, u64, u64)> {
        let mut mgr = self.conn.read().clone()?;
        let rkey = format!("xenon:rl:{key}");
        let res: redis::RedisResult<(u64, i64)> = self
            .script
            .key(&rkey)
            .arg(window_secs.max(1))
            .invoke_async(&mut mgr)
            .await;

        match res {
            Ok((count, ttl)) => {
                let reset = ttl.max(1) as u64;
                if count > limit {
                    Some((false, 0, reset))
                } else {
                    Some((true, limit.saturating_sub(count), reset))
                }
            }
            Err(_) => None,
        }
    }
}
