use hickory_resolver::proto::rr::RData;
use hickory_resolver::Resolver;
use moka::future::Cache;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;

const MAX_CONCURRENT_FCRDNS: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifiedBotOutcome {
    NotBotClaim,
    VerifiedGoodBot,
    SpoofedGoodBot,
}

struct BotIdentityPattern {
    name: &'static str,
    ua_needle: &'static str,
    rdns_suffixes: &'static [&'static str],
}

const KNOWN_GOOD_BOTS: &[BotIdentityPattern] = &[
    BotIdentityPattern {
        name: "googlebot",
        ua_needle: "googlebot",
        rdns_suffixes: &[".googlebot.com.", ".google.com."],
    },
    BotIdentityPattern {
        name: "bingbot",
        ua_needle: "bingbot",
        rdns_suffixes: &[".search.msn.com."],
    },
    BotIdentityPattern {
        name: "applebot",
        ua_needle: "applebot",
        rdns_suffixes: &[".applebot.apple.com."],
    },
    BotIdentityPattern {
        name: "duckduckbot",
        ua_needle: "duckduckbot",
        rdns_suffixes: &[".duckduckgo.com."],
    },
];

pub struct VerifiedBotChecker {
    resolver: Option<hickory_resolver::TokioResolver>,
    cache: Cache<(IpAddr, &'static str), bool>,
    dns_permits: Arc<Semaphore>,
}

impl VerifiedBotChecker {
    pub fn new() -> Self {
        let resolver = match Resolver::builder_tokio() {
            Ok(builder) => match builder.build() {
                Ok(resolver) => Some(resolver),
                Err(e) => {
                    tracing::warn!(error = %e, "Failed to initialize DNS resolver for verified-bot FCrDNS checks");
                    None
                }
            },
            Err(e) => {
                tracing::warn!(error = %e, "Failed to read system DNS configuration for verified-bot FCrDNS checks");
                None
            }
        };
        let cache = Cache::builder()
            .max_capacity(10_000)
            .time_to_live(Duration::from_secs(3600))
            .build();
        Self {
            resolver,
            cache,
            dns_permits: Arc::new(Semaphore::new(MAX_CONCURRENT_FCRDNS)),
        }
    }

    pub fn detect_claimed_bot<'a>(
        user_agent: &str,
        allowed_bots: &[String],
    ) -> Option<(&'static str, &'static [&'static str])> {
        let ua_lower = user_agent.to_ascii_lowercase();
        for pat in KNOWN_GOOD_BOTS {
            if ua_lower.contains(pat.ua_needle)
                && allowed_bots.iter().any(|b| b.eq_ignore_ascii_case(pat.name))
            {
                return Some((pat.name, pat.rdns_suffixes));
            }
        }
        None
    }

    /// Perform cached reverse + forward DNS verification (FCrDNS) to detect good bots vs spoofers.
    pub async fn verify(
        &self,
        ip: IpAddr,
        user_agent: &str,
        allowed_bots: &[String],
        dns_enabled: bool,
    ) -> (VerifiedBotOutcome, Option<&'static str>) {
        let Some((bot_name, suffixes)) = Self::detect_claimed_bot(user_agent, allowed_bots) else {
            return (VerifiedBotOutcome::NotBotClaim, None);
        };

        if !dns_enabled {
            return (VerifiedBotOutcome::SpoofedGoodBot, Some(bot_name));
        }

        if let Some(cached) = self.cache.get(&(ip, bot_name)).await {
            return if cached {
                (VerifiedBotOutcome::VerifiedGoodBot, Some(bot_name))
            } else {
                (VerifiedBotOutcome::SpoofedGoodBot, Some(bot_name))
            };
        }

        if self.resolver.is_none() {
            // Do not cache negative outcomes while DNS verification is unavailable.
            return (VerifiedBotOutcome::SpoofedGoodBot, Some(bot_name));
        }

        let Ok(_permit) = self.dns_permits.try_acquire() else {
            // Saturated under spoofed bot flood: treat as unverified without caching.
            return (VerifiedBotOutcome::SpoofedGoodBot, Some(bot_name));
        };

        let verified = self.fcrdns_check(ip, suffixes).await;
        self.cache.insert((ip, bot_name), verified).await;
        if verified {
            (VerifiedBotOutcome::VerifiedGoodBot, Some(bot_name))
        } else {
            (VerifiedBotOutcome::SpoofedGoodBot, Some(bot_name))
        }
    }

    async fn fcrdns_check(&self, ip: IpAddr, suffixes: &[&str]) -> bool {
        if ip.is_loopback() {
            return false;
        }
        let Some(resolver) = &self.resolver else {
            return false;
        };

        let Ok(Ok(ptr_lookup)) = tokio::time::timeout(
            Duration::from_millis(450),
            resolver.reverse_lookup(ip),
        )
        .await
        else {
            return false;
        };

        for record in ptr_lookup.answers() {
            let RData::PTR(ptr) = &record.data else {
                continue;
            };
            let fqdn = ptr.to_ascii().to_ascii_lowercase();
            if suffixes.iter().any(|suf| fqdn.ends_with(suf)) {
                if let Ok(Ok(fwd)) = tokio::time::timeout(
                    Duration::from_millis(450),
                    resolver.lookup_ip(fqdn.as_str()),
                )
                .await
                {
                    if fwd.iter().any(|resolved| resolved == ip) {
                        return true;
                    }
                }
            }
        }
        false
    }
}
