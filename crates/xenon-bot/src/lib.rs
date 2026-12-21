pub mod behavior;
pub mod challenge;
pub mod fingerprint;
pub mod verified_bots;

use arc_swap::ArcSwap;
use behavior::BehaviorTracker;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::sync::Arc;
use verified_bots::{VerifiedBotChecker, VerifiedBotOutcome};
use xenon_config::{BotDetectionConfig, BotMode};

pub use challenge::{
    create_challenge_seed, issue_pass_cookie, render_challenge_html, validate_pass_cookie,
    verify_pow_solution, BOT_PASS_COOKIE_NAME,
};
pub use fingerprint::{compute_fingerprint, BotRequestMeta, TlsFingerprintInfo};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BotAction {
    Allow,
    VerifiedBot,
    Monitor,
    Challenge,
    Block,
}

impl BotAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::VerifiedBot => "verified_bot",
            Self::Monitor => "monitor",
            Self::Challenge => "challenge",
            Self::Block => "block",
        }
    }
}

#[derive(Debug, Clone)]
pub struct BotDecision {
    pub score: u8,
    pub action: BotAction,
    pub fingerprint: String,
    pub signals: Vec<String>,
}

pub struct BotEngine {
    config: ArcSwap<BotDetectionConfig>,
    verified: VerifiedBotChecker,
    behavior: BehaviorTracker,
}

impl BotEngine {
    pub fn new(initial: BotDetectionConfig) -> Arc<Self> {
        Arc::new(Self {
            config: ArcSwap::from_pointee(initial),
            verified: VerifiedBotChecker::new(),
            behavior: BehaviorTracker::new(),
        })
    }

    pub fn reconfigure(&self, cfg: BotDetectionConfig) {
        self.config.store(Arc::new(cfg));
    }

    pub fn config(&self) -> Arc<BotDetectionConfig> {
        self.config.load_full()
    }

    pub fn record_status(&self, ip: IpAddr, status: u16) {
        self.behavior.record_status(ip, status);
    }

    pub async fn evaluate(&self, meta: &BotRequestMeta<'_>) -> BotDecision {
        let cfg = self.config.load();
        let fp = compute_fingerprint(meta);

        if !cfg.enabled {
            return BotDecision {
                score: 0,
                action: BotAction::Allow,
                fingerprint: fp,
                signals: Vec::new(),
            };
        }

        if cfg.bypass_paths.iter().any(|p| meta.path.starts_with(p)) {
            return BotDecision {
                score: 0,
                action: BotAction::Allow,
                fingerprint: fp,
                signals: vec!["bypass_path".to_string()],
            };
        }

        // Valid PoW pass cookie bypasses challenge/block unless scanner UA is explicit
        if validate_pass_cookie(
            &cfg.hmac_secret,
            meta.client_ip,
            meta.user_agent,
            meta.cookie_header,
        ) {
            return BotDecision {
                score: 0,
                action: BotAction::Allow,
                fingerprint: fp,
                signals: vec!["valid_pow_cookie".to_string()],
            };
        }

        // Layer 2: Verified good bots vs spoofed bots
        let (v_outcome, bot_name) = self
            .verified
            .verify(
                meta.client_ip,
                meta.user_agent,
                &cfg.verified_bots_allow,
                cfg.dns_verification_enabled,
            )
            .await;

        if v_outcome == VerifiedBotOutcome::VerifiedGoodBot {
            return BotDecision {
                score: 0,
                action: BotAction::VerifiedBot,
                fingerprint: fp,
                signals: vec![format!("verified_bot:{}", bot_name.unwrap_or("unknown"))],
            };
        }

        let mut total_score: u16 = 0;
        let mut signals = Vec::new();

        if v_outcome == VerifiedBotOutcome::SpoofedGoodBot {
            total_score += 80;
            signals.push(format!("spoofed_good_bot:{}", bot_name.unwrap_or("unknown")));
        }

        // Layer 1: TLS & HTTP header consistency
        let (fp_score, fp_signals) = fingerprint::analyze_fingerprint_and_headers(meta);
        total_score += fp_score as u16;
        signals.extend(fp_signals);

        // Layer 3: Sliding-window velocity & error behavior
        let (beh_score, beh_signals) = self.behavior.observe_request(
            meta.client_ip,
            meta.path,
            cfg.velocity_rps_threshold,
            cfg.error_ratio_threshold,
        );
        total_score += beh_score as u16;
        signals.extend(beh_signals);

        let final_score = total_score.min(100) as u8;

        let action = if cfg.mode == BotMode::Monitor {
            if final_score >= cfg.challenge_threshold {
                BotAction::Monitor
            } else {
                BotAction::Allow
            }
        } else if final_score >= cfg.block_threshold {
            BotAction::Block
        } else if final_score >= cfg.challenge_threshold {
            BotAction::Challenge
        } else {
            BotAction::Allow
        };

        BotDecision {
            score: final_score,
            action,
            fingerprint: fp,
            signals,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[tokio::test]
    async fn detects_spoofed_googlebot_and_validates_pow_cookie() {
        let cfg = BotDetectionConfig {
            enabled: true,
            mode: BotMode::Enforce,
            hmac_secret: "test-bot-hmac-secret-32-chars-min".to_string(),
            dns_verification_enabled: false, // deterministic unit test offline
            ..Default::default()
        };
        let engine = BotEngine::new(cfg.clone());
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42));

        // Spoofed Googlebot -> score >= 80
        let spoof_meta = BotRequestMeta {
            client_ip: ip,
            path: "/products",
            method: "GET",
            user_agent: "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
            accept: Some("*/*"),
            accept_language: None,
            accept_encoding: None,
            sec_fetch_mode: None,
            sec_ch_ua: None,
            cookie_header: None,
            header_count: 2,
            tls_info: None,
        };
        let dec = engine.evaluate(&spoof_meta).await;
        assert!(dec.score >= 80);
        assert!(matches!(dec.action, BotAction::Block | BotAction::Challenge));

        // Normal browser passes
        let human_meta = BotRequestMeta {
            client_ip: ip,
            path: "/products",
            method: "GET",
            user_agent: "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/130.0.0.0 Safari/537.36",
            accept: Some("text/html,application/xhtml+xml"),
            accept_language: Some("en-US,en;q=0.9"),
            accept_encoding: Some("gzip, deflate, br"),
            sec_fetch_mode: Some("navigate"),
            sec_ch_ua: Some("\"Chromium\";v=\"130\""),
            cookie_header: None,
            header_count: 8,
            tls_info: None,
        };
        let human_dec = engine.evaluate(&human_meta).await;
        assert_eq!(human_dec.action, BotAction::Allow);

        // PoW solve + verification
        let seed = create_challenge_seed(&cfg.hmac_secret, ip);
        let mut nonce = 0u64;
        while !verify_pow_solution(&cfg.hmac_secret, ip, &seed, &nonce.to_string(), 8) {
            nonce += 1;
        }
        let cookie_val = issue_pass_cookie(&cfg.hmac_secret, ip, "curl/8.0", 600);
        let cookie_hdr = format!("{BOT_PASS_COOKIE_NAME}={cookie_val}");
        assert!(validate_pass_cookie(&cfg.hmac_secret, ip, "curl/8.0", Some(&cookie_hdr)));
    }
}
