pub mod crs_builder;
pub mod custom_rules;
pub mod engine;
pub mod types;

pub use crs_builder::{build_rulesets, GeneratedRulesets};
pub use custom_rules::compile_custom_rule_to_seclang;
pub use engine::{WafEngine, WafError};
pub use types::{
    category_for_rule_id, WafDecision, WafMatchMode, WafRequestInput, WafRuleMatch,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use xenon_config::{
        CategoryMode, CustomRule, CustomRuleAction, CustomRuleMatch, CustomRulePhase,
        ExclusionAction, MonitoringOverride, WafCategoriesConfig, WafConfig, WafExclusion,
    };

    fn crs_path() -> PathBuf {
        std::env::var("XENON_CRS_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from("/etc/xenon/crs"))
    }

    fn base_req(method: &str, uri: &str) -> WafRequestInput {
        WafRequestInput {
            request_id: "test-1".to_string(),
            client_ip: "203.0.113.10".to_string(),
            client_port: 54321,
            server_ip: "127.0.0.1".to_string(),
            server_port: 8080,
            method: method.to_string(),
            uri: uri.to_string(),
            http_version: "1.1".to_string(),
            headers: vec![
                ("Host".to_string(), "example.com".to_string()),
                ("User-Agent".to_string(), "Mozilla/5.0".to_string()),
                ("Accept".to_string(), "*/*".to_string()),
            ],
            body: None,
        }
    }

    #[tokio::test]
    async fn crs_v4_blocks_xss_allows_disabled_categories_and_monitors_noisy_rules() {
        let crs_dir = crs_path();
        if !crs_dir.exists() {
            // Only runs where CRS v4 + libmodsecurity are installed (e.g. Docker test stage)
            eprintln!("Skipping CRS integration test: {} not found", crs_dir.display());
            return;
        }

        let mut cfg = WafConfig {
            enabled: true,
            crs_dir,
            paranoia_level: 1,
            anomaly_threshold_inbound: 5,
            categories: WafCategoriesConfig {
                protocol_enforcement: CategoryMode::Block,
                header_injection: CategoryMode::Off,
                os_file_access: CategoryMode::Monitor,
                rfi: CategoryMode::Block,
                rce_native: CategoryMode::Monitor,
                php: CategoryMode::Off,
                generic_nodejs: CategoryMode::Block,
                xss: CategoryMode::Block,
                sqli: CategoryMode::Block,
                session_fixation: CategoryMode::Block,
                java: CategoryMode::Off,
                nosql_mongodb: CategoryMode::Off,
            },
            monitoring_overrides: vec![MonitoringOverride {
                name: "libinjection_sqli".to_string(),
                enabled: true,
                rule_ids: vec!["942100".to_string()],
                content_types: vec![],
                targets: vec![],
            }],
            exclusions: vec![WafExclusion {
                name: "webhook_bypass".to_string(),
                path_prefix: Some("/api/webhooks/".to_string()),
                methods: vec!["POST".to_string()],
                action: ExclusionAction::BypassAll,
                ..Default::default()
            }],
            custom_rules: vec![CustomRule {
                id: 100001,
                name: "Block dotenv".to_string(),
                enabled: true,
                phase: CustomRulePhase::BeforeCrs,
                action: CustomRuleAction::Block,
                status: 403,
                match_criteria: CustomRuleMatch {
                    path_regex: Some(r"(?i)/\.env".to_string()),
                    ..Default::default()
                },
            }],
            ..Default::default()
        };

        let engine = WafEngine::new(cfg.clone(), 2).expect("WafEngine init");

        // 1) Clean request -> allowed
        let clean = engine.inspect(base_req("GET", "/products?page=1")).await.unwrap();
        assert!(!clean.blocked, "clean request should pass");

        // 2) XSS payload -> blocked (403)
        let xss = engine
            .inspect(base_req("GET", "/search?q=%3Cscript%3Ealert(1)%3C/script%3E"))
            .await
            .unwrap();
        assert!(xss.blocked, "XSS should be blocked by CRS 941");
        assert_eq!(xss.status_code, 403);

        // 3) LFI (/etc/passwd) -> os_file_access is Monitor, so NOT blocked, but recorded as Monitored!
        let lfi = engine
            .inspect(base_req("GET", "/download?file=../../../../etc/passwd"))
            .await
            .unwrap();
        assert!(!lfi.blocked, "LFI in monitor mode must NOT block");
        assert!(
            lfi.matches.iter().any(|m| m.mode == WafMatchMode::Monitored),
            "LFI should produce monitored match: {:?}",
            lfi.matches
        );

        // 4) Custom rule (/.env) -> blocked
        let dotenv = engine.inspect(base_req("GET", "/.env")).await.unwrap();
        assert!(dotenv.blocked, "custom rule should block /.env");

        // 5) Endpoint exclusion (/api/webhooks/test POST with XSS) -> bypassed
        let mut webhook = base_req("POST", "/api/webhooks/test?sig=<script>alert(1)</script>");
        webhook.headers.push(("Content-Type".to_string(), "application/json".to_string()));
        webhook.body = Some(br#"{"html":"<script>alert(1)</script>"}"#.to_vec());
        let wh_dec = engine.inspect(webhook).await.unwrap();
        assert!(!wh_dec.blocked, "excluded webhook endpoint should not be blocked");

        // 6) Invalid custom SecLang fails validation cleanly
        cfg.custom_seclang_before_crs = "SecRule INVALID_SYNTAX".to_string();
        assert!(WafEngine::validate_config(&cfg).is_err());
    }
}
