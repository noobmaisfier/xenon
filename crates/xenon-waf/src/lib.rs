pub mod catalog;
pub mod crs_builder;
pub mod custom_rules;
pub mod engine;
pub mod types;

pub use catalog::{build_crs_catalog, parse_crs_file, CrsRuleInfo, ParsedCrsRule};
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

    #[tokio::test]
    async fn crs_catalog_and_per_rule_overrides_work() {
        let crs_dir = crs_path();
        if !crs_dir.exists() {
            return;
        }

        let mut cfg = WafConfig {
            enabled: true,
            crs_dir: crs_dir.clone(),
            paranoia_level: 1,
            anomaly_threshold_inbound: 5,
            categories: WafCategoriesConfig {
                protocol_enforcement: CategoryMode::Off,
                header_injection: CategoryMode::Off,
                os_file_access: CategoryMode::Off,
                rfi: CategoryMode::Off,
                rce_native: CategoryMode::Off,
                php: CategoryMode::Off,
                generic_nodejs: CategoryMode::Off,
                xss: CategoryMode::Block,
                sqli: CategoryMode::Off,
                session_fixation: CategoryMode::Off,
                java: CategoryMode::Off,
                nosql_mongodb: CategoryMode::Off,
            },
            monitoring_overrides: vec![],
            ..Default::default()
        };

        // 1) Catalog parses rules across categories and excludes PL skipAfter gates
        let catalog = build_crs_catalog(&cfg);
        let sqli_lib = catalog.iter().find(|r| r.id == "942100").expect("942100 present");
        assert_eq!(sqli_lib.category, "sqli");
        assert_eq!(sqli_lib.operator, "@detectSQLi");
        assert!(!sqli_lib.targets.is_empty());
        assert!(sqli_lib.raw_seclang.contains("id:942100"));
        assert!(catalog.iter().any(|r| r.id == "941100" && r.category == "xss"));
        assert!(catalog.iter().any(|r| r.id == "942290" && r.category == "nosql_mongodb"));
        assert!(!catalog.iter().any(|r| r.id == "941011" || r.id == "942011"));

        // 2) Switch XSS rules to Monitor (or disable specific rule) via rule_overrides
        // Note: <script>alert(1)</script> hits multiple XSS rules (941100, 941110, 941160);
        // test turning off XSS category except enabling ONLY 941100 as Block, then overriding 941100 to Monitor!
        cfg.categories.xss = CategoryMode::Off;
        cfg.rule_overrides.insert("941100".to_string(), CategoryMode::Block);
        let engine_block = WafEngine::new(cfg.clone(), 2).expect("WafEngine block override");
        let blocked = engine_block
            .inspect(base_req("GET", "/search?q=%3Cscript%3Ealert(1)%3C/script%3E"))
            .await
            .unwrap();
        assert!(blocked.blocked, "Single rule 941100 enabled inside Off category should block XSS");

        // Switch 941100 to Monitor -> should NOT block, SHOULD record Monitored match for 941100
        cfg.rule_overrides.insert("941100".to_string(), CategoryMode::Monitor);
        let engine_mon = WafEngine::new(cfg.clone(), 2).expect("WafEngine monitor override");
        let mon = engine_mon
            .inspect(base_req("GET", "/search?q=%3Cscript%3Ealert(1)%3C/script%3E"))
            .await
            .unwrap();
        assert!(!mon.blocked, "Overridden 941100 in Monitor must not block");
        assert!(
            mon.matches.iter().any(|m| m.rule_id == "941100" && m.mode == WafMatchMode::Monitored),
            "Expected monitored match for 941100: {:?}",
            mon.matches
        );

        // Turn 941100 Off explicitly -> neither blocks nor matches
        cfg.rule_overrides.insert("941100".to_string(), CategoryMode::Off);
        let engine_off = WafEngine::new(cfg.clone(), 2).expect("WafEngine off override");
        let off = engine_off
            .inspect(base_req("GET", "/search?q=%3Cscript%3Ealert(1)%3C/script%3E"))
            .await
            .unwrap();
        assert!(!off.blocked);
        assert!(off.matches.is_empty(), "No matches expected when rule is Off: {:?}", off.matches);
    }
}
