pub mod loader;
pub mod schema;
pub mod watcher;

pub use loader::{
    evaluate_ip_access, expand_env_vars, load_from_file, normalize_ip_or_cidr,
    parse_and_validate, save_raw_yaml_atomic, validate_config, ConfigError, IpAccessEval,
};
pub use schema::*;
pub use watcher::{ConfigCommitHookFn, ConfigManager, ConfigValidatorFn};

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn env_expansion_supports_defaults_and_vars() {
        // SAFETY: isolated unit test setting a uniquely named env var
        unsafe { std::env::set_var("XENON_TEST_REDIS_HOST", "redis.internal") };
        let input = "redis_url: \"redis://${XENON_TEST_REDIS_HOST}:${XENON_TEST_REDIS_PORT:-6379}\"";
        let out = expand_env_vars(input);
        assert_eq!(out, "redis_url: \"redis://redis.internal:6379\"");
    }

    #[test]
    fn yaml_validation_rejects_bad_upstream_reference() {
        let yaml = r#"
upstreams:
  api:
    servers:
      - addr: "127.0.0.1:8081"
routes:
  - id: bad
    path_prefix: "/"
    upstream: missing_pool
"#;
        let err = parse_and_validate(yaml).unwrap_err();
        assert!(err.to_string().contains("missing_pool"));
    }

    #[test]
    fn hot_reload_rejects_invalid_and_keeps_valid_config() {
        let mut tmp = std::env::temp_dir();
        tmp.push(format!("xenon_cfg_test_{}.yaml", std::process::id()));
        {
            let mut f = std::fs::File::create(&tmp).unwrap();
            writeln!(
                f,
                "server:\n  http_addr: \"127.0.0.1:8080\"\nupstreams:\n  app:\n    servers:\n      - addr: \"127.0.0.1:9001\""
            )
            .unwrap();
        }
        let mgr = ConfigManager::load(&tmp).unwrap();
        assert_eq!(mgr.generation(), 1);

        // Register a validator that rejects a specific paranoia level
        mgr.register_validator(std::sync::Arc::new(|cfg| {
            if cfg.waf.paranoia_level == 4 {
                Err("PL4 blocked by test validator".to_string())
            } else {
                Ok(())
            }
        }));

        let bad_yaml = "waf:\n  paranoia_level: 4\nupstreams:\n  app:\n    servers:\n      - addr: \"127.0.0.1:9001\"";
        assert!(mgr.update_from_raw_yaml(bad_yaml).is_err());
        assert_eq!(mgr.generation(), 1);

        let good_yaml = "waf:\n  paranoia_level: 2\nupstreams:\n  app:\n    servers:\n      - addr: \"127.0.0.1:9002\"";
        let next_gen = mgr.update_from_raw_yaml(good_yaml).unwrap();
        assert_eq!(next_gen, 2);
        assert_eq!(mgr.get().waf.paranoia_level, 2);

        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn backwards_compatible_defaults_and_new_validations() {
        let minimal_yaml = r#"
server:
  http_addr: "127.0.0.1:8080"
"#;
        let cfg = parse_and_validate(minimal_yaml).expect("minimal YAML should load with defaults");
        assert!(cfg.server.etag_enabled);
        assert!(cfg.server.compression.enabled);
        assert_eq!(cfg.server.compression.gzip_level, 4);
        assert!(!cfg.geoip.enabled);
        assert!(!cfg.waf.skip_waf_on_cache_hit);
        assert!(cfg.telemetry.otel.headers.is_empty());

        let bad_cidr_yaml = "server:\n  ip_deny: [\"not-a-cidr\"]\n";
        assert!(parse_and_validate(bad_cidr_yaml).is_err());

        let bad_comp_yaml = "server:\n  compression:\n    gzip_level: 99\n";
        assert!(parse_and_validate(bad_comp_yaml).is_err());

        let rule_override_yaml = "waf:\n  rule_overrides:\n    \"942100\": monitor\n    \"941130\": off\n";
        let ro_cfg = parse_and_validate(rule_override_yaml).unwrap();
        assert_eq!(ro_cfg.waf.rule_overrides.get("942100"), Some(&CategoryMode::Monitor));
        assert_eq!(ro_cfg.waf.rule_overrides.get("941130"), Some(&CategoryMode::Off));

        let bad_ro_yaml = "waf:\n  rule_overrides:\n    \"not_an_id\": off\n";
        assert!(parse_and_validate(bad_ro_yaml).is_err());

        for (challenge, expected) in [
            ("http-01", AcmeChallengeType::Http01),
            ("http01", AcmeChallengeType::Http01),
            ("dns-01", AcmeChallengeType::Dns01),
            ("dns01", AcmeChallengeType::Dns01),
        ] {
            let acme_yaml = format!("tls:\n  acme:\n    challenge: \"{}\"\n", challenge);
            let acme_cfg = parse_and_validate(&acme_yaml).unwrap();
            assert_eq!(acme_cfg.tls.acme.challenge, expected);
        }
    }
}
