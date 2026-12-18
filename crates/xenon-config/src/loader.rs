use crate::schema::{TlsMode, XenonConfig};
use ipnet::IpNet;
use regex::Regex;
use std::collections::HashSet;
use std::net::IpAddr;
use std::path::Path;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("I/O error reading/writing config: {0}")]
    Io(#[from] std::io::Error),
    #[error("YAML parse error: {0}")]
    Yaml(#[from] serde_yaml_ng::Error),
    #[error("Validation failed: {0}")]
    Validation(String),
}

/// Expand `${VAR}` and `${VAR:-default}` placeholders in raw YAML config text.
pub fn expand_env_vars(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        if c == '$' && chars.peek().map(|&(_, nc)| nc) == Some('{') {
            chars.next(); // consume '{'
            let start = i + 2;
            let mut end = start;
            let mut closed = false;
            while let Some((j, nc)) = chars.next() {
                if nc == '}' {
                    end = j;
                    closed = true;
                    break;
                }
            }
            if !closed {
                out.push_str(&raw[i..]);
                break;
            }
            let expr = &raw[start..end];
            if let Some((var_name, default_val)) = expr.split_once(":-") {
                match std::env::var(var_name) {
                    Ok(v) if !v.is_empty() => out.push_str(&v),
                    _ => out.push_str(default_val),
                }
            } else if let Ok(v) = std::env::var(expr) {
                out.push_str(&v);
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Parse and validate a `XenonConfig` from YAML string.
pub fn parse_and_validate(raw_yaml: &str) -> Result<XenonConfig, ConfigError> {
    let expanded = expand_env_vars(raw_yaml);
    let cfg: XenonConfig = serde_yaml_ng::from_str(&expanded)?;
    validate_config(&cfg)?;
    Ok(cfg)
}

/// Load and validate `XenonConfig` from disk.
pub fn load_from_file(path: &Path) -> Result<XenonConfig, ConfigError> {
    let raw = std::fs::read_to_string(path)?;
    parse_and_validate(&raw)
}

/// Atomically save a `XenonConfig` to disk (temp file + rename, falling back to direct write on Docker bind-mounted single files).
pub fn save_raw_yaml_atomic(path: &Path, raw_yaml: &str) -> Result<(), ConfigError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = std::fs::create_dir_all(parent);
        }
    }
    let tmp = path.with_extension("yaml.tmp");
    if std::fs::write(&tmp, raw_yaml).is_ok() {
        match std::fs::rename(&tmp, path) {
            Ok(()) => return Ok(()),
            Err(e) => {
                let _ = std::fs::remove_file(&tmp);
                // EBUSY (16) occurs on single-file Docker bind mounts; EXDEV (18) across mounts
                if e.raw_os_error() == Some(16) || e.raw_os_error() == Some(18) {
                    std::fs::write(path, raw_yaml)?;
                    return Ok(());
                }
                return Err(ConfigError::Io(e));
            }
        }
    }
    std::fs::write(path, raw_yaml)?;
    Ok(())
}

/// Validate structural & semantic invariants of `XenonConfig`.
pub fn validate_config(cfg: &XenonConfig) -> Result<(), ConfigError> {
    if cfg.server.threads == 0 {
        return Err(ConfigError::Validation(
            "server.threads must be >= 1".to_string(),
        ));
    }
    for cidr in &cfg.server.trusted_proxies {
        cidr.parse::<IpNet>().map_err(|e| {
            ConfigError::Validation(format!("Invalid CIDR in server.trusted_proxies '{cidr}': {e}"))
        })?;
    }
    for cidr in &cfg.server.ip_allow {
        cidr.parse::<IpNet>().map_err(|e| {
            ConfigError::Validation(format!("Invalid CIDR in server.ip_allow '{cidr}': {e}"))
        })?;
    }
    for cidr in &cfg.server.ip_deny {
        cidr.parse::<IpNet>().map_err(|e| {
            ConfigError::Validation(format!("Invalid CIDR in server.ip_deny '{cidr}': {e}"))
        })?;
    }
    if cfg.server.compression.gzip_level > 9 {
        return Err(ConfigError::Validation(
            "server.compression.gzip_level must be between 0 and 9".to_string(),
        ));
    }
    if cfg.server.compression.brotli_level > 11 {
        return Err(ConfigError::Validation(
            "server.compression.brotli_level must be between 0 and 11".to_string(),
        ));
    }
    if cfg.server.compression.zstd_level > 22 {
        return Err(ConfigError::Validation(
            "server.compression.zstd_level must be between 0 and 22".to_string(),
        ));
    }
    for (country, cidrs) in &cfg.geoip.custom_cidrs {
        for cidr in cidrs {
            cidr.parse::<IpNet>().map_err(|e| {
                ConfigError::Validation(format!(
                    "Invalid CIDR '{cidr}' in geoip.custom_cidrs.{country}: {e}"
                ))
            })?;
        }
    }

    if cfg.tls.mode == TlsMode::Static && cfg.tls.static_certs.is_empty() {
        return Err(ConfigError::Validation(
            "tls.mode is 'static' but tls.static_certs is empty".to_string(),
        ));
    }
    if cfg.tls.mode == TlsMode::Acme && cfg.tls.acme.domains.is_empty() {
        return Err(ConfigError::Validation(
            "tls.mode is 'acme' but tls.acme.domains is empty".to_string(),
        ));
    }

    for (name, pool) in &cfg.upstreams {
        if pool.servers.is_empty() {
            return Err(ConfigError::Validation(format!(
                "Upstream pool '{name}' must define at least one server"
            )));
        }
        for srv in &pool.servers {
            if srv.weight == 0 {
                return Err(ConfigError::Validation(format!(
                    "Upstream server '{}' in pool '{name}' has weight 0 (must be >= 1)",
                    srv.addr
                )));
            }
        }
    }

    let mut route_ids = HashSet::new();
    for route in &cfg.routes {
        if !route_ids.insert(&route.id) {
            return Err(ConfigError::Validation(format!(
                "Duplicate route id '{}'",
                route.id
            )));
        }
        // Static-file routes never dial an upstream, so they need none.
        if route.static_root.is_none() && !cfg.upstreams.contains_key(&route.upstream) {
            return Err(ConfigError::Validation(format!(
                "Route '{}' references unknown upstream '{}'",
                route.id, route.upstream
            )));
        }
        if let Some(re) = &route.path_regex {
            Regex::new(re).map_err(|e| {
                ConfigError::Validation(format!("Invalid path_regex on route '{}': {e}", route.id))
            })?;
        }
        for cidr in &route.ip_allow {
            cidr.parse::<IpNet>().map_err(|e| {
                ConfigError::Validation(format!(
                    "Invalid CIDR '{cidr}' in route '{}'.ip_allow: {e}",
                    route.id
                ))
            })?;
        }
        for cidr in &route.ip_deny {
            cidr.parse::<IpNet>().map_err(|e| {
                ConfigError::Validation(format!(
                    "Invalid CIDR '{cidr}' in route '{}'.ip_deny: {e}",
                    route.id
                ))
            })?;
        }
    }

    if !(1..=4).contains(&cfg.waf.paranoia_level) {
        return Err(ConfigError::Validation(
            "waf.paranoia_level must be between 1 and 4".to_string(),
        ));
    }
    if cfg.waf.max_body_bytes == 0 {
        return Err(ConfigError::Validation(
            "waf.max_body_bytes must be > 0".to_string(),
        ));
    }
    for rule_id in cfg.waf.rule_overrides.keys() {
        if rule_id.is_empty() || !rule_id.chars().all(|c| c.is_ascii_digit()) {
            return Err(ConfigError::Validation(format!(
                "Invalid rule ID '{rule_id}' in waf.rule_overrides (must be digits only)"
            )));
        }
    }
    for excl in &cfg.waf.exclusions {
        if let Some(re) = &excl.path_regex {
            Regex::new(re).map_err(|e| {
                ConfigError::Validation(format!(
                    "Invalid path_regex on WAF exclusion '{}': {e}",
                    excl.name
                ))
            })?;
        }
    }

    let mut custom_ids = HashSet::new();
    for rule in &cfg.waf.custom_rules {
        if rule.id < 100_000 {
            return Err(ConfigError::Validation(format!(
                "Custom WAF rule '{}' id {} must be >= 100000 to avoid CRS collisions",
                rule.name, rule.id
            )));
        }
        if !custom_ids.insert(rule.id) {
            return Err(ConfigError::Validation(format!(
                "Duplicate custom WAF rule id {}",
                rule.id
            )));
        }
        for cidr in &rule.match_criteria.ip_cidrs {
            cidr.parse::<IpNet>().map_err(|e| {
                ConfigError::Validation(format!(
                    "Invalid IP/CIDR '{cidr}' in custom WAF rule {}: {e}",
                    rule.id
                ))
            })?;
        }
        if let Some(re) = &rule.match_criteria.path_regex {
            Regex::new(re).map_err(|e| {
                ConfigError::Validation(format!(
                    "Invalid path_regex in custom WAF rule {}: {e}",
                    rule.id
                ))
            })?;
        }
        if let Some(re) = &rule.match_criteria.query_regex {
            Regex::new(re).map_err(|e| {
                ConfigError::Validation(format!(
                    "Invalid query_regex in custom WAF rule {}: {e}",
                    rule.id
                ))
            })?;
        }
        if let Some(re) = &rule.match_criteria.body_regex {
            Regex::new(re).map_err(|e| {
                ConfigError::Validation(format!(
                    "Invalid body_regex in custom WAF rule {}: {e}",
                    rule.id
                ))
            })?;
        }
        if let Some(re) = &rule.match_criteria.user_agent_regex {
            Regex::new(re).map_err(|e| {
                ConfigError::Validation(format!(
                    "Invalid user_agent_regex in custom WAF rule {}: {e}",
                    rule.id
                ))
            })?;
        }
        if let Some(hdr) = &rule.match_criteria.header {
            Regex::new(&hdr.regex).map_err(|e| {
                ConfigError::Validation(format!(
                    "Invalid header regex in custom WAF rule {}: {e}",
                    rule.id
                ))
            })?;
        }
    }

    let rate = cfg.telemetry.otel.conditional_sampling.healthy_sample_rate;
    if !(0.0..=1.0).contains(&rate) {
        return Err(ConfigError::Validation(
            "telemetry.otel.conditional_sampling.healthy_sample_rate must be in [0.0, 1.0]"
                .to_string(),
        ));
    }

    if cfg.bot_detection.challenge_threshold > cfg.bot_detection.block_threshold {
        return Err(ConfigError::Validation(
            "bot_detection.challenge_threshold must be <= bot_detection.block_threshold".to_string(),
        ));
    }

    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpAccessEval {
    pub allowed: bool,
    pub reason: String,
    pub matched_cidr: Option<String>,
}

/// Evaluate whether `ip` is permitted by `allow`/`deny` CIDR lists (`deny` takes precedence).
pub fn evaluate_ip_access(ip: IpAddr, allow: &[String], deny: &[String]) -> IpAccessEval {
    for raw in deny {
        if let Ok(net) = raw.parse::<IpNet>() {
            if net.contains(&ip) {
                return IpAccessEval {
                    allowed: false,
                    reason: "deny_match".to_string(),
                    matched_cidr: Some(raw.clone()),
                };
            }
        }
    }
    if !allow.is_empty() {
        for raw in allow {
            if let Ok(net) = raw.parse::<IpNet>() {
                if net.contains(&ip) {
                    return IpAccessEval {
                        allowed: true,
                        reason: "allow_match".to_string(),
                        matched_cidr: Some(raw.clone()),
                    };
                }
            }
        }
        return IpAccessEval {
            allowed: false,
            reason: "not_in_allowlist".to_string(),
            matched_cidr: None,
        };
    }
    IpAccessEval {
        allowed: true,
        reason: "default_allow".to_string(),
        matched_cidr: None,
    }
}

/// Normalize a plain IP (`1.2.3.4` or `2001:db8::1`) or CIDR into a validated CIDR string.
pub fn normalize_ip_or_cidr(input: &str) -> Result<String, ConfigError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(ConfigError::Validation("IP/CIDR cannot be empty".to_string()));
    }
    if let Ok(net) = trimmed.parse::<IpNet>() {
        return Ok(net.to_string());
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Ok(IpNet::from(ip).to_string());
    }
    Err(ConfigError::Validation(format!(
        "Invalid IP address or CIDR: '{trimmed}'"
    )))
}
