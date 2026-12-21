use crate::schema::{DnsProviderKind, TlsMode, XenonConfig};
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

/// Atomically save a `XenonConfig` to disk (unique temp file + fsync + permission preservation + rename,
/// falling back to direct write on Docker bind-mounted single files).
pub fn save_raw_yaml_atomic(path: &Path, raw_yaml: &str) -> Result<(), ConfigError> {
    use std::io::Write;

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = std::fs::create_dir_all(parent);
        }
    }

    let existing_perms = std::fs::metadata(path).ok().map(|m| m.permissions());
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("xenon.yaml");
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_name = format!(".{file_name}.{}.{nanos}.tmp", std::process::id());
    let tmp = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(tmp_name),
        _ => Path::new(&tmp_name).to_path_buf(),
    };

    let write_tmp = || -> std::io::Result<()> {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            let mode = existing_perms
                .as_ref()
                .map(|p| p.mode())
                .unwrap_or(0o600);
            opts.mode(mode);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(raw_yaml.as_bytes())?;
        f.sync_all()?;
        drop(f);
        if let Some(perms) = &existing_perms {
            let _ = std::fs::set_permissions(&tmp, perms.clone());
        }
        Ok(())
    };

    if let Err(e) = write_tmp() {
        let _ = std::fs::remove_file(&tmp);
        return Err(ConfigError::Io(e));
    }
    match std::fs::rename(&tmp, path) {
        Ok(()) => {
            #[cfg(unix)]
            if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
                if let Ok(dir) = std::fs::File::open(parent) {
                    let _ = dir.sync_all();
                }
            }
            Ok(())
        }
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            // EBUSY (16) occurs on single-file Docker bind mounts; EXDEV (18) across mounts
            if e.raw_os_error() == Some(16) || e.raw_os_error() == Some(18) {
                std::fs::write(path, raw_yaml)?;
                return Ok(());
            }
            Err(ConfigError::Io(e))
        }
    }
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
    if let Some(access_log) = &cfg.server.access_log {
        if access_log.path.as_os_str().is_empty() {
            return Err(ConfigError::Validation(
                "server.access_log.path must not be empty".to_string(),
            ));
        }
        if access_log.max_size_mb == Some(0) {
            return Err(ConfigError::Validation(
                "server.access_log.max_size_mb must be greater than 0 (omit it to disable rotation)"
                    .to_string(),
            ));
        }
        if let Some(min_status) = access_log.min_status {
            if !(100..=599).contains(&min_status) {
                return Err(ConfigError::Validation(format!(
                    "server.access_log.min_status must be between 100 and 599 (got {min_status})"
                )));
            }
        }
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
    if let Some(dir_url) = &cfg.tls.acme.directory_url {
        let trimmed = dir_url.trim();
        if trimmed.is_empty()
            || (!trimmed.starts_with("https://") && !trimmed.starts_with("http://"))
        {
            return Err(ConfigError::Validation(format!(
                "tls.acme.directory_url must be an http(s) URL (got '{dir_url}')"
            )));
        }
    }
    if let Some(provider) = &cfg.tls.acme.dns_provider {
        if cfg.tls.acme.challenge == crate::schema::AcmeChallengeType::Http01 {
            tracing::warn!(
                "tls.acme.dns_provider is configured but tls.acme.challenge is 'http-01'; it will be ignored"
            );
        }
        let api_token_missing = match provider.api_token.as_deref() {
            Some(token) => token.trim().is_empty(),
            None => true,
        };
        if provider.kind == DnsProviderKind::Cloudflare && api_token_missing {
            return Err(ConfigError::Validation(
                "tls.acme.dns_provider.kind is 'cloudflare' but api_token is missing or empty"
                    .to_string(),
            ));
        }
        if provider.propagation_timeout_secs == 0 {
            return Err(ConfigError::Validation(
                "tls.acme.dns_provider.propagation_timeout_secs must be > 0".to_string(),
            ));
        }
        if provider.propagation_poll_secs == 0 {
            return Err(ConfigError::Validation(
                "tls.acme.dns_provider.propagation_poll_secs must be > 0".to_string(),
            ));
        }
        if provider.propagation_poll_secs > provider.propagation_timeout_secs {
            return Err(ConfigError::Validation(
                "tls.acme.dns_provider.propagation_poll_secs must be <= propagation_timeout_secs"
                    .to_string(),
            ));
        }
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
        // Existence is not checked: the directory may arrive from a volume later.
        if let Some(root) = &route.static_root {
            if !root.is_absolute() {
                return Err(ConfigError::Validation(format!(
                    "Route '{}' has a relative static_root '{}' (must be an absolute path)",
                    route.id,
                    root.display()
                )));
            }
        }
        if let Some(fallback) = &route.spa_fallback {
            if route.static_root.is_none() {
                return Err(ConfigError::Validation(format!(
                    "Route '{}' sets spa_fallback without static_root",
                    route.id
                )));
            }
            let mut has_normal = false;
            let relative = std::path::Path::new(fallback).components().all(|c| match c {
                std::path::Component::Normal(_) => {
                    has_normal = true;
                    true
                }
                std::path::Component::CurDir => true,
                _ => false,
            });
            if fallback.trim().is_empty() || !relative || !has_normal {
                return Err(ConfigError::Validation(format!(
                    "Route '{}' has an invalid spa_fallback '{}' (must be a non-empty relative path)",
                    route.id, fallback
                )));
            }
        }
        if route.force_https {
            if cfg.server.https_addr.is_none() {
                return Err(ConfigError::Validation(format!(
                    "Route '{}' sets force_https but server.https_addr is not configured",
                    route.id
                )));
            }
            if cfg.tls.mode == TlsMode::Disabled {
                return Err(ConfigError::Validation(format!(
                    "Route '{}' sets force_https but tls.mode is 'disabled'",
                    route.id
                )));
            }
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
        if let Some(auth) = &route.auth {
            let mut usernames = HashSet::new();
            for user in &auth.basic_users {
                if user.username.trim().is_empty() {
                    return Err(ConfigError::Validation(format!(
                        "Route '{}' has a basic auth user with an empty username",
                        route.id
                    )));
                }
                if user.username != user.username.trim() {
                    return Err(ConfigError::Validation(format!(
                        "Route '{}' basic auth username '{}' must not have leading or trailing whitespace",
                        route.id, user.username
                    )));
                }
                if !usernames.insert(user.username.as_str()) {
                    return Err(ConfigError::Validation(format!(
                        "Route '{}' has a duplicate basic auth username '{}'",
                        route.id, user.username
                    )));
                }
                if user.password_hash.trim().is_empty() {
                    return Err(ConfigError::Validation(format!(
                        "Basic auth user '{}' on route '{}' has an empty password_hash",
                        user.username, route.id
                    )));
                }
                if !is_valid_argon2_phc(&user.password_hash) {
                    return Err(ConfigError::Validation(format!(
                        "Basic auth user '{}' on route '{}' has an unsupported or malformed password_hash \
                         (expected a valid Argon2 PHC hash starting with '$argon2')",
                        user.username, route.id
                    )));
                }
            }
        }
    }

    if cfg.server.max_conn_rate_per_ip == Some(0) {
        return Err(ConfigError::Validation(
            "server.max_conn_rate_per_ip must be greater than 0 (omit it to disable the cap)"
                .to_string(),
        ));
    }
    if cfg.server.max_connections_per_ip == Some(0) {
        return Err(ConfigError::Validation(
            "server.max_connections_per_ip must be greater than 0 (omit it to disable the cap)"
                .to_string(),
        ));
    }
    if !(100..=599).contains(&cfg.maintenance.status) {
        return Err(ConfigError::Validation(format!(
            "maintenance.status must be an HTTP status between 100 and 599 (got {})",
            cfg.maintenance.status
        )));
    }
    if matches!(cfg.maintenance.status, 100..=199 | 204 | 304) {
        return Err(ConfigError::Validation(format!(
            "maintenance.status {} cannot carry a response body; use a status that allows one \
             (e.g. 503)",
            cfg.maintenance.status
        )));
    }
    if let Some(page) = &cfg.maintenance.page {
        if page.as_os_str().is_empty() {
            return Err(ConfigError::Validation(
                "maintenance.page must not be empty (omit it to serve JSON)".to_string(),
            ));
        }
    }
    let mut error_page_statuses = HashSet::new();
    for page in &cfg.error_pages {
        if !(100..=599).contains(&page.status) {
            return Err(ConfigError::Validation(format!(
                "error_pages status must be between 100 and 599 (got {})",
                page.status
            )));
        }
        if matches!(page.status, 100..=199 | 204 | 304) {
            return Err(ConfigError::Validation(format!(
                "error_pages status {} cannot carry a response body",
                page.status
            )));
        }
        if page.path.as_os_str().is_empty() {
            return Err(ConfigError::Validation(format!(
                "error_pages path for status {} must not be empty",
                page.status
            )));
        }
        if !error_page_statuses.insert(page.status) {
            return Err(ConfigError::Validation(format!(
                "Duplicate error_pages status {}",
                page.status
            )));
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

    if cfg.storage.enabled {
        if cfg.storage.data_dir.as_os_str().is_empty() {
            return Err(ConfigError::Validation(
                "storage.data_dir must not be empty when storage is enabled".to_string(),
            ));
        }
        if cfg.storage.retention_days == 0 {
            return Err(ConfigError::Validation(
                "storage.retention_days must be >= 1".to_string(),
            ));
        }
        if cfg.storage.stats_retention_days == 0 {
            return Err(ConfigError::Validation(
                "storage.stats_retention_days must be >= 1".to_string(),
            ));
        }
        if cfg.storage.config_history_limit == 0 {
            return Err(ConfigError::Validation(
                "storage.config_history_limit must be >= 1".to_string(),
            ));
        }
        if cfg.storage.max_security_events == 0 {
            return Err(ConfigError::Validation(
                "storage.max_security_events must be >= 1".to_string(),
            ));
        }
        if cfg.storage.queue_capacity == 0 {
            return Err(ConfigError::Validation(
                "storage.queue_capacity must be >= 1".to_string(),
            ));
        }
        if cfg.storage.purge_interval_secs == 0 {
            return Err(ConfigError::Validation(
                "storage.purge_interval_secs must be >= 1".to_string(),
            ));
        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::{PostQuantumMode, RateLimitKeyBy};

    const ARGON2_HASH: &str = "$argon2id$v=19$m=19456,t=2,p=1$c29tZXNhbHQ$ZGlnZXN0";

    /// Parse YAML through the same entry point the loader uses and assert it is rejected.
    fn expect_invalid(yaml: &str, needle: &str) {
        let err = parse_and_validate(yaml).expect_err("config should have been rejected");
        assert!(
            err.to_string().contains(needle),
            "expected error containing {needle:?}, got: {err}"
        );
    }

    #[test]
    fn yaml_accepts_proxy_essentials_fields() {
        let yaml = r#"
server:
  access_log:
    path: /var/log/xenon/access.log
    max_size_mb: 50
    keep_files: 0
    min_status: 400
  hsts_max_age_secs: 31536000
tls:
  post_quantum: require
  acme:
    directory_url: "https://acme.example.test/directory"
    dns_provider:
      kind: cloudflare
      zone: example.com
      api_token: "test-token"
      propagation_timeout_secs: 60
      propagation_poll_secs: 2
maintenance:
  enabled: true
  status: 503
  page: /srv/xenon/maintenance.html
  retry_after_secs: 30
error_pages:
  - status: 404
    path: /srv/xenon/404.html
  - status: 500
    path: /srv/xenon/500.html
rate_limit:
  key_by: cookie
routes:
  - id: static
    path_prefix: /
    static_root: /srv/www/does-not-exist-yet
    force_https: true
    auth:
      basic_users:
        - username: alice
          password_hash: "$argon2id$v=19$m=19456,t=2,p=1$c29tZXNhbHQ$ZGlnZXN0"
"#;
        let cfg = parse_and_validate(yaml).expect("config with the new fields should be valid");
        let access_log = cfg.server.access_log.as_ref().expect("access log parsed");
        // keep_files 0 means "no rotated files", which is allowed.
        assert_eq!(access_log.keep_files, 0);
        assert_eq!(access_log.max_size_mb, Some(50));
        assert_eq!(access_log.min_status, Some(400));
        assert_eq!(cfg.server.hsts_max_age_secs, Some(31_536_000));
        assert_eq!(cfg.tls.post_quantum, PostQuantumMode::Require);
        assert_eq!(
            cfg.tls.acme.directory_url.as_deref(),
            Some("https://acme.example.test/directory")
        );
        let provider = cfg
            .tls
            .acme
            .dns_provider
            .as_ref()
            .expect("dns provider parsed");
        assert_eq!(provider.propagation_timeout_secs, 60);
        assert_eq!(provider.propagation_poll_secs, 2);
        assert!(cfg.maintenance.enabled);
        assert_eq!(cfg.maintenance.status, 503);
        assert_eq!(cfg.error_pages.len(), 2);
        // A cookie key without cookie_name is accepted: the runtime falls back to the client IP.
        assert_eq!(cfg.rate_limit.key_by, RateLimitKeyBy::Cookie);
        assert!(cfg.routes[0].force_https);
        // The directory is not required to exist (it may come from a volume).
        assert_eq!(
            cfg.routes[0].static_root.as_deref(),
            Some(std::path::Path::new("/srv/www/does-not-exist-yet"))
        );
        assert_eq!(
            cfg.routes[0]
                .auth
                .as_ref()
                .expect("route auth parsed")
                .basic_users
                .len(),
            1
        );
    }

    #[test]
    fn yaml_rejects_maintenance_status_out_of_range() {
        expect_invalid(
            "maintenance:\n  enabled: true\n  status: 700\n",
            "maintenance.status",
        );
    }

    #[test]
    fn yaml_rejects_maintenance_status_without_body() {
        for status in [204, 304] {
            expect_invalid(
                &format!("maintenance:\n  enabled: true\n  status: {status}\n"),
                "cannot carry a response body",
            );
        }
    }

    #[test]
    fn yaml_rejects_error_page_status_out_of_range() {
        expect_invalid(
            "error_pages:\n  - status: 99\n    path: /srv/xenon/99.html\n",
            "error_pages status must be between 100 and 599",
        );
    }

    #[test]
    fn yaml_rejects_duplicate_error_page_status() {
        expect_invalid(
            "error_pages:\n  - status: 404\n    path: /srv/xenon/a.html\n  - status: 404\n    path: /srv/xenon/b.html\n",
            "Duplicate error_pages status 404",
        );
    }

    #[test]
    fn yaml_rejects_force_https_without_https_listener() {
        expect_invalid(
            "server:\n  https_addr: null\nroutes:\n  - id: app\n    path_prefix: /\n    static_root: /srv/www\n    force_https: true\n",
            "server.https_addr",
        );
    }

    #[test]
    fn yaml_rejects_force_https_when_tls_disabled() {
        expect_invalid(
            "tls:\n  mode: disabled\nroutes:\n  - id: app\n    path_prefix: /\n    static_root: /srv/www\n    force_https: true\n",
            "tls.mode is 'disabled'",
        );
    }

    #[test]
    fn yaml_rejects_cloudflare_dns_provider_without_api_token() {
        for token_line in ["", "      api_token: \"\"\n"] {
            expect_invalid(
                &format!("tls:\n  acme:\n    dns_provider:\n      kind: cloudflare\n{token_line}"),
                "api_token",
            );
        }
    }

    #[test]
    fn yaml_rejects_zero_dns_propagation_timings() {
        expect_invalid(
            "tls:\n  acme:\n    dns_provider:\n      kind: manual\n      propagation_timeout_secs: 0\n",
            "propagation_timeout_secs",
        );
        expect_invalid(
            "tls:\n  acme:\n    dns_provider:\n      kind: manual\n      propagation_poll_secs: 0\n",
            "propagation_poll_secs",
        );
    }

    #[test]
    fn yaml_rejects_relative_static_root() {
        expect_invalid(
            "routes:\n  - id: app\n    path_prefix: /\n    static_root: relative/web\n",
            "must be an absolute path",
        );
    }

    #[test]
    fn yaml_rejects_empty_basic_auth_username() {
        expect_invalid(
            &format!(
                "routes:\n  - id: app\n    path_prefix: /\n    static_root: /srv/www\n    auth:\n      basic_users:\n        - username: \"\"\n          password_hash: \"{ARGON2_HASH}\"\n"
            ),
            "empty username",
        );
    }

    #[test]
    fn yaml_rejects_duplicate_basic_auth_username() {
        expect_invalid(
            &format!(
                "routes:\n  - id: app\n    path_prefix: /\n    static_root: /srv/www\n    auth:\n      basic_users:\n        - username: alice\n          password_hash: \"{ARGON2_HASH}\"\n        - username: alice\n          password_hash: \"{ARGON2_HASH}\"\n"
            ),
            "duplicate basic auth username",
        );
    }

    #[test]
    fn yaml_rejects_empty_or_non_argon2_basic_auth_password_hash() {
        expect_invalid(
            "routes:\n  - id: app\n    path_prefix: /\n    static_root: /srv/www\n    auth:\n      basic_users:\n        - username: alice\n          password_hash: \"\"\n",
            "empty password_hash",
        );
        expect_invalid(
            "routes:\n  - id: app\n    path_prefix: /\n    static_root: /srv/www\n    auth:\n      basic_users:\n        - username: alice\n          password_hash: \"$2b$12$abcdefghijklmnopqrstuv\"\n",
            "starting with '$argon2'",
        );
    }

    #[test]
    fn yaml_rejects_empty_access_log_path() {
        expect_invalid(
            "server:\n  access_log:\n    path: \"\"\n",
            "server.access_log.path must not be empty",
        );
    }

    #[test]
    fn yaml_rejects_spa_fallback_without_static_root() {
        expect_invalid(
            "upstreams:\n  api:\n    servers:\n      - addr: 127.0.0.1:9000\nroutes:\n  - id: app\n    path_prefix: /\n    upstream: api\n    spa_fallback: index.html\n",
            "without static_root",
        );
    }

    #[test]
    fn yaml_rejects_invalid_spa_fallback() {
        for bad in ["\"\"", "\".\"", "\"./\"", "\"../etc/passwd\"", "\"/etc/passwd\""] {
            let yaml = format!(
                "routes:\n  - id: app\n    path_prefix: /\n    static_root: /srv/www\n    spa_fallback: {bad}\n"
            );
            expect_invalid(&yaml, "invalid spa_fallback");
        }
    }

    #[test]
    fn yaml_rejects_zero_per_ip_connection_caps() {
        expect_invalid(
            "server:\n  max_connections_per_ip: 0\n",
            "server.max_connections_per_ip must be greater than 0",
        );
        expect_invalid(
            "server:\n  max_conn_rate_per_ip: 0\n",
            "server.max_conn_rate_per_ip must be greater than 0",
        );
    }

    #[test]
    fn yaml_accepts_spa_fallback_and_per_ip_caps() {
        let yaml = r#"
server:
  max_connections_per_ip: 64
  max_conn_rate_per_ip: 30
routes:
  - id: spa
    path_prefix: /
    static_root: /srv/www
    spa_fallback: index.html
"#;
        let cfg = parse_and_validate(yaml).expect("valid config should pass");
        assert_eq!(cfg.server.max_connections_per_ip, Some(64));
        assert_eq!(cfg.server.max_conn_rate_per_ip, Some(30));
        assert_eq!(cfg.routes[0].spa_fallback.as_deref(), Some("index.html"));
    }

    #[test]
    fn yaml_rejects_malformed_argon2_hash_and_padded_username() {
        expect_invalid(
            "routes:\n  - id: app\n    path_prefix: /\n    static_root: /srv/www\n    auth:\n      basic_users:\n        - username: alice\n          password_hash: \"$argon2invalid\"\n",
            "malformed password_hash",
        );
        expect_invalid(
            &format!(
                "routes:\n  - id: app\n    path_prefix: /\n    static_root: /srv/www\n    auth:\n      basic_users:\n        - username: \" alice \"\n          password_hash: \"{ARGON2_HASH}\"\n"
            ),
            "leading or trailing whitespace",
        );
    }

    #[test]
    fn yaml_rejects_invalid_error_page_and_access_log_values() {
        expect_invalid(
            "error_pages:\n  - status: 204\n    path: /srv/204.html\n",
            "cannot carry a response body",
        );
        expect_invalid(
            "error_pages:\n  - status: 502\n    path: \"\"\n",
            "must not be empty",
        );
        expect_invalid(
            "server:\n  access_log:\n    path: /var/log/xenon.log\n    max_size_mb: 0\n",
            "max_size_mb must be greater than 0",
        );
        expect_invalid(
            "server:\n  access_log:\n    path: /var/log/xenon.log\n    min_status: 999\n",
            "min_status must be between 100 and 599",
        );
        expect_invalid(
            "tls:\n  acme:\n    directory_url: \"not-a-url\"\n",
            "must be an http(s) URL",
        );
        expect_invalid(
            "tls:\n  acme:\n    dns_provider:\n      kind: manual\n      propagation_timeout_secs: 5\n      propagation_poll_secs: 10\n",
            "propagation_poll_secs must be <= propagation_timeout_secs",
        );
    }

    #[test]
    fn yaml_validates_storage_config() {
        expect_invalid(
            "storage:\n  enabled: true\n  data_dir: \"\"\n",
            "storage.data_dir must not be empty",
        );
        expect_invalid(
            "storage:\n  retention_days: 0\n",
            "storage.retention_days must be >= 1",
        );
        expect_invalid(
            "storage:\n  max_security_events: 0\n",
            "storage.max_security_events must be >= 1",
        );
        let cfg = parse_and_validate("storage:\n  enabled: false\n  data_dir: \"\"\n")
            .expect("empty data_dir is allowed when storage is disabled");
        assert!(!cfg.storage.enabled);
    }

    #[cfg(unix)]
    #[test]
    fn save_raw_yaml_atomic_preserves_file_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!(
            "xenon-atomic-perms-{}-{nanos}.yaml",
            std::process::id()
        ));
        std::fs::write(&path, "server:\n  threads: 1\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();

        save_raw_yaml_atomic(&path, "server:\n  threads: 3\n").unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o640);
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "server:\n  threads: 3\n"
        );
        let _ = std::fs::remove_file(&path);
    }
}

/// Validates the structure of an Argon2 PHC string (`$argon2(id|i|d)$v=<n>$m=<n>,t=<n>,p=<n>$<salt>$<hash>`)
/// without pulling the `argon2` crate into `xenon-config`.
fn is_valid_argon2_phc(hash: &str) -> bool {
    let mut parts = hash.split('$');
    let Some("") = parts.next() else { return false };
    let Some("argon2id" | "argon2i" | "argon2d") = parts.next() else {
        return false;
    };
    let Some(version) = parts.next() else { return false };
    if !version
        .strip_prefix("v=")
        .is_some_and(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
    {
        return false;
    }
    let Some(params) = parts.next() else { return false };
    let params_ok = params.split(',').all(|kv| {
        matches!(kv.split_once('='), Some(("m" | "t" | "p", v)) if !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
    }) && params.contains("m=")
        && params.contains("t=")
        && params.contains("p=");
    if !params_ok {
        return false;
    }
    let is_phc_b64 = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'-' | b'_'))
    };
    let (Some(salt), Some(digest), None) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    is_phc_b64(salt) && is_phc_b64(digest)
}
