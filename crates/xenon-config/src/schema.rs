use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

/// Root configuration for Xenon reverse proxy & WAF.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct XenonConfig {
    pub server: ServerConfig,
    pub tls: TlsConfig,
    pub upstreams: BTreeMap<String, UpstreamPoolConfig>,
    pub routes: Vec<RouteConfig>,
    pub cache: CacheConfig,
    pub waf: WafConfig,
    pub bot_detection: BotDetectionConfig,
    pub rate_limit: RateLimitConfig,
    pub telemetry: TelemetryConfig,
    pub admin: AdminConfig,
    pub geoip: GeoIpConfig,
    pub maintenance: MaintenanceConfig,
    pub error_pages: Vec<ErrorPageConfig>,
    pub storage: StorageConfig,
}

impl Default for XenonConfig {
    fn default() -> Self {
        Self {
            server: ServerConfig::default(),
            tls: TlsConfig::default(),
            upstreams: BTreeMap::new(),
            routes: Vec::new(),
            cache: CacheConfig::default(),
            waf: WafConfig::default(),
            bot_detection: BotDetectionConfig::default(),
            rate_limit: RateLimitConfig::default(),
            telemetry: TelemetryConfig::default(),
            admin: AdminConfig::default(),
            geoip: GeoIpConfig::default(),
            maintenance: MaintenanceConfig::default(),
            error_pages: Vec::new(),
            storage: StorageConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct CompressionConfig {
    pub enabled: bool,
    pub gzip_level: u32,
    pub brotli_level: u32,
    pub zstd_level: u32,
    pub decompress_upstream: bool,
    pub preserve_etag: bool,
}

impl Default for CompressionConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            gzip_level: 4,
            brotli_level: 4,
            zstd_level: 3,
            decompress_upstream: false,
            preserve_etag: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct GeoIpConfig {
    pub enabled: bool,
    pub db_path: Option<PathBuf>,
    pub header_name: String,
    pub allow_countries: Vec<String>,
    pub block_countries: Vec<String>,
    pub custom_cidrs: BTreeMap<String, Vec<String>>,
}

impl Default for GeoIpConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            db_path: None,
            header_name: "X-Geo-Country".to_string(),
            allow_countries: Vec::new(),
            block_countries: Vec::new(),
            custom_cidrs: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct ServerConfig {
    pub http_addr: String,
    pub https_addr: Option<String>,
    pub admin_addr: String,
    pub threads: usize,
    pub trusted_proxies: Vec<String>,
    pub ip_allow: Vec<String>,
    pub ip_deny: Vec<String>,
    pub graceful_shutdown_secs: u64,
    pub add_security_headers: bool,
    pub etag_enabled: bool,
    pub compression: CompressionConfig,
    /// Optional nginx-style access log written for every request.
    pub access_log: Option<AccessLogConfig>,
    /// `Strict-Transport-Security: max-age=…`; `null` disables the header.
    pub hsts_max_age_secs: Option<u64>,
    pub hsts_include_subdomains: bool,
    /// Concurrent requests allowed per client IP; `null` disables the cap.
    pub max_connections_per_ip: Option<u32>,
    /// New TCP connections accepted per second per IP (slowloris guard); `null` disables it.
    pub max_conn_rate_per_ip: Option<u32>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            http_addr: "0.0.0.0:8080".to_string(),
            https_addr: Some("0.0.0.0:8443".to_string()),
            admin_addr: "0.0.0.0:9090".to_string(),
            threads: 4,
            trusted_proxies: vec![
                "127.0.0.1/32".to_string(),
                "10.0.0.0/8".to_string(),
                "172.16.0.0/12".to_string(),
                "192.168.0.0/16".to_string(),
            ],
            ip_allow: Vec::new(),
            ip_deny: Vec::new(),
            graceful_shutdown_secs: 15,
            add_security_headers: true,
            etag_enabled: true,
            compression: CompressionConfig::default(),
            access_log: None,
            hsts_max_age_secs: None,
            hsts_include_subdomains: true,
            max_connections_per_ip: None,
            max_conn_rate_per_ip: None,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TlsMode {
    Acme,
    Static,
    SelfSigned,
    Disabled,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct TlsConfig {
    pub mode: TlsMode,
    pub static_certs: Vec<StaticCertConfig>,
    pub acme: AcmeConfig,
    /// Post-quantum key exchange policy for the downstream (client-facing) listener.
    pub post_quantum: PostQuantumMode,
}

/// TLS 1.3 key-exchange group policy (`X25519MLKEM768` hybrid).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PostQuantumMode {
    /// Offer the hybrid group first, fall back to X25519/P-256.
    Prefer,
    /// Only offer the hybrid group (classic clients fail the handshake).
    Require,
    /// Classic groups only.
    Off,
}

impl Default for TlsConfig {
    fn default() -> Self {
        Self {
            mode: TlsMode::SelfSigned,
            static_certs: Vec::new(),
            acme: AcmeConfig::default(),
            post_quantum: PostQuantumMode::Prefer,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct StaticCertConfig {
    pub domains: Vec<String>,
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum AcmeChallengeType {
    #[serde(alias = "http-01")]
    Http01,
    #[serde(alias = "dns-01")]
    Dns01,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct AcmeConfig {
    pub email: String,
    pub staging: bool,
    /// Custom ACME directory (e.g. ZeroSSL or an internal CA); overrides `staging`.
    pub directory_url: Option<String>,
    pub challenge: AcmeChallengeType,
    pub dns_webhook_url: Option<String>,
    /// Native DNS-01 provider (Cloudflare, manual, ...); the webhook stays the fallback.
    pub dns_provider: Option<DnsProviderConfig>,
    pub domains: Vec<String>,
    pub storage_dir: PathBuf,
    pub renew_before_days: u32,
}

impl Default for AcmeConfig {
    fn default() -> Self {
        Self {
            email: "admin@example.com".to_string(),
            staging: true,
            directory_url: None,
            challenge: AcmeChallengeType::Http01,
            dns_webhook_url: None,
            dns_provider: None,
            domains: vec!["localhost".to_string()],
            storage_dir: PathBuf::from("/var/lib/xenon/certs"),
            renew_before_days: 30,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DnsProviderKind {
    /// Prints the TXT record and waits for it to appear (human-in-the-loop).
    Manual,
    Cloudflare,
}

/// Native DNS-01 challenge provider.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct DnsProviderConfig {
    pub kind: DnsProviderKind,
    /// Authoritative zone; discovered by walking NS records when unset.
    pub zone: Option<String>,
    /// API token (supports `${ENV_VAR}` expansion from the config loader).
    pub api_token: Option<String>,
    /// How long to wait for the TXT record to be visible before failing.
    pub propagation_timeout_secs: u64,
    /// Delay between TXT lookups while waiting.
    pub propagation_poll_secs: u64,
}

impl Default for DnsProviderConfig {
    fn default() -> Self {
        Self {
            kind: DnsProviderKind::Manual,
            zone: None,
            api_token: None,
            propagation_timeout_secs: 120,
            propagation_poll_secs: 5,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LoadBalanceStrategy {
    RoundRobin,
    Weighted,
    Ketama,
    Random,
    LeastConn,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct UpstreamPoolConfig {
    pub strategy: LoadBalanceStrategy,
    pub health_check: HealthCheckConfig,
    pub servers: Vec<UpstreamServerConfig>,
}

impl Default for UpstreamPoolConfig {
    fn default() -> Self {
        Self {
            strategy: LoadBalanceStrategy::RoundRobin,
            health_check: HealthCheckConfig::default(),
            servers: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct HealthCheckConfig {
    pub enabled: bool,
    pub kind: HealthCheckKind,
    pub path: String,
    pub interval_secs: u64,
    pub timeout_ms: u64,
    pub unhealthy_threshold: usize,
    pub healthy_threshold: usize,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HealthCheckKind {
    Http,
    Tcp,
}

impl Default for HealthCheckConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            kind: HealthCheckKind::Http,
            path: "/health".to_string(),
            interval_secs: 5,
            timeout_ms: 1500,
            unhealthy_threshold: 2,
            healthy_threshold: 1,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct UpstreamServerConfig {
    pub addr: String,
    pub weight: usize,
    pub tls: bool,
    pub sni: Option<String>,
}

impl Default for UpstreamServerConfig {
    fn default() -> Self {
        Self {
            addr: "127.0.0.1:8000".to_string(),
            weight: 1,
            tls: false,
            sni: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct RouteAuthConfig {
    pub enabled: bool,
    pub jwt_secret: Option<String>,
    pub jwt_issuer: Option<String>,
    pub jwt_audience: Option<String>,
    /// SHA-256 hex digests of valid API keys.
    pub api_keys: Vec<String>,
    pub api_key_header: String,
    /// HTTP Basic users (Argon2id PHC hashes, same format as admin.password_hash).
    pub basic_users: Vec<BasicAuthUser>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BasicAuthUser {
    pub username: String,
    pub password_hash: String,
}

impl Default for RouteAuthConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            jwt_secret: None,
            jwt_issuer: None,
            jwt_audience: None,
            api_keys: Vec::new(),
            api_key_header: "X-API-Key".to_string(),
            basic_users: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct RouteConfig {
    pub id: String,
    pub hosts: Vec<String>,
    pub path_exact: Option<String>,
    pub path_prefix: Option<String>,
    pub path_regex: Option<String>,
    pub methods: Vec<String>,
    pub upstream: String,
    /// When set, serve files from this directory instead of proxying to `upstream`.
    pub static_root: Option<PathBuf>,
    /// File (relative to `static_root`) served when the requested path is missing, e.g. `index.html` for an SPA.
    pub spa_fallback: Option<String>,
    pub strip_prefix: Option<String>,
    pub rewrite: Option<String>,
    pub add_headers: BTreeMap<String, String>,
    pub remove_headers: Vec<String>,
    pub ip_allow: Vec<String>,
    pub ip_deny: Vec<String>,
    pub auth: Option<RouteAuthConfig>,
    pub compression_override: Option<bool>,
    pub cache_override: Option<RouteCacheOverride>,
    pub waf_override: Option<bool>,
    pub bot_override: Option<bool>,
    pub rate_limit_override: Option<RateLimitRule>,
    /// Redirect plain-HTTP requests to `https://<host><uri>` with a 301.
    pub force_https: bool,
}

impl Default for RouteConfig {
    fn default() -> Self {
        Self {
            id: "default".to_string(),
            hosts: Vec::new(),
            path_exact: None,
            path_prefix: Some("/".to_string()),
            path_regex: None,
            methods: Vec::new(),
            upstream: String::new(),
            static_root: None,
            spa_fallback: None,
            strip_prefix: None,
            rewrite: None,
            add_headers: BTreeMap::new(),
            remove_headers: Vec::new(),
            ip_allow: Vec::new(),
            ip_deny: Vec::new(),
            auth: None,
            compression_override: None,
            cache_override: None,
            waf_override: None,
            bot_override: None,
            rate_limit_override: None,
            force_https: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct RouteCacheOverride {
    pub enabled: bool,
    pub default_ttl_secs: Option<u64>,
    pub stale_while_revalidate_secs: Option<u32>,
    pub stale_if_error_secs: Option<u32>,
}

impl Default for RouteCacheOverride {
    fn default() -> Self {
        Self {
            enabled: true,
            default_ttl_secs: None,
            stale_while_revalidate_secs: None,
            stale_if_error_secs: None,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CacheBackendKind {
    Memory,
    Redis,
    Tiered,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct CacheConfig {
    pub enabled: bool,
    pub backend: CacheBackendKind,
    pub memory_max_mb: usize,
    pub redis_url: String,
    pub key_prefix: String,
    pub default_ttl_secs: u64,
    pub stale_while_revalidate_secs: u32,
    pub stale_if_error_secs: u32,
    pub tag_headers: Vec<String>,
    pub strip_tag_headers: bool,
    pub max_object_bytes: usize,
    pub compress_min_bytes: usize,
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            backend: CacheBackendKind::Tiered,
            memory_max_mb: 256,
            redis_url: "redis://127.0.0.1:6379".to_string(),
            key_prefix: "xenon:cache:".to_string(),
            default_ttl_secs: 60,
            stale_while_revalidate_secs: 300,
            stale_if_error_secs: 3600,
            tag_headers: vec!["Surrogate-Key".to_string(), "Cache-Tag".to_string()],
            strip_tag_headers: false,
            max_object_bytes: 16 * 1024 * 1024,
            compress_min_bytes: 1024,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CategoryMode {
    Block,
    Monitor,
    Off,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct WafCategoriesConfig {
    pub protocol_enforcement: CategoryMode, // CRS 920
    pub header_injection: CategoryMode,     // CRS 921
    pub os_file_access: CategoryMode,       // CRS 930 (LFI)
    pub rfi: CategoryMode,                  // CRS 931
    pub rce_native: CategoryMode,           // CRS 932 (Linux/Shell)
    pub php: CategoryMode,                  // CRS 933
    pub generic_nodejs: CategoryMode,       // CRS 934
    pub xss: CategoryMode,                  // CRS 941
    pub sqli: CategoryMode,                 // CRS 942
    pub session_fixation: CategoryMode,     // CRS 943
    pub java: CategoryMode,                 // CRS 944
    pub nosql_mongodb: CategoryMode,        // CRS 942290 / NoSQL rules
}

impl Default for WafCategoriesConfig {
    fn default() -> Self {
        Self {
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
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct MonitoringOverride {
    pub name: String,
    pub enabled: bool,
    pub rule_ids: Vec<String>,
    pub content_types: Vec<String>,
    pub targets: Vec<String>,
}

impl Default for MonitoringOverride {
    fn default() -> Self {
        Self {
            name: String::new(),
            enabled: true,
            rule_ids: Vec::new(),
            content_types: Vec::new(),
            targets: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ExclusionAction {
    BypassAll,
    DisableRules,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TargetExclusion {
    pub rule_id: String,
    pub target: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct WafExclusion {
    pub name: String,
    pub path_exact: Option<String>,
    pub path_prefix: Option<String>,
    pub path_regex: Option<String>,
    pub methods: Vec<String>,
    pub action: ExclusionAction,
    pub disable_rules: Vec<String>,
    pub disable_targets: Vec<TargetExclusion>,
}

impl Default for WafExclusion {
    fn default() -> Self {
        Self {
            name: "unnamed".to_string(),
            path_exact: None,
            path_prefix: None,
            path_regex: None,
            methods: Vec::new(),
            action: ExclusionAction::BypassAll,
            disable_rules: Vec::new(),
            disable_targets: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CustomRulePhase {
    BeforeCrs,
    AfterCrs,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CustomRuleAction {
    Block,
    Monitor,
    Allow,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct HeaderMatch {
    pub name: String,
    pub regex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(default)]
pub struct CustomRuleMatch {
    pub path_exact: Option<String>,
    pub path_prefix: Option<String>,
    pub path_regex: Option<String>,
    pub methods: Vec<String>,
    pub ip_cidrs: Vec<String>,
    pub header: Option<HeaderMatch>,
    pub query_regex: Option<String>,
    pub body_regex: Option<String>,
    pub user_agent_regex: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct CustomRule {
    pub id: u32,
    pub name: String,
    pub enabled: bool,
    pub phase: CustomRulePhase,
    pub action: CustomRuleAction,
    pub status: u16,
    #[serde(rename = "match")]
    pub match_criteria: CustomRuleMatch,
}

impl Default for CustomRule {
    fn default() -> Self {
        Self {
            id: 100001,
            name: "Custom rule".to_string(),
            enabled: true,
            phase: CustomRulePhase::BeforeCrs,
            action: CustomRuleAction::Block,
            status: 403,
            match_criteria: CustomRuleMatch::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct WafConfig {
    pub enabled: bool,
    pub crs_dir: PathBuf,
    pub paranoia_level: u8,
    pub anomaly_threshold_inbound: u32,
    pub anomaly_threshold_outbound: u32,
    pub max_body_bytes: usize,
    pub inspect_response_body: bool,
    pub skip_waf_on_cache_hit: bool,
    pub block_status: u16,
    pub categories: WafCategoriesConfig,
    pub rule_overrides: BTreeMap<String, CategoryMode>,
    pub monitoring_overrides: Vec<MonitoringOverride>,
    pub exclusions: Vec<WafExclusion>,
    pub custom_rules: Vec<CustomRule>,
    pub custom_seclang_before_crs: String,
    pub custom_seclang_after_crs: String,
    pub custom_rules_dir: Option<PathBuf>,
}

impl Default for WafConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            crs_dir: PathBuf::from("/etc/xenon/crs"),
            paranoia_level: 1,
            anomaly_threshold_inbound: 5,
            anomaly_threshold_outbound: 4,
            max_body_bytes: 1024 * 1024,
            inspect_response_body: false,
            skip_waf_on_cache_hit: false,
            block_status: 403,
            categories: WafCategoriesConfig::default(),
            rule_overrides: BTreeMap::new(),
            monitoring_overrides: vec![
                MonitoringOverride {
                    name: "libinjection_sqli".to_string(),
                    enabled: true,
                    rule_ids: vec!["942100".to_string()],
                    content_types: vec![],
                    targets: vec![],
                },
                MonitoringOverride {
                    name: "sqli_json_payloads".to_string(),
                    enabled: true,
                    rule_ids: vec!["942100-942560".to_string()],
                    content_types: vec!["application/json".to_string()],
                    targets: vec!["ARGS_NAMES".to_string(), "ARGS".to_string()],
                },
                MonitoringOverride {
                    name: "shell_json_and_linux_cmd".to_string(),
                    enabled: true,
                    rule_ids: vec!["932100-932260".to_string()],
                    content_types: vec![],
                    targets: vec![],
                },
                MonitoringOverride {
                    name: "os_file_access".to_string(),
                    enabled: true,
                    rule_ids: vec!["930100-930130".to_string()],
                    content_types: vec![],
                    targets: vec![],
                },
            ],
            exclusions: Vec::new(),
            custom_rules: Vec::new(),
            custom_seclang_before_crs: String::new(),
            custom_seclang_after_crs: String::new(),
            custom_rules_dir: None,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BotMode {
    Enforce,
    Monitor,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct BotDetectionConfig {
    pub enabled: bool,
    pub mode: BotMode,
    pub verified_bots_allow: Vec<String>,
    pub challenge_threshold: u8,
    pub block_threshold: u8,
    pub challenge_difficulty: u8,
    pub challenge_cookie_ttl_secs: u64,
    pub hmac_secret: String,
    pub velocity_rps_threshold: f64,
    pub error_ratio_threshold: f64,
    pub bypass_paths: Vec<String>,
    pub dns_verification_enabled: bool,
}

impl Default for BotDetectionConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            mode: BotMode::Enforce,
            verified_bots_allow: vec![
                "googlebot".to_string(),
                "bingbot".to_string(),
                "applebot".to_string(),
                "duckduckbot".to_string(),
            ],
            challenge_threshold: 60,
            block_threshold: 85,
            challenge_difficulty: 16,
            challenge_cookie_ttl_secs: 1800,
            hmac_secret: "xenon-change-me-bot-hmac-secret-32chars".to_string(),
            velocity_rps_threshold: 30.0,
            error_ratio_threshold: 0.5,
            bypass_paths: vec!["/health".to_string(), "/.well-known/acme-challenge/".to_string()],
            dns_verification_enabled: true,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RateLimitBackendKind {
    Local,
    Redis,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RateLimitKeyBy {
    Ip,
    Route,
    Header,
    IpAndRoute,
    Cookie,
    Query,
    Country,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct RateLimitRule {
    pub name: String,
    pub path_prefix: Option<String>,
    pub rps: u64,
    pub burst: u64,
    pub window_secs: u64,
    pub key_by: RateLimitKeyBy,
    pub header_name: Option<String>,
    pub cookie_name: Option<String>,
    pub query_param: Option<String>,
}

impl Default for RateLimitRule {
    fn default() -> Self {
        Self {
            name: "default".to_string(),
            path_prefix: None,
            rps: 100,
            burst: 200,
            window_secs: 1,
            key_by: RateLimitKeyBy::Ip,
            header_name: None,
            cookie_name: None,
            query_param: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct RateLimitConfig {
    pub enabled: bool,
    pub backend: RateLimitBackendKind,
    pub redis_url: String,
    pub default_rps: u64,
    pub default_burst: u64,
    pub window_secs: u64,
    pub key_by: RateLimitKeyBy,
    pub header_name: Option<String>,
    pub cookie_name: Option<String>,
    pub query_param: Option<String>,
    pub rules: Vec<RateLimitRule>,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            backend: RateLimitBackendKind::Local,
            redis_url: "redis://127.0.0.1:6379".to_string(),
            default_rps: 100,
            default_burst: 200,
            window_secs: 1,
            key_by: RateLimitKeyBy::Ip,
            header_name: None,
            cookie_name: None,
            query_param: None,
            rules: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct ConditionalSamplingConfig {
    pub always_sample_errors: bool,
    pub error_status_min: u16,
    pub always_sample_waf_events: bool,
    pub always_sample_bot_blocks: bool,
    pub slow_request_threshold_ms: u64,
    pub healthy_sample_rate: f64,
}

impl Default for ConditionalSamplingConfig {
    fn default() -> Self {
        Self {
            always_sample_errors: true,
            error_status_min: 500,
            always_sample_waf_events: true,
            always_sample_bot_blocks: true,
            slow_request_threshold_ms: 500,
            healthy_sample_rate: 0.05,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct OtelConfig {
    pub enabled: bool,
    pub endpoint: String,
    pub service_name: String,
    pub headers: BTreeMap<String, String>,
    pub conditional_sampling: ConditionalSamplingConfig,
}

impl Default for OtelConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            endpoint: "http://127.0.0.1:4318/v1/traces".to_string(),
            service_name: "xenon".to_string(),
            headers: BTreeMap::new(),
            conditional_sampling: ConditionalSamplingConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct TelemetryConfig {
    pub prometheus_enabled: bool,
    pub otel: OtelConfig,
}

impl Default for TelemetryConfig {
    fn default() -> Self {
        Self {
            prometheus_enabled: true,
            otel: OtelConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct ApiKeyConfig {
    pub name: String,
    /// SHA-256 hex digest of the raw API key.
    pub key_hash: String,
    pub scopes: Vec<String>,
}

impl Default for ApiKeyConfig {
    fn default() -> Self {
        Self {
            name: "automation".to_string(),
            key_hash: String::new(),
            scopes: vec!["cache:purge".to_string(), "metrics:read".to_string()],
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct AdminConfig {
    pub enabled: bool,
    pub jwt_secret: String,
    pub username: String,
    /// Argon2id PHC hash.
    pub password_hash: String,
    pub session_ttl_secs: u64,
    pub api_keys: Vec<ApiKeyConfig>,
}

impl Default for AdminConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            jwt_secret: "xenon-change-me-jwt-secret-key-min-32b".to_string(),
            username: "admin".to_string(),
            password_hash: String::new(),
            session_ttl_secs: 86400,
            api_keys: Vec::new(),
        }
    }
}

/// Access log in nginx combined-like format.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct AccessLogConfig {
    pub path: PathBuf,
    /// Rotate the file once it grows past this size (megabytes); `null` disables rotation.
    pub max_size_mb: Option<u64>,
    /// Rotated files kept as `<path>.1` .. `<path>.N`.
    pub keep_files: usize,
    /// Only log responses with this status or higher (e.g. `400` = errors only).
    pub min_status: Option<u16>,
}

impl Default for AccessLogConfig {
    fn default() -> Self {
        Self {
            path: PathBuf::from("/var/log/xenon/access.log"),
            max_size_mb: None,
            keep_files: 5,
            min_status: None,
        }
    }
}

/// Global maintenance mode: every request gets `status` with an optional HTML page.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct MaintenanceConfig {
    pub enabled: bool,
    pub status: u16,
    pub page: Option<PathBuf>,
    pub retry_after_secs: Option<u64>,
}

impl Default for MaintenanceConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            status: 503,
            page: None,
            retry_after_secs: None,
        }
    }
}

/// Custom HTML body served instead of the default JSON for a given status code.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ErrorPageConfig {
    pub status: u16,
    pub path: PathBuf,
}

/// Embedded SQLite operational persistence (bounded single-node store).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct StorageConfig {
    pub enabled: bool,
    pub data_dir: PathBuf,
    /// Retention for raw `security_events` (WAF / Bot / IP ACL).
    pub retention_days: u32,
    /// Retention for compact hourly security aggregates.
    pub stats_retention_days: u32,
    /// Maximum number of `config_versions` snapshots kept.
    pub config_history_limit: usize,
    /// Hard row cap on `security_events` to bound disk usage under floods.
    pub max_security_events: usize,
    /// Bounded queue capacity for the dedicated SQLite writer thread.
    pub queue_capacity: usize,
    /// Interval between purge and incremental WAL checkpoint passes.
    pub purge_interval_secs: u64,
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            data_dir: PathBuf::from("/var/lib/xenon"),
            retention_days: 7,
            stats_retention_days: 30,
            config_history_limit: 100,
            max_security_events: 100_000,
            queue_capacity: 4096,
            purge_interval_secs: 3600,
        }
    }
}
