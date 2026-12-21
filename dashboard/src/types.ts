export type CategoryMode = "block" | "monitor" | "off";

export interface WafCategories {
  protocol_enforcement: CategoryMode;
  header_injection: CategoryMode;
  os_file_access: CategoryMode;
  rfi: CategoryMode;
  rce_native: CategoryMode;
  php: CategoryMode;
  generic_nodejs: CategoryMode;
  xss: CategoryMode;
  sqli: CategoryMode;
  session_fixation: CategoryMode;
  java: CategoryMode;
  nosql_mongodb: CategoryMode;
}

export interface MonitoringOverride {
  name: string;
  enabled: boolean;
  rule_ids: string[];
  content_types: string[];
  targets: string[];
}

export interface WafExclusion {
  name: string;
  path_exact?: string | null;
  path_prefix?: string | null;
  path_regex?: string | null;
  methods: string[];
  action: "bypass_all" | "disable_rules";
  disable_rules: string[];
}

export interface CustomRule {
  id: number;
  name: string;
  enabled: boolean;
  phase: "before_crs" | "after_crs";
  action: "block" | "monitor" | "allow";
  status: number;
  match: {
    path_exact?: string | null;
    path_prefix?: string | null;
    path_regex?: string | null;
    methods: string[];
    ip_cidrs: string[];
    header?: { name: string; regex: string } | null;
    query_regex?: string | null;
    body_regex?: string | null;
    user_agent_regex?: string | null;
  };
}

export interface WafConfig {
  enabled: boolean;
  crs_dir: string;
  paranoia_level: number;
  anomaly_threshold_inbound: number;
  anomaly_threshold_outbound: number;
  max_body_bytes: number;
  inspect_response_body: boolean;
  skip_waf_on_cache_hit?: boolean;
  block_status: number;
  categories: WafCategories;
  rule_overrides?: Record<string, CategoryMode>;
  monitoring_overrides: MonitoringOverride[];
  exclusions: WafExclusion[];
  custom_rules: CustomRule[];
  custom_seclang_before_crs: string;
  custom_seclang_after_crs: string;
  custom_rules_dir?: string | null;
}

export interface CrsRuleInfo {
  id: string;
  category: string;
  file: string;
  msg: string;
  severity: string;
  paranoia_level: number;
  phase: number;
  targets: string[];
  operator: string;
  transforms: string[];
  tags: string[];
  description: string;
  raw_seclang: string;
  category_mode: CategoryMode;
  override_mode?: CategoryMode | null;
  effective_mode: CategoryMode;
}

export interface CacheStats {
  backend: string;
  redis_connected: boolean;
  hits: number;
  stale_hits: number;
  misses: number;
  bypasses: number;
  l2_hits: number;
  l2_writes: number;
  purges: number;
  bytes_served: number;
  l1_entries: number;
  l1_weighted_bytes: number;
  tracked_tags: number;
  tracked_urls: number;
}

export interface TimeseriesBucket {
  ts: string;
  requests: number;
  errors: number;
  cache_hits: number;
  waf_blocked: number;
  waf_monitored: number;
}

export interface RequestSummaryEvent {
  timestamp: string;
  request_id: string;
  method: string;
  host: string;
  path: string;
  route_id: string;
  status: number;
  duration_ms: number;
  cache_status: string;
  waf_status: string;
  bot_score: number;
  client_ip: string;
  otel_decision: string;
}

export interface WafCategoryCount {
  category: string;
  blocked: number;
  monitored: number;
  total: number;
}

export interface WafRuleCount {
  rule_id: string;
  category: string;
  blocked: number;
  monitored: number;
  total: number;
}

export interface WafMetricsSummary {
  total_blocked: number;
  total_monitored: number;
  by_category: WafCategoryCount[];
  top_rules: WafRuleCount[];
}

export interface BotActionCount {
  action: string;
  count: number;
}

export interface BotMetricsSummary {
  total_evaluated: number;
  by_action: BotActionCount[];
}

export interface RouteTrafficCount {
  route: string;
  requests: number;
  errors_4xx: number;
  errors_5xx: number;
  rate_limited: number;
  avg_latency_ms: number;
}

export interface UpstreamTrafficCount {
  upstream: string;
  requests: number;
  avg_latency_ms: number;
}

export interface TrafficMetricsSummary {
  by_route: RouteTrafficCount[];
  by_upstream: UpstreamTrafficCount[];
}

export interface GeoIpCountryCount {
  country: string;
  allowed: number;
  blocked: number;
  total: number;
}

export interface GeoIpMetricsSummary {
  total_allowed: number;
  total_blocked: number;
  by_country: GeoIpCountryCount[];
}

export interface GeoIpStatusResponse {
  config: GeoIpConfig;
  mmdb_exists: boolean;
  summary: GeoIpMetricsSummary;
}

export interface WafEventRecord {
  timestamp: string;
  request_id: string;
  client_ip: string;
  method: string;
  host: string;
  uri: string;
  rule_id: string;
  category: string;
  mode: "blocked" | "monitored";
  severity: string;
  message: string;
  matched_data: string;
}

export interface BotEventRecord {
  timestamp: string;
  request_id: string;
  client_ip: string;
  user_agent: string;
  path: string;
  score: number;
  action: string;
  fingerprint: string;
  signals: string[];
}

export interface PurgeEventRecord {
  timestamp: string;
  kind: string;
  targets: string[];
  purged_entries: number;
  actor: string;
}

export interface OverviewResponse {
  uptime_secs: number;
  config_generation: number;
  total_requests: number;
  total_errors: number;
  waf_blocked: number;
  waf_monitored: number;
  bot_blocked: number;
  bot_challenged: number;
  cache: CacheStats;
  otel_sampled: number;
  otel_dropped: number;
  otel_enabled: boolean;
  healthy_sample_rate: number;
  slow_request_threshold_ms: number;
  timeseries: TimeseriesBucket[];
  recent_requests: RequestSummaryEvent[];
}

export interface BotDetectionConfig {
  enabled: boolean;
  mode: "enforce" | "monitor";
  verified_bots_allow: string[];
  challenge_threshold: number;
  block_threshold: number;
  challenge_difficulty: number;
  challenge_cookie_ttl_secs: number;
  hmac_secret: string;
  velocity_rps_threshold: number;
  error_ratio_threshold: number;
  bypass_paths: string[];
  dns_verification_enabled: boolean;
}

export interface CompressionConfig {
  enabled: boolean;
  gzip_level: number;
  brotli_level: number;
  zstd_level: number;
  decompress_upstream: boolean;
  preserve_etag: boolean;
}

export interface GeoIpConfig {
  enabled: boolean;
  db_path?: string | null;
  header_name: string;
  allow_countries: string[];
  block_countries: string[];
  custom_cidrs: Record<string, string[]>;
}

export interface RouteAuthConfig {
  enabled: boolean;
  jwt_secret?: string | null;
  jwt_issuer?: string | null;
  jwt_audience?: string | null;
  api_keys: string[];
  api_key_header: string;
  basic_users?: { username: string; password_hash: string }[];
}

export interface RouteConfig {
  id: string;
  hosts: string[];
  path_exact?: string | null;
  path_prefix?: string | null;
  path_regex?: string | null;
  methods: string[];
  upstream: string;
  strip_prefix?: string | null;
  rewrite?: string | null;
  add_headers: Record<string, string>;
  remove_headers: string[];
  ip_allow: string[];
  ip_deny: string[];
  auth?: RouteAuthConfig | null;
  compression_override?: boolean | null;
  waf_override?: boolean | null;
  bot_override?: boolean | null;
  static_root?: string | null;
  spa_fallback?: string | null;
  rate_limit_override?: RateLimitRule | null;
  force_https?: boolean;
}

export interface RateLimitRule {
  name: string;
  path_prefix?: string | null;
  rps: number;
  burst: number;
  window_secs: number;
  key_by: "ip" | "route" | "header" | "ip_and_route" | "cookie" | "query" | "country";
  header_name?: string | null;
  cookie_name?: string | null;
  query_param?: string | null;
}

export interface AccessLogConfig {
  path: string;
  max_size_mb?: number | null;
  keep_files: number;
  min_status?: number | null;
}

export interface MaintenanceConfig {
  enabled: boolean;
  status: number;
  page?: string | null;
  retry_after_secs?: number | null;
}

export interface ErrorPageConfig {
  status: number;
  path: string;
}

export interface DnsProviderConfig {
  kind: "manual" | "cloudflare";
  zone?: string | null;
  api_token?: string | null;
  propagation_timeout_secs: number;
  propagation_poll_secs: number;
}

export interface UpstreamPoolConfig {
  strategy: "round_robin" | "weighted" | "ketama" | "random" | "least_conn";
  health_check: {
    enabled: boolean;
    kind: "http" | "tcp";
    path: string;
    interval_secs: number;
    timeout_ms: number;
    unhealthy_threshold: number;
    healthy_threshold: number;
  };
  servers: {
    addr: string;
    weight: number;
    tls: boolean;
    sni?: string | null;
  }[];
}

export interface UpstreamPoolStatus {
  name: string;
  strategy: string;
  servers: {
    addr: string;
    resolved: string;
    weight: number;
    tls: boolean;
    healthy: boolean;
  }[];
}

export interface IpAclEventRecord {
  timestamp: string;
  request_id: string;
  client_ip: string;
  scope: "global" | "route";
  route_id?: string | null;
  method: string;
  uri: string;
  reason: string;
  matched_cidr?: string | null;
}

export interface RouteIpAclEntry {
  id: string;
  hosts: string[];
  path: string;
  ip_allow: string[];
  ip_deny: string[];
}

export interface IpAclStatusResponse {
  ip_allow: string[];
  ip_deny: string[];
  trusted_proxies: string[];
  routes: RouteIpAclEntry[];
  summary: {
    total_blocked: number;
    global_blocked: number;
    route_blocked: number;
    top_ips: { ip: string; count: number }[];
    by_reason: Record<string, number>;
  };
}

export interface IpAclEvalResult {
  route_id?: string;
  allowed: boolean;
  reason: string;
  matched_cidr?: string | null;
}

export interface IpAclCheckResponse {
  ip: string;
  allowed: boolean;
  is_trusted_proxy: boolean;
  global: IpAclEvalResult;
  route?: IpAclEvalResult | null;
}

export interface StorageConfig {
  enabled: boolean;
  data_dir: string;
  retention_days: number;
  stats_retention_days: number;
  config_history_limit: number;
  max_security_events: number;
  queue_capacity: number;
  purge_interval_secs: number;
}

export interface StoreStats {
  enabled: boolean;
  db_path?: string;
  db_bytes?: number;
  wal_bytes?: number;
  config_versions?: number;
  audit_entries?: number;
  security_events?: number;
  hourly_stat_rows?: number;
  timeseries_rows?: number;
  dropped_events?: number;
  retention_days?: number;
  stats_retention_days?: number;
  max_security_events?: number;
  config_history_limit?: number;
}

export interface ConfigVersionSummary {
  id: number;
  generation: number;
  created_at: number;
  actor: string;
  source: string;
  sha256: string;
  comment?: string | null;
  has_redacted_secrets: boolean;
}

export interface ConfigVersion extends ConfigVersionSummary {
  yaml_body: string;
}

export interface AuditEntry {
  id: number;
  ts_ms: number;
  actor: string;
  action: string;
  target: string;
  details_json: string;
}

export interface SecurityHourlyStat {
  hour_ts: number;
  kind: string;
  key_id: string;
  category: string;
  mode: string;
  route_id: string;
  count: number;
}
