import type {
  AuditEntry,
  BotDetectionConfig,
  BotEventRecord,
  BotMetricsSummary,
  CacheStats,
  ConfigVersion,
  ConfigVersionSummary,
  CrsRuleInfo,
  GeoIpConfig,
  GeoIpStatusResponse,
  IpAclCheckResponse,
  IpAclEventRecord,
  IpAclStatusResponse,
  OverviewResponse,
  PurgeEventRecord,
  SecurityHourlyStat,
  StoreStats,
  TrafficMetricsSummary,
  UpstreamPoolStatus,
  WafConfig,
  WafEventRecord,
  WafMetricsSummary,
} from "./types";

let unauthorizedHandler: (() => void) | null = null;

export function setUnauthorizedHandler(fn: (() => void) | null) {
  unauthorizedHandler = fn;
}

async function req<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, {
    credentials: "include",
    headers: {
      "Content-Type": "application/json",
      ...(init?.headers ?? {}),
    },
    ...init,
  });
  if (!res.ok) {
    if (
      res.status === 401 &&
      unauthorizedHandler &&
      url !== "/api/auth/login" &&
      url !== "/api/auth/me"
    ) {
      unauthorizedHandler();
    }
    let msg = `HTTP ${res.status}`;
    try {
      const data = await res.json();
      if (data?.error) msg = data.error;
    } catch {
      // ignore
    }
    throw new Error(msg);
  }
  return res.json() as Promise<T>;
}

function buildQuery(params: Record<string, string | number | undefined>): string {
  const sp = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== "") sp.set(k, String(v));
  }
  const qs = sp.toString();
  return qs ? `?${qs}` : "";
}

export const api = {
  me: () => req<{ subject: string; kind: string }>("/api/auth/me"),
  login: (username: string, password: string) =>
    req<{ authenticated: boolean; username: string }>("/api/auth/login", {
      method: "POST",
      body: JSON.stringify({ username, password }),
    }),
  logout: () => req<{ ok: boolean }>("/api/auth/logout", { method: "POST" }),
  overview: (opts?: {
    window?: string;
    limit?: number;
    since?: string;
    until?: string;
    signal?: AbortSignal;
  }) =>
    req<OverviewResponse>(
      `/api/overview${buildQuery({
        window: opts?.window,
        limit: opts?.limit,
        since: opts?.since,
        until: opts?.until,
      })}`,
      opts?.signal ? { signal: opts.signal } : undefined
    ),

  wafStatus: () =>
    req<{ config: WafConfig; recent_events_count: number; summary?: WafMetricsSummary }>(
      "/api/waf/status"
    ),
  wafRules: () => req<{ rules: CrsRuleInfo[] }>("/api/waf/rules"),
  wafEvents: (limit = 300, since?: string, until?: string) =>
    req<WafEventRecord[]>(`/api/waf/events${buildQuery({ limit, since, until })}`),
  updateWafConfig: (cfg: WafConfig) =>
    req<{ ok: boolean; generation: number }>("/api/waf/config", {
      method: "PUT",
      body: JSON.stringify(cfg),
    }),
  validateWafConfig: (cfg: WafConfig) =>
    req<{ valid: boolean; error?: string }>("/api/waf/validate", {
      method: "POST",
      body: JSON.stringify(cfg),
    }),

  cacheStats: (limit = 100, since?: string, until?: string) =>
    req<{ stats: CacheStats; recent_purges: PurgeEventRecord[] }>(
      `/api/cache/stats${buildQuery({ limit, since, until })}`
    ),
  purgeCache: (kind: "url" | "prefix" | "tags" | "all", targets: string[]) =>
    req<{ ok: boolean; purged_entries: number }>("/api/cache/purge", {
      method: "POST",
      body: JSON.stringify({ kind, targets }),
    }),

  botStats: () =>
    req<{
      config: BotDetectionConfig;
      blocked: number;
      challenged: number;
      summary?: BotMetricsSummary;
    }>("/api/bot/stats"),
  botEvents: (limit = 300, since?: string, until?: string) =>
    req<BotEventRecord[]>(`/api/bot/events${buildQuery({ limit, since, until })}`),
  updateBotConfig: (cfg: BotDetectionConfig) =>
    req<{ ok: boolean; generation: number }>("/api/bot/config", {
      method: "PUT",
      body: JSON.stringify(cfg),
    }),

  routes: () =>
    req<{ routes: any[]; rate_limit: any; traffic?: TrafficMetricsSummary }>("/api/routes"),
  upstreamsHealth: () => req<UpstreamPoolStatus[]>("/api/upstreams/health"),
  geoipStatus: () => req<GeoIpStatusResponse>("/api/geoip/status"),
  updateGeoipConfig: (cfg: GeoIpConfig) =>
    req<{ ok: boolean; generation: number }>("/api/geoip/config", {
      method: "PUT",
      body: JSON.stringify(cfg),
    }),
  ipAclStatus: () => req<IpAclStatusResponse>("/api/ip-acl/status"),
  ipAclEvents: (limit = 300, since?: string, until?: string) =>
    req<IpAclEventRecord[]>(`/api/ip-acl/events${buildQuery({ limit, since, until })}`),
  updateIpAclConfig: (payload: {
    ip_allow: string[];
    ip_deny: string[];
    trusted_proxies: string[];
    routes?: { id: string; ip_allow: string[]; ip_deny: string[] }[];
  }) =>
    req<{ ok: boolean; generation: number }>("/api/ip-acl/config", {
      method: "PUT",
      body: JSON.stringify(payload),
    }),
  ipAclAction: (
    target: string,
    action: "deny_global" | "unblock_global" | "allow_global"
  ) =>
    req<{ ok: boolean; generation: number; cidr: string }>("/api/ip-acl/action", {
      method: "POST",
      body: JSON.stringify({ target, action }),
    }),
  checkIpAcl: (ip: string, route_id?: string) =>
    req<IpAclCheckResponse>("/api/ip-acl/check", {
      method: "POST",
      body: JSON.stringify({ ip, route_id: route_id || null }),
    }),
  tlsStatus: () =>
    req<{
      mode: string;
      acme_domains: string[];
      acme_challenge: string;
      certificates: { domains: string[]; source: string; expires_at?: string }[];
    }>("/api/tls/status"),

  getConfig: () =>
    req<{ path: string; generation: number; yaml: string; parsed: any }>("/api/config"),
  putConfig: (yaml: string) =>
    req<{ ok: boolean; generation: number }>("/api/config", {
      method: "PUT",
      body: JSON.stringify({ yaml }),
    }),
  putStructuredConfig: (cfg: any) =>
    req<{ ok: boolean; generation: number }>("/api/config/structured", {
      method: "PUT",
      body: JSON.stringify(cfg),
    }),
  reloadConfig: () => req<{ ok: boolean; generation: number }>("/api/config/reload", { method: "POST" }),

  storageStatus: () => req<StoreStats>("/api/storage/status"),
  configHistory: (limit = 50) =>
    req<{ enabled: boolean; versions: ConfigVersionSummary[] }>(
      `/api/config/history${buildQuery({ limit })}`
    ),
  configVersion: (id: number) => req<ConfigVersion>(`/api/config/history/${id}`),
  rollbackConfig: (id: number) =>
    req<{ ok: boolean; generation: number; rolled_back_to: number }>(
      `/api/config/rollback/${id}`,
      { method: "POST" }
    ),
  auditLog: (opts?: { action?: string; limit?: number; since?: string; until?: string }) =>
    req<{ enabled: boolean; entries: AuditEntry[] }>(
      `/api/audit${buildQuery({
        action: opts?.action,
        limit: opts?.limit,
        since: opts?.since,
        until: opts?.until,
      })}`
    ),
  securityStats: (opts?: { kind?: string; hours?: number }) =>
    req<{ enabled: boolean; stats: SecurityHourlyStat[] }>(
      `/api/security/stats${buildQuery({ kind: opts?.kind, hours: opts?.hours })}`
    ),
};
