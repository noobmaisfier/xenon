import type {
  BotDetectionConfig,
  BotEventRecord,
  BotMetricsSummary,
  CacheStats,
  CrsRuleInfo,
  GeoIpConfig,
  GeoIpStatusResponse,
  OverviewResponse,
  PurgeEventRecord,
  TrafficMetricsSummary,
  UpstreamPoolStatus,
  WafConfig,
  WafEventRecord,
  WafMetricsSummary,
} from "./types";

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

export const api = {
  me: () => req<{ subject: string; kind: string }>("/api/auth/me"),
  login: (username: string, password: string) =>
    req<{ authenticated: boolean; username: string }>("/api/auth/login", {
      method: "POST",
      body: JSON.stringify({ username, password }),
    }),
  logout: () => req<{ ok: boolean }>("/api/auth/logout", { method: "POST" }),
  overview: () => req<OverviewResponse>("/api/overview"),

  wafStatus: () =>
    req<{ config: WafConfig; recent_events_count: number; summary?: WafMetricsSummary }>(
      "/api/waf/status"
    ),
  wafRules: () => req<{ rules: CrsRuleInfo[] }>("/api/waf/rules"),
  wafEvents: (limit = 120) => req<WafEventRecord[]>(`/api/waf/events?limit=${limit}`),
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

  cacheStats: () =>
    req<{ stats: CacheStats; recent_purges: PurgeEventRecord[] }>("/api/cache/stats"),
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
  botEvents: (limit = 120) => req<BotEventRecord[]>(`/api/bot/events?limit=${limit}`),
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
};
