import React, { useEffect, useMemo, useState } from "react";
import * as Dialog from "@radix-ui/react-dialog";
import * as Switch from "@radix-ui/react-switch";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  ResponsiveContainer,
  Tooltip as ReTooltip,
  XAxis,
  YAxis,
} from "recharts";
import { BarChart3, Pencil, Plus, RotateCcw, Route, Save, Search, Server, Shield, Trash2 } from "lucide-react";
import { api } from "../api";
import { useI18n } from "../i18n";
import type {
  RouteConfig,
  TrafficMetricsSummary,
  UpstreamPoolConfig,
  UpstreamPoolStatus,
} from "../types";

type PathMatchType = "prefix" | "exact" | "regex";

function emptyRoute(defaultUpstream: string): RouteConfig {
  return {
    id: "",
    hosts: ["*"],
    path_exact: null,
    path_prefix: "/",
    path_regex: null,
    methods: [],
    upstream: defaultUpstream,
    strip_prefix: null,
    rewrite: null,
    add_headers: {},
    remove_headers: [],
    ip_allow: [],
    ip_deny: [],
    auth: null,
    compression_override: null,
    waf_override: null,
    bot_override: null,
    force_https: false,
  };
}

function emptyPool(): UpstreamPoolConfig {
  return {
    strategy: "round_robin",
    health_check: {
      enabled: true,
      kind: "http",
      path: "/health",
      interval_secs: 5,
      timeout_ms: 1500,
      unhealthy_threshold: 2,
      healthy_threshold: 1,
    },
    servers: [{ addr: "127.0.0.1:8000", weight: 1, tls: false, sni: null }],
  };
}

export const UpstreamsPanel: React.FC<{ notify: (msg: string, err?: boolean) => void; paused?: boolean }> = ({
  notify,
  paused = false,
}) => {
  const { t } = useI18n();
  const [pools, setPools] = useState<UpstreamPoolStatus[]>([]);
  const [traffic, setTraffic] = useState<TrafficMetricsSummary | null>(null);
  const [fullCfg, setFullCfg] = useState<any>(null);
  const [saving, setSaving] = useState(false);
  const [poolHealthFilter, setPoolHealthFilter] = useState<"all" | "unhealthy">("all");
  const [routeSearch, setRouteSearch] = useState("");
  const [routeAttrFilter, setRouteAttrFilter] = useState<"all" | "waf_off" | "auth" | "ip_acl">("all");

  // Pool dialog state
  const [poolOpen, setPoolOpen] = useState(false);
  const [editingPoolKey, setEditingPoolKey] = useState<string | null>(null);
  const [poolName, setPoolName] = useState("");
  const [poolDraft, setPoolDraft] = useState<UpstreamPoolConfig>(emptyPool());

  // Route dialog state
  const [routeOpen, setRouteOpen] = useState(false);
  const [editingRouteIdx, setEditingRouteIdx] = useState<number | null>(null);
  const [routeDraft, setRouteDraft] = useState<RouteConfig>(emptyRoute(""));
  const [hostsText, setHostsText] = useState("*");
  const [matchType, setMatchType] = useState<PathMatchType>("prefix");
  const [matchVal, setMatchVal] = useState("/");
  const [ipAllowText, setIpAllowText] = useState("");
  const [ipDenyText, setIpDenyText] = useState("");
  const [jwtSecret, setJwtSecret] = useState("");
  const [apiKeyHashesText, setApiKeyHashesText] = useState("");
  const [basicUsers, setBasicUsers] = useState<{ username: string; passwordHash: string }[]>([]);
  const [forceHttps, setForceHttps] = useState(false);

  const load = async () => {
    try {
      const [u, routesRes, cfgRes] = await Promise.all([
        api.upstreamsHealth(),
        api.routes(),
        api.getConfig(),
      ]);
      setPools(u);
      setTraffic(routesRes.traffic ?? null);
      setFullCfg(cfgRes.parsed);
    } catch (e: any) {
      notify(e.message, true);
    }
  };

  useEffect(() => {
    load();
  }, []);

  useEffect(() => {
    if (paused) return;
    const id = setInterval(() => {
      api.upstreamsHealth().then(setPools).catch(() => {});
      api
        .routes()
        .then((r) => setTraffic(r.traffic ?? null))
        .catch(() => {});
    }, 4000);
    return () => clearInterval(id);
  }, [paused]);

  // Re-fetch the latest config before applying a targeted mutation so edits made
  // in another tab, admin session, or on disk are never silently overwritten.
  const mutateLatestConfig = async (transform: (latest: any) => any) => {
    setSaving(true);
    try {
      const fresh = await api.getConfig();
      const nextCfg = transform(fresh.parsed);
      const res = await api.putStructuredConfig(nextCfg);
      setFullCfg(nextCfg);
      notify(t("configUpdatedHotReload", { gen: res.generation }));
      const u = await api.upstreamsHealth();
      setPools(u);
    } catch (e: any) {
      notify(e.message, true);
    } finally {
      setSaving(false);
    }
  };

  const openNewPool = () => {
    setEditingPoolKey(null);
    setPoolName(`pool_${Object.keys(fullCfg?.upstreams ?? {}).length + 1}`);
    setPoolDraft(emptyPool());
    setPoolOpen(true);
  };

  const openEditPool = (name: string) => {
    const existing = fullCfg?.upstreams?.[name];
    if (!existing) return;
    setEditingPoolKey(name);
    setPoolName(name);
    setPoolDraft(JSON.parse(JSON.stringify(existing)));
    setPoolOpen(true);
  };

  const savePoolDialog = async () => {
    if (!poolName.trim()) return;
    const trimmedName = poolName.trim();
    await mutateLatestConfig((latest) => {
      const nextUpstreams = { ...(latest.upstreams ?? {}) };
      if (editingPoolKey && editingPoolKey !== trimmedName) {
        delete nextUpstreams[editingPoolKey];
      }
      nextUpstreams[trimmedName] = poolDraft;
      return { ...latest, upstreams: nextUpstreams };
    });
    setPoolOpen(false);
  };

  const deletePool = async (name: string) => {
    await mutateLatestConfig((latest) => {
      const nextUpstreams = { ...(latest.upstreams ?? {}) };
      delete nextUpstreams[name];
      return { ...latest, upstreams: nextUpstreams };
    });
  };

  const openNewRoute = () => {
    const firstUpstream = Object.keys(fullCfg?.upstreams ?? {})[0] ?? "";
    setEditingRouteIdx(null);
    setRouteDraft(emptyRoute(firstUpstream));
    setHostsText("*");
    setMatchType("prefix");
    setMatchVal("/");
    setIpAllowText("");
    setIpDenyText("");
    setJwtSecret("");
    setApiKeyHashesText("");
    setBasicUsers([]);
    setForceHttps(false);
    setRouteOpen(true);
  };

  const openEditRoute = (r: RouteConfig, idx: number) => {
    setEditingRouteIdx(idx);
    setRouteDraft(JSON.parse(JSON.stringify(r)));
    setHostsText((r.hosts ?? []).join(", "));
    if (r.path_exact) {
      setMatchType("exact");
      setMatchVal(r.path_exact);
    } else if (r.path_regex) {
      setMatchType("regex");
      setMatchVal(r.path_regex);
    } else {
      setMatchType("prefix");
      setMatchVal(r.path_prefix ?? "/");
    }
    setIpAllowText((r.ip_allow ?? []).join(", "));
    setIpDenyText((r.ip_deny ?? []).join(", "));
    setJwtSecret(r.auth?.jwt_secret ?? "");
    setApiKeyHashesText((r.auth?.api_keys ?? []).join(", "));
    setBasicUsers(
      (r.auth?.basic_users ?? []).map((u: any) => ({
        username: u.username ?? "",
        passwordHash: u.password_hash ?? "",
      })),
    );
    setForceHttps(Boolean(r.force_https));
    setRouteOpen(true);
  };

  const saveRouteDialog = async () => {
    if (!fullCfg || !routeDraft.id.trim()) return;
    const splitCsv = (s: string) =>
      s
        .split(",")
        .map((x) => x.trim())
        .filter(Boolean);

    const hashes = splitCsv(apiKeyHashesText);
    const incompleteBasic = basicUsers.some(
      (u) => Boolean(u.username.trim()) !== Boolean(u.passwordHash.trim()),
    );
    if (incompleteBasic) {
      notify("Basic auth users require both a username and an Argon2 password hash", true);
      return;
    }
    const basic = basicUsers
      .filter((u) => u.username.trim() && u.passwordHash.trim())
      .map((u) => ({ username: u.username.trim(), password_hash: u.passwordHash.trim() }));
    const hasAuth = Boolean(jwtSecret.trim() || hashes.length > 0 || basic.length > 0);
    const updated: RouteConfig = {
      ...routeDraft,
      id: routeDraft.id.trim(),
      hosts: splitCsv(hostsText),
      path_exact: matchType === "exact" ? matchVal.trim() || "/" : null,
      path_prefix: matchType === "prefix" ? matchVal.trim() || "/" : null,
      path_regex: matchType === "regex" ? matchVal.trim() || "/" : null,
      ip_allow: splitCsv(ipAllowText),
      ip_deny: splitCsv(ipDenyText),
      force_https: forceHttps,
      auth: hasAuth
        ? {
            enabled: editingRouteIdx !== null ? (routeDraft.auth?.enabled ?? true) : true,
            jwt_secret: jwtSecret.trim() || null,
            jwt_issuer: routeDraft.auth?.jwt_issuer ?? null,
            jwt_audience: routeDraft.auth?.jwt_audience ?? null,
            api_keys: hashes,
            api_key_header: routeDraft.auth?.api_key_header ?? "X-API-Key",
            basic_users: basic,
          }
        : null,
    };

    const originalId = editingRouteIdx !== null ? fullCfg?.routes?.[editingRouteIdx]?.id : null;
    await mutateLatestConfig((latest) => {
      const nextRoutes = [...(latest.routes ?? [])];
      if (originalId) {
        const idx = nextRoutes.findIndex((r: any) => r.id === originalId);
        if (idx >= 0) {
          nextRoutes[idx] = updated;
        } else {
          nextRoutes.push(updated);
        }
      } else {
        nextRoutes.push(updated);
      }
      return { ...latest, routes: nextRoutes };
    });
    setRouteOpen(false);
  };

  const deleteRoute = async (idx: number) => {
    const targetId = fullCfg?.routes?.[idx]?.id;
    await mutateLatestConfig((latest) => {
      const nextRoutes = targetId
        ? (latest.routes ?? []).filter((r: any) => r.id !== targetId)
        : (latest.routes ?? []).filter((_: any, i: number) => i !== idx);
      return { ...latest, routes: nextRoutes };
    });
  };

  const renderTriState = (
    label: string,
    val: boolean | null | undefined,
    onChange: (v: boolean | null) => void
  ) => (
    <div>
      <label className="mb-1 block text-[11px] text-zinc-400">{label}</label>
      <select
        value={val === true ? "on" : val === false ? "off" : "default"}
        onChange={(e) =>
          onChange(e.target.value === "on" ? true : e.target.value === "off" ? false : null)
        }
        className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-xs"
      >
        <option value="default">{t("inheritDefault")}</option>
        <option value="on">{t("forceOn")}</option>
        <option value="off">{t("forceOff")}</option>
      </select>
    </div>
  );

  const routes: RouteConfig[] = fullCfg?.routes ?? [];
  const filteredPools = useMemo(() => {
    if (poolHealthFilter === "all") return pools;
    return pools.filter((p) => p.servers.some((s) => !s.healthy));
  }, [pools, poolHealthFilter]);

  const filteredRoutes = useMemo(() => {
    const q = routeSearch.trim().toLowerCase();
    return routes.filter((r) => {
      if (routeAttrFilter === "waf_off" && r.waf_override !== false) return false;
      if (routeAttrFilter === "auth" && !(r.auth && (r.auth.jwt_secret || r.auth.api_keys?.length))) {
        return false;
      }
      if (routeAttrFilter === "ip_acl" && !(r.ip_allow?.length || r.ip_deny?.length)) return false;
      if (q) {
        const path = r.path_exact || r.path_prefix || r.path_regex || "/";
        const hay = `${r.id} ${(r.hosts ?? []).join(" ")} ${path} ${r.upstream}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [routes, routeSearch, routeAttrFilter]);
  const rateLimit = fullCfg?.rate_limit;
  const routeChartData = (traffic?.by_route ?? []).map((r) => ({
    route: r.route,
    requests: r.requests,
    errors: r.errors_4xx + r.errors_5xx,
    avg_latency_ms: r.avg_latency_ms,
  }));
  const upstreamChartData = traffic?.by_upstream ?? [];

  return (
    <div className="space-y-6">
      {/* Routes & Upstreams Analytics Charts */}
      <div className="grid gap-4 lg:grid-cols-2">
        <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
          <div className="mb-2 flex items-center gap-2 text-xs font-semibold text-zinc-200">
            <BarChart3 className="h-3.5 w-3.5 text-sky-400" />
            {t("routesChartTraffic")}
          </div>
          {routeChartData.length === 0 ? (
            <div className="flex h-48 items-center justify-center text-xs text-zinc-500">
              {t("routesChartNoData")}
            </div>
          ) : (
            <div className="h-48 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={routeChartData} margin={{ top: 8, right: 12, left: -8, bottom: 0 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#27272a" vertical={false} />
                  <XAxis dataKey="route" stroke="#a1a1aa" fontSize={10} />
                  <YAxis stroke="#71717a" fontSize={10} allowDecimals={false} />
                  <ReTooltip
                    contentStyle={{
                      backgroundColor: "#18181b",
                      borderColor: "#27272a",
                      fontSize: 12,
                    }}
                  />
                  <Legend wrapperStyle={{ fontSize: 11 }} />
                  <Bar
                    dataKey="requests"
                    name={t("requestsLabel")}
                    fill="#38bdf8"
                    radius={[4, 4, 0, 0]}
                  />
                  <Bar
                    dataKey="errors"
                    name={t("errorsLabel")}
                    fill="#fb7185"
                    radius={[4, 4, 0, 0]}
                  />
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>

        <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
          <div className="mb-2 flex items-center gap-2 text-xs font-semibold text-zinc-200">
            <Server className="h-3.5 w-3.5 text-emerald-400" />
            {t("routesChartUpstreamLatency")}
          </div>
          {upstreamChartData.length === 0 ? (
            <div className="flex h-48 items-center justify-center text-xs text-zinc-500">
              {t("routesChartNoData")}
            </div>
          ) : (
            <div className="h-48 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={upstreamChartData} margin={{ top: 8, right: 12, left: -8, bottom: 0 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#27272a" vertical={false} />
                  <XAxis dataKey="upstream" stroke="#a1a1aa" fontSize={10} />
                  <YAxis yAxisId="left" stroke="#71717a" fontSize={10} allowDecimals={false} />
                  <YAxis yAxisId="right" orientation="right" stroke="#fbbf24" fontSize={10} />
                  <ReTooltip
                    contentStyle={{
                      backgroundColor: "#18181b",
                      borderColor: "#27272a",
                      fontSize: 12,
                    }}
                  />
                  <Legend wrapperStyle={{ fontSize: 11 }} />
                  <Bar
                    yAxisId="left"
                    dataKey="requests"
                    name={t("requestsLabel")}
                    fill="#34d399"
                    radius={[4, 4, 0, 0]}
                  />
                  <Bar
                    yAxisId="right"
                    dataKey="avg_latency_ms"
                    name={t("avgLatencyMs")}
                    fill="#fbbf24"
                    radius={[4, 4, 0, 0]}
                  />
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>
      </div>

      {/* Upstreams section */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="text-sm font-semibold text-zinc-200 flex items-center gap-2">
          <Server className="h-4 w-4 text-sky-400" />
          Upstreams ({filteredPools.length})
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <div className="flex gap-1 rounded-lg bg-zinc-950 p-1 text-xs">
            <button
              type="button"
              onClick={() => setPoolHealthFilter("all")}
              className={`rounded px-2.5 py-1 ${
                poolHealthFilter === "all" ? "bg-zinc-800 text-zinc-100" : "text-zinc-400"
              }`}
            >
              {t("poolsFilterAll")}
            </button>
            <button
              type="button"
              onClick={() => setPoolHealthFilter("unhealthy")}
              className={`rounded px-2.5 py-1 ${
                poolHealthFilter === "unhealthy" ? "bg-zinc-800 text-zinc-100" : "text-zinc-400"
              }`}
            >
              {t("poolsFilterUnhealthy")}
            </button>
          </div>
          {fullCfg && (
            <button
              onClick={openNewPool}
              className="inline-flex items-center gap-1.5 rounded-lg bg-zinc-800 px-3 py-1.5 text-xs font-medium hover:bg-zinc-700"
            >
              <Plus className="h-3.5 w-3.5" /> {t("addUpstreamPool")}
            </button>
          )}
        </div>
      </div>

      {filteredPools.length === 0 ? (
        <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-6 text-center text-xs text-zinc-500">
          {t("noMatchingPools")}
        </div>
      ) : (
        <div className="grid gap-4 md:grid-cols-2">
          {filteredPools.map((pool) => (
          <div key={pool.name} className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
            <div className="mb-3 flex items-center justify-between">
              <div className="flex items-center gap-2">
                <Server className="h-4 w-4 text-sky-400" />
                <span className="font-semibold">{pool.name}</span>
                <span className="rounded bg-zinc-800 px-2 py-0.5 font-mono text-[11px] text-zinc-300">
                  {pool.strategy}
                </span>
              </div>
              {fullCfg?.upstreams?.[pool.name] && (
                <div className="flex items-center gap-1.5">
                  <button
                    onClick={() => openEditPool(pool.name)}
                    className="rounded p-1 text-zinc-400 hover:bg-zinc-800 hover:text-zinc-100"
                  >
                    <Pencil className="h-3.5 w-3.5" />
                  </button>
                  {Object.keys(fullCfg.upstreams).length > 1 && (
                    <button
                      onClick={() => deletePool(pool.name)}
                      className="rounded p-1 text-zinc-500 hover:bg-zinc-800 hover:text-rose-400"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  )}
                </div>
              )}
            </div>
            <div className="space-y-2">
              {pool.servers.map((s) => (
                <div
                  key={`${s.addr}-${s.resolved}`}
                  className="flex items-center justify-between rounded-lg border border-zinc-800 bg-zinc-950/60 px-3 py-2 text-xs"
                >
                  <div>
                    <div className="font-mono text-zinc-200">{s.addr}</div>
                    <div className="font-mono text-[10px] text-zinc-500">
                      {t("resolvedLabel", { resolved: s.resolved, weight: s.weight })}
                    </div>
                  </div>
                  <span
                    className={`rounded-full px-2.5 py-0.5 text-[10px] font-semibold ${
                      s.healthy ? "bg-emerald-500/20 text-emerald-300" : "bg-rose-500/20 text-rose-300"
                    }`}
                  >
                    {s.healthy ? t("healthy") : t("unhealthy")}
                  </span>
                </div>
              ))}
            </div>
          </div>
        ))}
        </div>
      )}

      {/* Global Rate Limit quick bar */}
      {rateLimit && (
        <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-sm font-semibold">
              <Shield className="h-4 w-4 text-amber-400" />
              {t("rateLimitSettingsTitle")}
            </div>
            <div className="flex items-center gap-3">
              <label className="flex items-center gap-2 text-xs">
                <span>{t("active")}</span>
                <Switch.Root
                  checked={rateLimit.enabled}
                  onCheckedChange={(v) =>
                    setFullCfg({ ...fullCfg, rate_limit: { ...rateLimit, enabled: v } })
                  }
                  className="relative h-5 w-9 rounded-full bg-zinc-700 data-[state=checked]:bg-emerald-500"
                >
                  <Switch.Thumb className="block h-4 w-4 translate-x-0.5 rounded-full bg-white transition data-[state=checked]:translate-x-4" />
                </Switch.Root>
              </label>
              <button
                disabled={saving}
                onClick={() =>
                  mutateLatestConfig((latest) => ({
                    ...latest,
                    rate_limit: fullCfg.rate_limit,
                  }))
                }
                className="inline-flex items-center gap-1.5 rounded-lg bg-sky-500 px-3 py-1.5 text-xs font-semibold text-zinc-950 hover:bg-sky-400 disabled:opacity-50"
              >
                <Save className="h-3.5 w-3.5" /> {t("applyChangesHotReload")}
              </button>
            </div>
          </div>
          <div className="grid gap-3 sm:grid-cols-4 text-xs">
            <div>
              <label className="mb-1 block text-zinc-400">{t("backendLabel")}</label>
              <select
                value={rateLimit.backend}
                onChange={(e) =>
                  setFullCfg({
                    ...fullCfg,
                    rate_limit: { ...rateLimit, backend: e.target.value },
                  })
                }
                className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-2.5 py-1.5"
              >
                <option value="local">local (pingora-limits)</option>
                <option value="redis">redis</option>
              </select>
            </div>
            <div>
              <label className="mb-1 block text-zinc-400">{t("rpsLabel")}</label>
              <input
                type="number"
                value={rateLimit.default_rps}
                onChange={(e) =>
                  setFullCfg({
                    ...fullCfg,
                    rate_limit: { ...rateLimit, default_rps: Number(e.target.value) || 1 },
                  })
                }
                className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 font-mono"
              />
            </div>
            <div>
              <label className="mb-1 block text-zinc-400">{t("burstLabel")}</label>
              <input
                type="number"
                value={rateLimit.default_burst}
                onChange={(e) =>
                  setFullCfg({
                    ...fullCfg,
                    rate_limit: { ...rateLimit, default_burst: Number(e.target.value) || 1 },
                  })
                }
                className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 font-mono"
              />
            </div>
            <div>
              <label className="mb-1 block text-zinc-400">{t("windowSecsLabel")}</label>
              <input
                type="number"
                value={rateLimit.window_secs}
                onChange={(e) =>
                  setFullCfg({
                    ...fullCfg,
                    rate_limit: { ...rateLimit, window_secs: Number(e.target.value) || 1 },
                  })
                }
                className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 font-mono"
              />
            </div>
          </div>
        </div>
      )}

      {/* Routes Table + CRUD */}
      {fullCfg && (
        <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Route className="h-4 w-4 text-sky-400" />
              <h3 className="text-sm font-semibold">
                {t("configuredRoutes", { count: filteredRoutes.length })}
              </h3>
            </div>
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <div className="relative">
                <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-zinc-500" />
                <input
                  value={routeSearch}
                  onChange={(e) => setRouteSearch(e.target.value)}
                  placeholder={t("routesSearchPlaceholder")}
                  className="w-56 rounded-lg border border-zinc-700 bg-zinc-950 py-1.5 pl-8 pr-2.5 text-xs focus:border-sky-500 focus:outline-none"
                />
              </div>
              <select
                value={routeAttrFilter}
                onChange={(e) => setRouteAttrFilter(e.target.value as any)}
                className="rounded-lg border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-xs"
              >
                <option value="all">{t("routesFilterAll")}</option>
                <option value="waf_off">{t("routesFilterWafOff")}</option>
                <option value="auth">{t("routesFilterAuth")}</option>
                <option value="ip_acl">{t("routesFilterIpAcl")}</option>
              </select>
              {(routeSearch || routeAttrFilter !== "all") && (
                <button
                  type="button"
                  onClick={() => {
                    setRouteSearch("");
                    setRouteAttrFilter("all");
                  }}
                  className="inline-flex items-center gap-1 rounded-lg border border-zinc-700 bg-zinc-800 px-2.5 py-1.5 text-xs hover:bg-zinc-700"
                >
                  <RotateCcw className="h-3 w-3" /> {t("clearFilters")}
                </button>
              )}
              <button
                onClick={openNewRoute}
                className="inline-flex items-center gap-1.5 rounded-lg bg-zinc-800 px-3 py-1.5 text-xs font-medium hover:bg-zinc-700"
              >
                <Plus className="h-3.5 w-3.5" /> {t("addRoute")}
              </button>
            </div>
          </div>
          <div className="overflow-x-auto rounded-lg border border-zinc-800">
            <table className="w-full text-left text-xs">
              <thead className="bg-zinc-950 text-zinc-400">
                <tr>
                  <th className="px-3 py-2">{t("colRouteId")}</th>
                  <th className="px-3 py-2">{t("colHosts")}</th>
                  <th className="px-3 py-2">{t("colPath")}</th>
                  <th className="px-3 py-2">Upstream</th>
                  <th className="px-3 py-2">{t("colOverrides")}</th>
                  <th className="px-3 py-2 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-800/70">
                {filteredRoutes.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="px-3 py-6 text-center text-zinc-500">
                      {t("noMatchingRoutes")}
                    </td>
                  </tr>
                ) : (
                  filteredRoutes.map((r) => {
                    const idx = routes.indexOf(r);
                  const badges: string[] = [];
                  if (r.waf_override !== null && r.waf_override !== undefined) {
                    badges.push(`WAF:${r.waf_override ? "on" : "off"}`);
                  }
                  if (r.compression_override !== null && r.compression_override !== undefined) {
                    badges.push(`Gzip:${r.compression_override ? "on" : "off"}`);
                  }
                  if (r.auth && (r.auth.jwt_secret || r.auth.api_keys?.length)) {
                    badges.push("Auth");
                  }
                  if (r.ip_allow?.length || r.ip_deny?.length) {
                    badges.push("IP-ACL");
                  }
                  return (
                    <tr key={`${r.id}-${idx}`} className="hover:bg-zinc-800/20">
                      <td className="px-3 py-2 font-semibold text-zinc-200">{r.id}</td>
                      <td className="px-3 py-2 font-mono text-zinc-400">{r.hosts?.join(", ") || "*"}</td>
                      <td className="px-3 py-2 font-mono text-sky-400">
                        {r.path_exact || r.path_prefix || r.path_regex || "/"}
                      </td>
                      <td className="px-3 py-2 font-mono text-zinc-300">{r.upstream}</td>
                      <td className="px-3 py-2 text-zinc-400">{badges.join(" · ") || "-"}</td>
                      <td className="px-3 py-2 text-right">
                        <div className="inline-flex items-center gap-1">
                          <button
                            onClick={() => openEditRoute(r, idx)}
                            className="rounded p-1 text-zinc-400 hover:bg-zinc-800 hover:text-zinc-100"
                          >
                            <Pencil className="h-3.5 w-3.5" />
                          </button>
                          <button
                            onClick={() => deleteRoute(idx)}
                            className="rounded p-1 text-zinc-500 hover:bg-zinc-800 hover:text-rose-400"
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Pool Edit Dialog */}
      <Dialog.Root open={poolOpen} onOpenChange={setPoolOpen}>
        <Dialog.Portal>
          <Dialog.Overlay className="fixed inset-0 z-40 bg-black/70" />
          <Dialog.Content className="fixed left-1/2 top-1/2 z-50 w-full max-w-lg -translate-x-1/2 -translate-y-1/2 rounded-xl border border-zinc-800 bg-zinc-900 p-5 shadow-2xl max-h-[85vh] overflow-y-auto">
            <Dialog.Title className="text-base font-semibold">
              {editingPoolKey ? t("editPool") : t("addUpstreamPool")}
            </Dialog.Title>
            <div className="mt-4 space-y-3 text-xs">
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="mb-1 block text-zinc-400">{t("poolNameLabel")}</label>
                  <input
                    value={poolName}
                    onChange={(e) => setPoolName(e.target.value)}
                    className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-1.5 font-mono"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-zinc-400">{t("strategyLabel")}</label>
                  <select
                    value={poolDraft.strategy}
                    onChange={(e) =>
                      setPoolDraft({ ...poolDraft, strategy: e.target.value as any })
                    }
                    className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-1.5"
                  >
                    <option value="round_robin">round_robin</option>
                    <option value="weighted">weighted</option>
                    <option value="ketama">ketama</option>
                    <option value="random">random</option>
                    <option value="least_conn">least_conn</option>
                  </select>
                </div>
              </div>
              <div className="grid grid-cols-2 gap-3 items-center">
                <label className="flex items-center gap-2">
                  <input
                    type="checkbox"
                    checked={poolDraft.health_check.enabled}
                    onChange={(e) =>
                      setPoolDraft({
                        ...poolDraft,
                        health_check: { ...poolDraft.health_check, enabled: e.target.checked },
                      })
                    }
                  />
                  <span>{t("healthCheckEnabled")}</span>
                </label>
                <div>
                  <label className="mb-1 block text-zinc-400">{t("healthCheckPath")}</label>
                  <input
                    value={poolDraft.health_check.path}
                    onChange={(e) =>
                      setPoolDraft({
                        ...poolDraft,
                        health_check: { ...poolDraft.health_check, path: e.target.value },
                      })
                    }
                    className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 font-mono"
                  />
                </div>
              </div>

              <div>
                <div className="mb-1.5 flex items-center justify-between">
                  <span className="text-zinc-400">{t("serversLabel")}</span>
                  <button
                    onClick={() =>
                      setPoolDraft({
                        ...poolDraft,
                        servers: [
                          ...poolDraft.servers,
                          { addr: "127.0.0.1:8001", weight: 1, tls: false, sni: null },
                        ],
                      })
                    }
                    className="rounded bg-zinc-800 px-2 py-1 text-[11px] hover:bg-zinc-700"
                  >
                    + {t("addServer")}
                  </button>
                </div>
                <div className="space-y-2">
                  {poolDraft.servers.map((srv, idx) => (
                    <div key={idx} className="flex items-center gap-2">
                      <input
                        value={srv.addr}
                        onChange={(e) => {
                          const next = [...poolDraft.servers];
                          next[idx] = { ...srv, addr: e.target.value };
                          setPoolDraft({ ...poolDraft, servers: next });
                        }}
                        className="flex-1 rounded-lg border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 font-mono"
                      />
                      <input
                        type="number"
                        min={1}
                        value={srv.weight}
                        onChange={(e) => {
                          const next = [...poolDraft.servers];
                          next[idx] = { ...srv, weight: Math.max(1, Number(e.target.value) || 1) };
                          setPoolDraft({ ...poolDraft, servers: next });
                        }}
                        className="w-16 rounded-lg border border-zinc-700 bg-zinc-950 px-2 py-1.5 font-mono"
                      />
                      <label className="flex items-center gap-1">
                        <input
                          type="checkbox"
                          checked={srv.tls}
                          onChange={(e) => {
                            const next = [...poolDraft.servers];
                            next[idx] = { ...srv, tls: e.target.checked };
                            setPoolDraft({ ...poolDraft, servers: next });
                          }}
                        />
                        TLS
                      </label>
                      {poolDraft.servers.length > 1 && (
                        <button
                          onClick={() =>
                            setPoolDraft({
                              ...poolDraft,
                              servers: poolDraft.servers.filter((_, i) => i !== idx),
                            })
                          }
                          className="text-zinc-500 hover:text-rose-400"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      )}
                    </div>
                  ))}
                </div>
              </div>
            </div>
            <div className="mt-5 flex justify-end gap-2">
              <Dialog.Close asChild>
                <button className="rounded-lg px-3 py-1.5 text-xs text-zinc-400 hover:bg-zinc-800">
                  {t("cancel")}
                </button>
              </Dialog.Close>
              <button
                disabled={saving}
                onClick={savePoolDialog}
                className="rounded-lg bg-sky-500 px-4 py-1.5 text-xs font-semibold text-zinc-950 hover:bg-sky-400"
              >
                {t("save")}
              </button>
            </div>
          </Dialog.Content>
        </Dialog.Portal>
      </Dialog.Root>

      {/* Route Edit Dialog */}
      <Dialog.Root open={routeOpen} onOpenChange={setRouteOpen}>
        <Dialog.Portal>
          <Dialog.Overlay className="fixed inset-0 z-40 bg-black/70" />
          <Dialog.Content className="fixed left-1/2 top-1/2 z-50 w-full max-w-xl -translate-x-1/2 -translate-y-1/2 rounded-xl border border-zinc-800 bg-zinc-900 p-5 shadow-2xl max-h-[85vh] overflow-y-auto">
            <Dialog.Title className="text-base font-semibold">
              {editingRouteIdx !== null ? t("editRoute") : t("addRoute")}
            </Dialog.Title>
            <div className="mt-4 space-y-3 text-xs">
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="mb-1 block text-zinc-400">{t("routeIdLabel")}</label>
                  <input
                    value={routeDraft.id}
                    onChange={(e) => setRouteDraft({ ...routeDraft, id: e.target.value })}
                    className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-1.5 font-mono"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-zinc-400">{t("upstreamPoolLabel")}</label>
                  <select
                    value={routeDraft.upstream}
                    onChange={(e) => setRouteDraft({ ...routeDraft, upstream: e.target.value })}
                    className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-1.5 font-mono"
                  >
                    {Object.keys(fullCfg?.upstreams ?? {}).map((k) => (
                      <option key={k} value={k}>
                        {k}
                      </option>
                    ))}
                  </select>
                </div>
              </div>

              <div>
                <label className="mb-1 block text-zinc-400">{t("hostsPlaceholder")}</label>
                <input
                  value={hostsText}
                  onChange={(e) => setHostsText(e.target.value)}
                  className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-1.5 font-mono"
                />
              </div>

              <div className="grid grid-cols-3 gap-3">
                <div>
                  <label className="mb-1 block text-zinc-400">{t("matchTypeLabel")}</label>
                  <select
                    value={matchType}
                    onChange={(e) => setMatchType(e.target.value as PathMatchType)}
                    className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-2.5 py-1.5"
                  >
                    <option value="prefix">path_prefix</option>
                    <option value="exact">path_exact</option>
                    <option value="regex">path_regex</option>
                  </select>
                </div>
                <div className="col-span-2">
                  <label className="mb-1 block text-zinc-400">{t("matchValueLabel")}</label>
                  <input
                    value={matchVal}
                    onChange={(e) => setMatchVal(e.target.value)}
                    className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-1.5 font-mono"
                  />
                </div>
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="mb-1 block text-zinc-400">{t("stripPrefixLabel")}</label>
                  <input
                    value={routeDraft.strip_prefix ?? ""}
                    onChange={(e) =>
                      setRouteDraft({ ...routeDraft, strip_prefix: e.target.value || null })
                    }
                    className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-1.5 font-mono"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-zinc-400">{t("rewriteLabel")}</label>
                  <input
                    value={routeDraft.rewrite ?? ""}
                    onChange={(e) =>
                      setRouteDraft({ ...routeDraft, rewrite: e.target.value || null })
                    }
                    className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-1.5 font-mono"
                  />
                </div>
              </div>

              <div>
                <label className="mb-1 block text-zinc-400">{t("spaFallbackLabel")}</label>
                <input
                  value={routeDraft.spa_fallback ?? ""}
                  onChange={(e) =>
                    setRouteDraft({ ...routeDraft, spa_fallback: e.target.value || null })
                  }
                  placeholder="index.html"
                  className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-1.5 font-mono"
                />
              </div>
              <div>
                <label className="mb-1 block text-zinc-400">{t("staticRootLabel")}</label>
                <input
                  value={routeDraft.static_root ?? ""}
                  onChange={(e) =>
                    setRouteDraft({ ...routeDraft, static_root: e.target.value || null })
                  }
                  placeholder="/var/www/assets"
                  className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-1.5 font-mono"
                />
                <p className="mt-1 text-[11px] text-zinc-500">{t("staticRootHint")}</p>
              </div>

              <div className="grid grid-cols-3 gap-3">
                {renderTriState(t("wafOverrideLabel"), routeDraft.waf_override, (v) =>
                  setRouteDraft({ ...routeDraft, waf_override: v })
                )}
                {renderTriState(t("botOverrideLabel"), routeDraft.bot_override, (v) =>
                  setRouteDraft({ ...routeDraft, bot_override: v })
                )}
                {renderTriState(t("compOverrideLabel"), routeDraft.compression_override, (v) =>
                  setRouteDraft({ ...routeDraft, compression_override: v })
                )}
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="mb-1 block text-zinc-400">{t("ipAllowLabel")}</label>
                  <input
                    value={ipAllowText}
                    onChange={(e) => setIpAllowText(e.target.value)}
                    placeholder="10.0.0.0/8, 192.168.1.50/32"
                    className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 font-mono"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-zinc-400">{t("ipDenyLabel")}</label>
                  <input
                    value={ipDenyText}
                    onChange={(e) => setIpDenyText(e.target.value)}
                    placeholder="203.0.113.0/24"
                    className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 font-mono"
                  />
                </div>
              </div>

              <label className="flex items-center gap-2 text-zinc-300">
                <input
                  type="checkbox"
                  checked={forceHttps}
                  onChange={(e) => setForceHttps(e.target.checked)}
                  className="accent-sky-500"
                />
                {t("forceHttpsLabel")}
              </label>

              <div className="rounded-lg border border-zinc-800 bg-zinc-950/60 p-3 space-y-2">
                <div className="font-semibold text-zinc-300">{t("routeAuthTitle")}</div>
                <input
                  type="password"
                  autoComplete="off"
                  value={jwtSecret}
                  onChange={(e) => setJwtSecret(e.target.value)}
                  placeholder={t("jwtSecretLabel")}
                  className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 font-mono"
                />
                <input
                  value={apiKeyHashesText}
                  onChange={(e) => setApiKeyHashesText(e.target.value)}
                  placeholder={t("apiKeyHashesLabel")}
                  className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 font-mono"
                />
                <div className="pt-1">
                  <div className="mb-1.5 flex items-center justify-between">
                    <span className="text-[11px] text-zinc-400">{t("basicUsersTitle")}</span>
                    <button
                      onClick={() =>
                        setBasicUsers([...basicUsers, { username: "", passwordHash: "" }])
                      }
                      className="inline-flex items-center gap-1 rounded bg-zinc-800 px-2 py-0.5 text-[11px] hover:bg-zinc-700"
                    >
                      <Plus className="h-3 w-3" /> {t("addBasicUser")}
                    </button>
                  </div>
                  {basicUsers.map((u, idx) => (
                    <div key={idx} className="mb-1.5 flex items-center gap-1.5">
                      <input
                        value={u.username}
                        onChange={(e) => {
                          const next = [...basicUsers];
                          next[idx] = { ...u, username: e.target.value };
                          setBasicUsers(next);
                        }}
                        placeholder={t("usernameLabel")}
                        className="w-32 rounded border border-zinc-700 bg-zinc-950 px-2 py-1 font-mono"
                      />
                      <input
                        value={u.passwordHash}
                        onChange={(e) => {
                          const next = [...basicUsers];
                          next[idx] = { ...u, passwordHash: e.target.value };
                          setBasicUsers(next);
                        }}
                        placeholder="$argon2id$..."
                        className="flex-1 rounded border border-zinc-700 bg-zinc-950 px-2 py-1 font-mono"
                      />
                      <button
                        onClick={() => setBasicUsers(basicUsers.filter((_, i) => i !== idx))}
                        className="text-zinc-500 hover:text-rose-400"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  ))}
                </div>
              </div>
            </div>

            <div className="mt-5 flex justify-end gap-2">
              <Dialog.Close asChild>
                <button className="rounded-lg px-3 py-1.5 text-xs text-zinc-400 hover:bg-zinc-800">
                  {t("cancel")}
                </button>
              </Dialog.Close>
              <button
                disabled={saving}
                onClick={saveRouteDialog}
                className="rounded-lg bg-sky-500 px-4 py-1.5 text-xs font-semibold text-zinc-950 hover:bg-sky-400"
              >
                {t("save")}
              </button>
            </div>
          </Dialog.Content>
        </Dialog.Portal>
      </Dialog.Root>
    </div>
  );
};
