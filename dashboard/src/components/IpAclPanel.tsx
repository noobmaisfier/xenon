import React, { useEffect, useMemo, useState } from "react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip as ReTooltip,
  XAxis,
  YAxis,
} from "recharts";
import {
  BarChart3,
  CheckCircle2,
  FlaskConical,
  PieChart as PieIcon,
  Plus,
  RotateCcw,
  Save,
  Search,
  Server,
  ShieldBan,
  ShieldCheck,
  X,
} from "lucide-react";
import { api } from "../api";
import { useI18n } from "../i18n";
import type {
  IpAclCheckResponse,
  IpAclEventRecord,
  IpAclStatusResponse,
  RouteIpAclEntry,
} from "../types";
import {
  DEFAULT_TIME_FILTER,
  TimeRangeFilter,
  computeTimeBounds,
  formatEventDateTime,
  formatEventTime,
  matchesTimeBounds,
  type TimeFilterState,
} from "./TimeRangeFilter";

function normalizeClientCidrInput(raw: string): string | null {
  const s = raw.trim();
  if (!s) return null;
  if (s.includes("/")) {
    const [addr, maskStr] = s.split("/");
    const mask = Number(maskStr);
    if (!addr || !Number.isInteger(mask) || mask < 0 || mask > 128) return null;
    return s;
  }
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(s)) return `${s}/32`;
  if (s.includes(":")) return `${s}/128`;
  return null;
}

const CidrChipList: React.FC<{
  items: string[];
  onChange: (next: string[]) => void;
  tone: "allow" | "deny" | "trusted";
  placeholder: string;
  addLabel: string;
  compact?: boolean;
}> = ({ items, onChange, tone, placeholder, addLabel, compact = false }) => {
  const [input, setInput] = useState("");
  const [err, setErr] = useState(false);

  const chipClass =
    tone === "allow"
      ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-300"
      : tone === "deny"
      ? "border-rose-500/40 bg-rose-500/15 text-rose-300"
      : "border-sky-500/40 bg-sky-500/15 text-sky-300";

  const addCidr = () => {
    const normalized = normalizeClientCidrInput(input);
    if (!normalized) {
      setErr(true);
      return;
    }
    setErr(false);
    if (!items.includes(normalized)) {
      onChange([...items, normalized]);
    }
    setInput("");
  };

  return (
    <div className="space-y-2">
      <div className="flex flex-wrap gap-1.5">
        {items.map((cidr) => (
          <span
            key={cidr}
            className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 font-mono text-[11px] ${chipClass}`}
          >
            {cidr}
            <button
              type="button"
              onClick={() => onChange(items.filter((c) => c !== cidr))}
              className="opacity-75 hover:opacity-100"
            >
              <X className="h-3 w-3" />
            </button>
          </span>
        ))}
      </div>
      <div className="flex gap-1.5">
        <input
          value={input}
          onChange={(e) => {
            setErr(false);
            setInput(e.target.value);
          }}
          onKeyDown={(e) => {
            if (e.key === "Enter") {
              e.preventDefault();
              addCidr();
            }
          }}
          placeholder={placeholder}
          className={`flex-1 rounded-lg border bg-zinc-950 px-2.5 font-mono focus:outline-none ${
            compact ? "py-1 text-[11px]" : "py-1.5 text-xs"
          } ${err ? "border-rose-500" : "border-zinc-700 focus:border-sky-500"}`}
        />
        <button
          type="button"
          onClick={addCidr}
          className={`inline-flex items-center gap-1 rounded-lg bg-zinc-800 font-medium hover:bg-zinc-700 ${
            compact ? "px-2 py-1 text-[11px]" : "px-2.5 py-1.5 text-xs"
          }`}
        >
          <Plus className="h-3 w-3" /> {addLabel}
        </button>
      </div>
    </div>
  );
};

export const IpAclPanel: React.FC<{
  notify: (msg: string, err?: boolean) => void;
  paused?: boolean;
}> = ({ notify, paused = false }) => {
  const { t } = useI18n();
  const [status, setStatus] = useState<IpAclStatusResponse | null>(null);
  const [events, setEvents] = useState<IpAclEventRecord[]>([]);
  const [ipAllow, setIpAllow] = useState<string[]>([]);
  const [ipDeny, setIpDeny] = useState<string[]>([]);
  const [trustedProxies, setTrustedProxies] = useState<string[]>([]);
  const [routeAcls, setRouteAcls] = useState<RouteIpAclEntry[]>([]);
  const [saving, setSaving] = useState(false);

  // Simulator
  const [testIp, setTestIp] = useState("203.0.113.42");
  const [testRouteId, setTestRouteId] = useState("");
  const [testResult, setTestResult] = useState<IpAclCheckResponse | null>(null);
  const [testing, setTesting] = useState(false);

  // Route & Events filters
  const [routeSearch, setRouteSearch] = useState("");
  const [eventSearch, setEventSearch] = useState("");
  const [scopeFilter, setScopeFilter] = useState<"all" | "global" | "route">("all");
  const [timeFilter, setTimeFilter] = useState<TimeFilterState>(DEFAULT_TIME_FILTER);
  const [loadError, setLoadError] = useState<string | null>(null);

  const loadConfigAndStatus = async (syncDrafts = false) => {
    try {
      const st = await api.ipAclStatus();
      setStatus(st);
      setLoadError(null);
      if (syncDrafts) {
        setIpAllow(st.ip_allow);
        setIpDeny(st.ip_deny);
        setTrustedProxies(st.trusted_proxies);
        setRouteAcls(st.routes);
      }
    } catch (e: any) {
      if (syncDrafts) {
        setLoadError(e?.message || "Failed to load IP ACL status");
        notify(e.message, true);
      }
    }
  };

  const fetchEvents = () => {
    const bounds = computeTimeBounds(timeFilter);
    api.ipAclEvents(300, bounds.since, bounds.until).then(setEvents).catch(() => {});
  };

  useEffect(() => {
    loadConfigAndStatus(true);
  }, []);

  useEffect(() => {
    fetchEvents();
    if (paused) return;
    const id = setInterval(() => {
      if (document.hidden) return;
      loadConfigAndStatus(false);
      fetchEvents();
    }, 4000);
    return () => clearInterval(id);
  }, [paused, timeFilter]);

  const filteredRoutes = useMemo(() => {
    const q = routeSearch.trim().toLowerCase();
    return routeAcls.filter((r) => {
      if (!q) return true;
      const hay = `${r.id} ${r.hosts.join(" ")} ${r.path} ${r.ip_allow.join(" ")} ${r.ip_deny.join(" ")}`.toLowerCase();
      return hay.includes(q);
    });
  }, [routeAcls, routeSearch]);

  const hasEventFilters =
    scopeFilter !== "all" || eventSearch.trim() !== "" || timeFilter.preset !== "all";

  const filteredEvents = useMemo(() => {
    const q = eventSearch.trim().toLowerCase();
    const bounds = computeTimeBounds(timeFilter);
    return events.filter((ev) => {
      if (!matchesTimeBounds(ev.timestamp, bounds)) return false;
      if (scopeFilter !== "all" && ev.scope !== scopeFilter) return false;
      if (q) {
        const hay = `${ev.client_ip} ${ev.uri} ${ev.route_id ?? ""} ${ev.matched_cidr ?? ""} ${ev.reason}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [events, scopeFilter, eventSearch, timeFilter]);

  const scopeChartData = useMemo(
    () => [
      {
        name: t("ipAclGlobalLabel"),
        value: status?.summary.global_blocked ?? 0,
        color: "#fb7185",
      },
      {
        name: t("ipAclRouteLabel"),
        value: status?.summary.route_blocked ?? 0,
        color: "#fbbf24",
      },
    ],
    [status?.summary, t]
  );

  if (!status) {
    if (loadError) {
      return (
        <div className="flex items-center justify-between gap-3 rounded-xl border border-rose-500/40 bg-rose-500/10 p-4 text-sm text-rose-200">
          <span>{loadError}</span>
          <button
            onClick={() => {
              setLoadError(null);
              loadConfigAndStatus(true);
            }}
            className="rounded-lg border border-rose-400/50 bg-rose-500/20 px-3 py-1 text-xs font-medium text-rose-100 hover:bg-rose-500/30"
          >
            Retry
          </button>
        </div>
      );
    }
    return <div className="text-sm text-zinc-400">{t("loading")}</div>;
  }

  const saveAll = async () => {
    setSaving(true);
    try {
      const res = await api.updateIpAclConfig({
        ip_allow: ipAllow,
        ip_deny: ipDeny,
        trusted_proxies: trustedProxies,
        routes: routeAcls.map((r) => ({
          id: r.id,
          ip_allow: r.ip_allow,
          ip_deny: r.ip_deny,
        })),
      });
      notify(t("ipAclSaved", { gen: res.generation }));
      await loadConfigAndStatus(true);
    } catch (e: any) {
      notify(e.message, true);
    } finally {
      setSaving(false);
    }
  };

  const runCheck = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!testIp.trim()) return;
    setTesting(true);
    try {
      const res = await api.checkIpAcl(testIp.trim(), testRouteId || undefined);
      setTestResult(res);
    } catch (err: any) {
      notify(err.message, true);
    } finally {
      setTesting(false);
    }
  };

  const quickResolveEvent = async (ev: IpAclEventRecord) => {
    const action = ev.reason === "not_in_allowlist" ? "allow_global" : "unblock_global";
    try {
      const res = await api.ipAclAction(ev.client_ip, action);
      notify(t("ipAclActionDone", { cidr: res.cidr, gen: res.generation }));
      await loadConfigAndStatus(true);
    } catch (err: any) {
      notify(err.message, true);
    }
  };

  const totalRulesCount =
    ipAllow.length +
    ipDeny.length +
    trustedProxies.length +
    routeAcls.reduce((acc, r) => acc + r.ip_allow.length + r.ip_deny.length, 0);

  return (
    <div className="space-y-6">
      {/* Header & Apply */}
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-zinc-800 bg-zinc-900/70 p-4">
        <div className="flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-rose-500/15 text-rose-400">
            <ShieldBan className="h-5 w-5" />
          </div>
          <div>
            <h2 className="text-base font-semibold">{t("ipAclTitle")}</h2>
            <p className="text-xs text-zinc-400">{t("ipAclSubtitle")}</p>
          </div>
        </div>
        <button
          disabled={saving}
          onClick={saveAll}
          className="inline-flex items-center gap-1.5 rounded-lg bg-sky-500 px-4 py-1.5 text-xs font-semibold text-zinc-950 hover:bg-sky-400 disabled:opacity-50"
        >
          <Save className="h-3.5 w-3.5" />
          {saving ? t("applying") : t("applyHotReload")}
        </button>
      </div>

      {/* KPIs */}
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
          <div className="text-xs text-zinc-400">{t("ipAclKpiTotalBlocked")}</div>
          <div className="mt-1 text-2xl font-bold text-rose-400">{status.summary.total_blocked}</div>
        </div>
        <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
          <div className="text-xs text-zinc-400">{t("ipAclKpiGlobalBlocked")}</div>
          <div className="mt-1 text-2xl font-bold">{status.summary.global_blocked}</div>
        </div>
        <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
          <div className="text-xs text-zinc-400">{t("ipAclKpiRouteBlocked")}</div>
          <div className="mt-1 text-2xl font-bold text-amber-400">{status.summary.route_blocked}</div>
        </div>
        <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
          <div className="text-xs text-zinc-400">{t("ipAclKpiActiveRules")}</div>
          <div className="mt-1 text-2xl font-bold text-sky-400">{totalRulesCount}</div>
        </div>
      </div>

      {/* Charts */}
      <div className="grid gap-4 lg:grid-cols-2">
        <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
          <div className="mb-2 flex items-center gap-2 text-xs font-semibold text-zinc-200">
            <BarChart3 className="h-3.5 w-3.5 text-rose-400" />
            {t("ipAclChartTopIps")}
          </div>
          {status.summary.top_ips.length === 0 ? (
            <div className="flex h-44 items-center justify-center text-xs text-zinc-500">
              {t("ipAclNoBlocksYet")}
            </div>
          ) : (
            <div className="h-44 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart
                  data={status.summary.top_ips}
                  layout="vertical"
                  margin={{ top: 4, right: 12, left: 4, bottom: 0 }}
                >
                  <CartesianGrid strokeDasharray="3 3" stroke="#27272a" horizontal={false} />
                  <XAxis type="number" stroke="#71717a" fontSize={10} allowDecimals={false} />
                  <YAxis type="category" dataKey="ip" stroke="#a1a1aa" fontSize={10} width={110} />
                  <ReTooltip
                    contentStyle={{
                      backgroundColor: "#18181b",
                      borderColor: "#27272a",
                      fontSize: 12,
                    }}
                  />
                  <Bar dataKey="count" fill="#fb7185" radius={[0, 4, 4, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>

        <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
          <div className="mb-2 flex items-center gap-2 text-xs font-semibold text-zinc-200">
            <PieIcon className="h-3.5 w-3.5 text-sky-400" />
            {t("ipAclChartByScope")}
          </div>
          {status.summary.total_blocked === 0 ? (
            <div className="flex h-44 items-center justify-center text-xs text-zinc-500">
              {t("ipAclNoBlocksYet")}
            </div>
          ) : (
            <div className="flex h-44 items-center gap-4">
              <div className="h-40 w-40 shrink-0">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={scopeChartData.filter((d) => d.value > 0)}
                      dataKey="value"
                      nameKey="name"
                      innerRadius={36}
                      outerRadius={60}
                      paddingAngle={2}
                    >
                      {scopeChartData
                        .filter((d) => d.value > 0)
                        .map((d) => (
                          <Cell key={d.name} fill={d.color} />
                        ))}
                    </Pie>
                    <ReTooltip
                      contentStyle={{
                        backgroundColor: "#18181b",
                        borderColor: "#27272a",
                        fontSize: 12,
                      }}
                    />
                  </PieChart>
                </ResponsiveContainer>
              </div>
              <div className="flex-1 space-y-2 text-xs">
                {scopeChartData.map((d) => (
                  <div key={d.name} className="flex items-center justify-between">
                    <span className="inline-flex items-center gap-1.5 text-zinc-300">
                      <span className="h-2.5 w-2.5 rounded-full" style={{ backgroundColor: d.color }} />
                      {d.name}
                    </span>
                    <span className="font-mono font-semibold text-zinc-100">{d.value}</span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Live IP Simulator */}
      <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4 space-y-3">
        <div className="flex items-center gap-2 text-sm font-semibold">
          <FlaskConical className="h-4 w-4 text-sky-400" />
          {t("ipAclSimulatorTitle")}
        </div>
        <form onSubmit={runCheck} className="flex flex-wrap items-center gap-2 text-xs">
          <input
            value={testIp}
            onChange={(e) => setTestIp(e.target.value)}
            placeholder="203.0.113.42"
            className="w-56 rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-1.5 font-mono focus:border-sky-500 focus:outline-none"
          />
          <select
            value={testRouteId}
            onChange={(e) => setTestRouteId(e.target.value)}
            className="rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-1.5"
          >
            <option value="">{t("ipAclSimGlobalOnly")}</option>
            {routeAcls.map((r) => (
              <option key={r.id} value={r.id}>
                {r.id} ({r.path})
              </option>
            ))}
          </select>
          <button
            type="submit"
            disabled={testing}
            className="rounded-lg bg-zinc-800 px-3.5 py-1.5 font-semibold hover:bg-zinc-700 disabled:opacity-50"
          >
            {t("ipAclTestBtn")}
          </button>
        </form>
        {testResult && (
          <div className="flex flex-wrap items-center gap-3 rounded-lg border border-zinc-800 bg-zinc-950/70 p-3 text-xs">
            <span
              className={`inline-flex items-center gap-1 rounded-full px-2.5 py-0.5 font-semibold ${
                testResult.allowed
                  ? "bg-emerald-500/20 text-emerald-300"
                  : "bg-rose-500/20 text-rose-300"
              }`}
            >
              {testResult.allowed ? (
                <CheckCircle2 className="h-3.5 w-3.5" />
              ) : (
                <ShieldBan className="h-3.5 w-3.5" />
              )}
              {testResult.allowed ? t("ipAclSimAllowed") : t("ipAclSimBlocked")}
            </span>
            <span className="font-mono text-zinc-300">
              Global: <strong>{testResult.global.reason}</strong>
              {testResult.global.matched_cidr ? ` (${testResult.global.matched_cidr})` : ""}
            </span>
            {testResult.route && (
              <span className="font-mono text-zinc-300">
                · Route ({testResult.route.route_id}): <strong>{testResult.route.reason}</strong>
                {testResult.route.matched_cidr ? ` (${testResult.route.matched_cidr})` : ""}
              </span>
            )}
            {testResult.is_trusted_proxy && (
              <span className="rounded bg-sky-500/15 px-2 py-0.5 font-mono text-[11px] text-sky-300">
                Trusted Proxy
              </span>
            )}
          </div>
        )}
      </div>

      {/* Global IP Rules & Trusted Proxies */}
      <div className="grid gap-4 lg:grid-cols-3">
        <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4 space-y-2">
          <div className="flex items-center gap-2 text-xs font-semibold text-emerald-400">
            <ShieldCheck className="h-4 w-4" />
            {t("ipAclGlobalAllowTitle")} ({ipAllow.length})
          </div>
          <p className="text-[11px] text-zinc-400">{t("ipAclAllowEmptyHint")}</p>
          <CidrChipList
            items={ipAllow}
            onChange={setIpAllow}
            tone="allow"
            placeholder="10.0.0.0/8"
            addLabel={t("ipAclAddBtn")}
          />
        </div>

        <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4 space-y-2">
          <div className="flex items-center gap-2 text-xs font-semibold text-rose-400">
            <ShieldBan className="h-4 w-4" />
            {t("ipAclGlobalDenyTitle")} ({ipDeny.length})
          </div>
          <p className="text-[11px] text-zinc-400">{t("ipAclDenyHint")}</p>
          <CidrChipList
            items={ipDeny}
            onChange={setIpDeny}
            tone="deny"
            placeholder="203.0.113.0/24"
            addLabel={t("ipAclAddBtn")}
          />
        </div>

        <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4 space-y-2">
          <div className="flex items-center gap-2 text-xs font-semibold text-sky-400">
            <Server className="h-4 w-4" />
            {t("ipAclTrustedProxiesTitle")} ({trustedProxies.length})
          </div>
          <p className="text-[11px] text-zinc-400">{t("ipAclTrustedProxiesHint")}</p>
          <CidrChipList
            items={trustedProxies}
            onChange={setTrustedProxies}
            tone="trusted"
            placeholder="172.16.0.0/12"
            addLabel={t("ipAclAddBtn")}
          />
        </div>
      </div>

      {/* Per-Route IP ACL */}
      <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-sm font-semibold">
            {t("ipAclPerRouteTitle")} ({filteredRoutes.length})
          </h3>
          <div className="relative">
            <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-zinc-500" />
            <input
              value={routeSearch}
              onChange={(e) => setRouteSearch(e.target.value)}
              placeholder={t("routesSearchPlaceholder")}
              className="w-60 rounded-lg border border-zinc-700 bg-zinc-950 py-1.5 pl-8 pr-2.5 text-xs focus:border-sky-500 focus:outline-none"
            />
          </div>
        </div>
        <div className="space-y-3">
          {filteredRoutes.map((r) => (
            <div
              key={r.id}
              className="rounded-lg border border-zinc-800 bg-zinc-950/60 p-3 space-y-2"
            >
              <div className="flex flex-wrap items-center gap-2 text-xs">
                <strong className="text-zinc-100">{r.id}</strong>
                <span className="font-mono text-sky-400">{r.path}</span>
                <span className="font-mono text-[11px] text-zinc-500">
                  ({r.hosts.join(", ") || "*"})
                </span>
              </div>
              <div className="grid gap-3 md:grid-cols-2">
                <div>
                  <div className="mb-1 text-[11px] text-emerald-400">{t("ipAllowLabel")}</div>
                  <CidrChipList
                    items={r.ip_allow}
                    onChange={(next) =>
                      setRouteAcls((prev) =>
                        prev.map((item) => (item.id === r.id ? { ...item, ip_allow: next } : item))
                      )
                    }
                    tone="allow"
                    placeholder="10.8.0.0/24"
                    addLabel={t("ipAclAddBtn")}
                    compact
                  />
                </div>
                <div>
                  <div className="mb-1 text-[11px] text-rose-400">{t("ipDenyLabel")}</div>
                  <CidrChipList
                    items={r.ip_deny}
                    onChange={(next) =>
                      setRouteAcls((prev) =>
                        prev.map((item) => (item.id === r.id ? { ...item, ip_deny: next } : item))
                      )
                    }
                    tone="deny"
                    placeholder="198.51.100.0/24"
                    addLabel={t("ipAclAddBtn")}
                    compact
                  />
                </div>
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Recent IP ACL Blocks */}
      <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-sm font-semibold">
            {t("ipAclRecentBlocks", { count: filteredEvents.length })}
          </h3>
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <div className="relative">
              <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-zinc-500" />
              <input
                value={eventSearch}
                onChange={(e) => setEventSearch(e.target.value)}
                placeholder={t("ipAclEventsSearchPlaceholder")}
                className="w-52 rounded-lg border border-zinc-700 bg-zinc-950 py-1.5 pl-8 pr-2.5 text-xs focus:border-sky-500 focus:outline-none"
              />
            </div>
            <select
              value={scopeFilter}
              onChange={(e) => setScopeFilter(e.target.value as any)}
              className="rounded-lg border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-xs"
            >
              <option value="all">{t("filterAll")}</option>
              <option value="global">{t("ipAclGlobalLabel")}</option>
              <option value="route">{t("ipAclRouteLabel")}</option>
            </select>
            <TimeRangeFilter value={timeFilter} onChange={setTimeFilter} />
            {hasEventFilters && (
              <button
                type="button"
                onClick={() => {
                  setEventSearch("");
                  setScopeFilter("all");
                  setTimeFilter(DEFAULT_TIME_FILTER);
                }}
                className="inline-flex items-center gap-1 rounded-lg border border-zinc-700 bg-zinc-800 px-2.5 py-1.5 text-xs hover:bg-zinc-700"
              >
                <RotateCcw className="h-3 w-3" /> {t("clearFilters")}
              </button>
            )}
          </div>
        </div>

        <div className="max-h-80 overflow-auto rounded-lg border border-zinc-800">
          <table className="w-full text-left text-xs">
            <thead className="sticky top-0 bg-zinc-950 text-zinc-400">
              <tr>
                <th className="px-3 py-2">{t("colTime")}</th>
                <th className="px-3 py-2">{t("ipAclColScope")}</th>
                <th className="px-3 py-2">{t("colIp")}</th>
                <th className="px-3 py-2">{t("colRequest")}</th>
                <th className="px-3 py-2">{t("ipAclColReason")}</th>
                <th className="px-3 py-2 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-zinc-800/70">
              {filteredEvents.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-3 py-6 text-center text-zinc-500">
                    {events.length === 0 ? t("ipAclNoBlocksYet") : t("noMatchingEvents")}
                  </td>
                </tr>
              ) : (
                filteredEvents.map((ev, idx) => (
                  <tr key={`${ev.request_id}-${idx}`} className="hover:bg-zinc-800/30">
                    <td
                      className="px-3 py-2 font-mono text-[11px] text-zinc-400 whitespace-nowrap"
                      title={formatEventDateTime(ev.timestamp)}
                    >
                      {formatEventTime(ev.timestamp)}
                    </td>
                    <td className="px-3 py-2">
                      <span
                        className={`rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase ${
                          ev.scope === "global"
                            ? "bg-rose-500/20 text-rose-300"
                            : "bg-amber-500/20 text-amber-300"
                        }`}
                      >
                        {ev.scope}
                        {ev.route_id ? `:${ev.route_id}` : ""}
                      </span>
                    </td>
                    <td className="px-3 py-2 font-mono text-zinc-200">{ev.client_ip}</td>
                    <td className="px-3 py-2 font-mono text-zinc-300 max-w-xs truncate">
                      {ev.method} {ev.uri}
                    </td>
                    <td className="px-3 py-2 font-mono text-zinc-400">
                      {ev.reason}
                      {ev.matched_cidr ? ` (${ev.matched_cidr})` : ""}
                    </td>
                    <td className="px-3 py-2 text-right">
                      {ev.scope === "global" && (
                        <button
                          type="button"
                          onClick={() => quickResolveEvent(ev)}
                          className="rounded border border-emerald-500/40 bg-emerald-500/10 px-2 py-0.5 text-[11px] text-emerald-300 hover:bg-emerald-500/20"
                        >
                          {ev.reason === "not_in_allowlist"
                            ? t("ipAclAllowIpBtn")
                            : t("ipAclUnblockIpBtn")}
                        </button>
                      )}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
