import React, { Suspense, lazy, useEffect, useMemo, useState } from "react";
import * as Tabs from "@radix-ui/react-tabs";
import * as Toast from "@radix-ui/react-toast";
import * as Tooltip from "@radix-ui/react-tooltip";
import {
  Shield,
  Database,
  Bot,
  Server,
  Settings,
  LayoutDashboard,
  LogOut,
  Sun,
  Moon,
  Activity,
  Globe,
  Languages,
  Pause,
  Play,
  Search,
  RotateCcw,
  ShieldBan,
  History,
} from "lucide-react";
import {
  AreaChart,
  Area,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip as ReTooltip,
  ResponsiveContainer,
} from "recharts";
import { api, setUnauthorizedHandler } from "./api";
import { useI18n } from "./i18n";
import type { OverviewResponse } from "./types";
import { XenonLogo } from "./components/XenonLogo";

const WafPanel = lazy(() =>
  import("./components/WafPanel").then((m) => ({ default: m.WafPanel }))
);
const CachePanel = lazy(() =>
  import("./components/CachePanel").then((m) => ({ default: m.CachePanel }))
);
const BotPanel = lazy(() =>
  import("./components/BotPanel").then((m) => ({ default: m.BotPanel }))
);
const UpstreamsPanel = lazy(() =>
  import("./components/UpstreamsPanel").then((m) => ({ default: m.UpstreamsPanel }))
);
const GeoIpPanel = lazy(() =>
  import("./components/GeoIpPanel").then((m) => ({ default: m.GeoIpPanel }))
);
const IpAclPanel = lazy(() =>
  import("./components/IpAclPanel").then((m) => ({ default: m.IpAclPanel }))
);
const StoragePanel = lazy(() =>
  import("./components/StoragePanel").then((m) => ({ default: m.StoragePanel }))
);
const ConfigPanel = lazy(() =>
  import("./components/ConfigPanel").then((m) => ({ default: m.ConfigPanel }))
);
import {
  TimeRangeFilter,
  DEFAULT_TIME_FILTER,
  computeTimeBounds,
  matchesTimeBounds,
  formatEventTime,
  formatEventDateTime,
  type TimeFilterState,
} from "./components/TimeRangeFilter";

export default function App() {
  const { lang, toggleLang, t } = useI18n();
  const [authed, setAuthed] = useState<boolean | null>(null);
  const [username, setUsername] = useState("admin");
  const [password, setPassword] = useState("");
  const [loginErr, setLoginErr] = useState("");
  const [dark, setDark] = useState<boolean>(() => {
    try {
      return localStorage.getItem("xenon_theme") !== "light";
    } catch {
      return true;
    }
  });
  const [overview, setOverview] = useState<OverviewResponse | null>(null);
  const [connError, setConnError] = useState<string | null>(null);
  const [chartWindow, setChartWindow] = useState<"live" | "15m" | "1h" | "24h" | "7d" | "30d">("live");
  const [paused, setPaused] = useState(false);
  const [reqSearch, setReqSearch] = useState("");
  const [reqStatusGroup, setReqStatusGroup] = useState<"all" | "2xx" | "3xx" | "4xx" | "5xx">("all");
  const [reqWafFilter, setReqWafFilter] = useState<"all" | "flagged" | "blocked" | "monitored">("all");
  const [reqTimeFilter, setReqTimeFilter] = useState<TimeFilterState>(DEFAULT_TIME_FILTER);
  const [toast, setToast] = useState<{ open: boolean; msg: string; err: boolean }>({
    open: false,
    msg: "",
    err: false,
  });

  const notify = (msg: string, err = false) => {
    setToast({ open: true, msg, err });
  };

  useEffect(() => {
    document.documentElement.classList.toggle("dark", dark);
    document.documentElement.classList.toggle("light", !dark);
    try {
      localStorage.setItem("xenon_theme", dark ? "dark" : "light");
    } catch {
      // ignore
    }
  }, [dark]);

  const checkSession = async () => {
    try {
      await api.me();
      setAuthed(true);
    } catch {
      setAuthed(false);
    }
  };

  useEffect(() => {
    setUnauthorizedHandler(() => {
      setAuthed(false);
      setOverview(null);
      setConnError(null);
    });
    return () => setUnauthorizedHandler(null);
  }, []);

  useEffect(() => {
    checkSession();
  }, []);

  useEffect(() => {
    if (!authed) return;
    let activeController: AbortController | null = null;
    const fetchOverview = () => {
      activeController?.abort();
      const ctrl = new AbortController();
      activeController = ctrl;
      const bounds = computeTimeBounds(reqTimeFilter);
      api
        .overview({
          window: chartWindow,
          limit: 200,
          since: bounds.since,
          until: bounds.until,
          signal: ctrl.signal,
        })
        .then((data) => {
          if (ctrl.signal.aborted) return;
          setOverview(data);
          setConnError(null);
        })
        .catch((err: any) => {
          if (ctrl.signal.aborted || err?.name === "AbortError") return;
          setConnError(err?.message || "Connection lost");
        });
    };
    fetchOverview();
    if (paused) {
      return () => {
        activeController?.abort();
      };
    }
    const id = setInterval(fetchOverview, 2500);
    return () => {
      clearInterval(id);
      activeController?.abort();
    };
  }, [authed, paused, chartWindow, reqTimeFilter]);

  const filteredRequests = useMemo(() => {
    const list = overview?.recent_requests ?? [];
    const q = reqSearch.trim().toLowerCase();
    const bounds = computeTimeBounds(reqTimeFilter);
    return list.filter((r) => {
      if (!matchesTimeBounds(r.timestamp, bounds)) return false;
      if (reqStatusGroup === "2xx" && (r.status < 200 || r.status >= 300)) return false;
      if (reqStatusGroup === "3xx" && (r.status < 300 || r.status >= 400)) return false;
      if (reqStatusGroup === "4xx" && (r.status < 400 || r.status >= 500)) return false;
      if (reqStatusGroup === "5xx" && r.status < 500) return false;
      const wafLower = r.waf_status.toLowerCase();
      if (reqWafFilter === "blocked" && !wafLower.includes("block")) return false;
      if (reqWafFilter === "monitored" && !wafLower.includes("monitor")) return false;
      if (reqWafFilter === "flagged" && !wafLower.includes("block") && !wafLower.includes("monitor")) {
        return false;
      }
      if (q) {
        const hay = `${r.method} ${r.path} ${r.cache_status} ${r.waf_status} ${r.status}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [overview?.recent_requests, reqSearch, reqStatusGroup, reqWafFilter, reqTimeFilter]);

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoginErr("");
    try {
      await api.login(username, password);
      setAuthed(true);
    } catch (err: any) {
      setLoginErr(err.message || t("invalidCredentials"));
    }
  };

  const handleLogout = async () => {
    try {
      await api.logout();
    } catch {
      // Clear local session state even if network call fails.
    } finally {
      setOverview(null);
      setConnError(null);
      setAuthed(false);
    }
  };

  if (authed === null) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-zinc-950 text-zinc-400 text-sm">
        {t("initControlPlane")}
      </div>
    );
  }

  if (!authed) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-zinc-950 px-4">
        <form
          onSubmit={handleLogin}
          className="w-full max-w-sm rounded-2xl border border-zinc-800 bg-zinc-900 p-6 shadow-2xl"
        >
          <div className="mb-5 flex items-center justify-between gap-3">
            <div className="flex items-center gap-3">
              <XenonLogo className="h-14 w-14 shrink-0" />
              <div>
                <h1 className="text-lg font-bold text-zinc-100">{t("consoleTitle")}</h1>
                <p className="text-xs text-zinc-400">{t("consoleSubtitle")}</p>
              </div>
            </div>
            <button
              type="button"
              onClick={toggleLang}
              title={t("toggleLang")}
              className="inline-flex items-center gap-1 rounded-lg border border-zinc-700 px-2.5 py-1 text-xs font-semibold uppercase text-zinc-300 hover:bg-zinc-800"
            >
              <Languages className="h-3.5 w-3.5" />
              {lang}
            </button>
          </div>
          <div className="space-y-3">
            <div>
              <label className="mb-1 block text-xs text-zinc-400">{t("username")}</label>
              <input
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 text-sm text-zinc-100"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs text-zinc-400">{t("password")}</label>
              <input
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="••••••••"
                className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 text-sm text-zinc-100"
              />
            </div>
            {loginErr && <div className="text-xs text-rose-400">{loginErr}</div>}
            <button
              type="submit"
              className="w-full rounded-lg bg-sky-500 py-2 text-sm font-semibold text-zinc-950 hover:bg-sky-400"
            >
              {t("signIn")}
            </button>
          </div>
        </form>
      </div>
    );
  }

  const totalCache = overview
    ? overview.cache.hits + overview.cache.stale_hits + overview.cache.misses
    : 0;
  const hitRatio =
    totalCache > 0 && overview
      ? (((overview.cache.hits + overview.cache.stale_hits) / totalCache) * 100).toFixed(1)
      : "0.0";

  return (
    <Tooltip.Provider>
      <Toast.Provider swipeDirection="right">
        <div className={dark ? "min-h-screen bg-zinc-950 text-zinc-100" : "min-h-screen bg-zinc-50 text-zinc-900"}>
          <header className="sticky top-0 z-30 border-b border-zinc-800/80 bg-zinc-950/90 backdrop-blur">
            <div className="mx-auto flex max-w-7xl items-center justify-between px-4 py-3">
              <div className="flex items-center gap-3">
                <XenonLogo className="h-11 w-11 shrink-0" />
                <div>
                  <div className="flex items-center gap-2">
                    <span className="font-bold tracking-tight text-zinc-100">XENON</span>
                    <Tooltip.Root>
                      <Tooltip.Trigger asChild>
                        <button
                          type="button"
                          onClick={() => setPaused((p) => !p)}
                          className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[10px] font-semibold transition ${
                            paused
                              ? "border-amber-500/40 bg-amber-500/15 text-amber-300 hover:bg-amber-500/25"
                              : "border-emerald-500/30 bg-emerald-500/15 text-emerald-400 hover:bg-emerald-500/25"
                          }`}
                        >
                          {paused ? (
                            <Play className="h-2.5 w-2.5" />
                          ) : (
                            <>
                              <span className="h-1.5 w-1.5 rounded-full bg-emerald-400 animate-pulse" />
                              <Pause className="h-2.5 w-2.5" />
                            </>
                          )}
                          {paused ? t("paused") : t("live")}
                        </button>
                      </Tooltip.Trigger>
                      <Tooltip.Content className="rounded bg-zinc-800 px-2 py-1 text-xs text-zinc-100">
                        {paused ? t("resumeAutoRefresh") : t("pauseAutoRefresh")}
                      </Tooltip.Content>
                    </Tooltip.Root>
                  </div>
                  <p className="text-[11px] text-zinc-400">
                    {t("headerMeta", { gen: overview?.config_generation ?? 1 })}
                  </p>
                </div>
              </div>
              <div className="flex items-center gap-2">
                <Tooltip.Root>
                  <Tooltip.Trigger asChild>
                    <button
                      onClick={toggleLang}
                      className="inline-flex items-center gap-1 rounded-lg border border-zinc-800 px-2.5 py-1.5 text-xs font-semibold uppercase text-zinc-300 hover:bg-zinc-900"
                    >
                      <Languages className="h-3.5 w-3.5" />
                      {lang}
                    </button>
                  </Tooltip.Trigger>
                  <Tooltip.Content className="rounded bg-zinc-800 px-2 py-1 text-xs text-zinc-100">
                    {t("toggleLang")}
                  </Tooltip.Content>
                </Tooltip.Root>
                <Tooltip.Root>
                  <Tooltip.Trigger asChild>
                    <button
                      onClick={() => setDark(!dark)}
                      className="rounded-lg border border-zinc-800 p-2 text-zinc-400 hover:bg-zinc-900 hover:text-zinc-100"
                    >
                      {dark ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
                    </button>
                  </Tooltip.Trigger>
                  <Tooltip.Content className="rounded bg-zinc-800 px-2 py-1 text-xs text-zinc-100">
                    {t("toggleTheme")}
                  </Tooltip.Content>
                </Tooltip.Root>
                <button
                  onClick={handleLogout}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-800 px-3 py-1.5 text-xs text-zinc-300 hover:bg-zinc-900"
                >
                  <LogOut className="h-3.5 w-3.5" /> {t("logout")}
                </button>
              </div>
            </div>
          </header>

          <main className="mx-auto max-w-7xl px-4 py-6">
            {connError && (
              <div className="mb-4 flex items-center justify-between rounded-xl border border-amber-500/40 bg-amber-950/50 px-4 py-2 text-xs text-amber-200">
                <span>Connection warning: {connError}</span>
              </div>
            )}
            <Tabs.Root defaultValue="overview">
              <Tabs.List className="mb-6 flex flex-wrap gap-1 rounded-xl border border-zinc-800 bg-zinc-900/70 p-1.5">
                {[
                  { id: "overview", label: t("tabOverview"), icon: LayoutDashboard },
                  { id: "waf", label: t("tabWaf"), icon: Shield },
                  { id: "cache", label: t("tabCache"), icon: Database },
                  { id: "bot", label: t("tabBot"), icon: Bot },
                  { id: "geoip", label: t("tabGeoip"), icon: Globe },
                  { id: "ipacl", label: t("tabIpAcl"), icon: ShieldBan },
                  { id: "upstreams", label: t("tabUpstreams"), icon: Server },
                  { id: "storage", label: t("tabStorage"), icon: History },
                  { id: "config", label: t("tabConfig"), icon: Settings },
                ].map((tab) => {
                  const Icon = tab.icon;
                  return (
                    <Tabs.Trigger
                      key={tab.id}
                      value={tab.id}
                      className="inline-flex items-center gap-2 rounded-lg px-3.5 py-2 text-xs font-medium text-zinc-400 transition data-[state=active]:bg-zinc-800 data-[state=active]:text-zinc-100"
                    >
                      <Icon className="h-3.5 w-3.5" />
                      {tab.label}
                    </Tabs.Trigger>
                  );
                })}
              </Tabs.List>

              <Tabs.Content value="overview" className="space-y-6">
                <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-5">
                  <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
                    <div className="text-xs text-zinc-400">{t("totalRequests")}</div>
                    <div className="mt-1 text-2xl font-bold">{overview?.total_requests ?? 0}</div>
                    <div className="text-[11px] text-zinc-500">
                      {t("errors5xx", { count: overview?.total_errors ?? 0 })}
                    </div>
                  </div>
                  <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
                    <div className="text-xs text-zinc-400">{t("cacheHitRatio")}</div>
                    <div className="mt-1 text-2xl font-bold text-emerald-400">{hitRatio}%</div>
                    <div className="text-[11px] text-zinc-500">
                      {t("swrHits", { count: overview?.cache.stale_hits ?? 0 })}
                    </div>
                  </div>
                  <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
                    <div className="text-xs text-zinc-400">{t("wafBlockedMonitored")}</div>
                    <div className="mt-1 text-2xl font-bold">
                      <span className="text-rose-400">{overview?.waf_blocked ?? 0}</span>
                      <span className="mx-1 text-zinc-600">/</span>
                      <span className="text-amber-400">{overview?.waf_monitored ?? 0}</span>
                    </div>
                    <div className="text-[11px] text-zinc-500">OWASP CRS v4</div>
                  </div>
                  <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
                    <div className="text-xs text-zinc-400">{t("botsBlockedPow")}</div>
                    <div className="mt-1 text-2xl font-bold text-violet-400">
                      {(overview?.bot_blocked ?? 0) + (overview?.bot_challenged ?? 0)}
                    </div>
                    <div className="text-[11px] text-zinc-500">
                      {t("botsBlockChallenge", {
                        blocked: overview?.bot_blocked ?? 0,
                        challenged: overview?.bot_challenged ?? 0,
                      })}
                    </div>
                  </div>
                  <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
                    <div className="text-xs text-zinc-400">{t("otelConditionalSampling")}</div>
                    <div className="mt-1 text-2xl font-bold text-sky-400">
                      {overview?.otel_sampled ?? 0}
                    </div>
                    <div className="text-[11px] text-zinc-500">
                      {t("otelSavedHealthy", { count: overview?.otel_dropped ?? 0 })}
                    </div>
                  </div>
                </div>

                {/* Traffic + WAF Activity Charts */}
                <div className="space-y-2">
                  <div className="flex items-center justify-end">
                    <div className="flex gap-1 rounded-lg border border-zinc-800 bg-zinc-900/70 p-1 text-xs">
                      {(["live", "15m", "1h", "24h", "7d", "30d"] as const).map((win) => (
                        <button
                          key={win}
                          type="button"
                          onClick={() => setChartWindow(win)}
                          className={`rounded px-2.5 py-1 font-medium transition ${
                            chartWindow === win
                              ? "bg-zinc-800 text-sky-400"
                              : "text-zinc-400 hover:text-zinc-200"
                          }`}
                        >
                          {win === "live" ? t("chartWindowLive") : win}
                        </button>
                      ))}
                    </div>
                  </div>
                  <div className="grid gap-4 lg:grid-cols-2">
                  <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
                    <div className="mb-3 flex items-center gap-2 text-sm font-semibold">
                      <Activity className="h-4 w-4 text-sky-400" />
                      {t("realtimeTraffic")}
                    </div>
                    <div className="h-60 w-full">
                      <ResponsiveContainer width="100%" height="100%">
                        <AreaChart data={overview?.timeseries ?? []}>
                          <CartesianGrid strokeDasharray="3 3" stroke="#27272a" />
                          <XAxis dataKey="ts" stroke="#71717a" fontSize={11} />
                          <YAxis stroke="#71717a" fontSize={11} />
                          <ReTooltip
                            contentStyle={{
                              backgroundColor: "#18181b",
                              borderColor: "#27272a",
                              fontSize: 12,
                            }}
                          />
                          <Area type="monotone" dataKey="requests" stroke="#38bdf8" fill="#38bdf8" fillOpacity={0.18} />
                          <Area type="monotone" dataKey="cache_hits" stroke="#34d399" fill="#34d399" fillOpacity={0.18} />
                          <Area type="monotone" dataKey="errors" stroke="#fb7185" fill="#fb7185" fillOpacity={0.22} />
                        </AreaChart>
                      </ResponsiveContainer>
                    </div>
                  </div>

                  <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
                    <div className="mb-3 flex items-center gap-2 text-sm font-semibold">
                      <Shield className="h-4 w-4 text-rose-400" />
                      {t("realtimeWafActivity")}
                    </div>
                    <div className="h-60 w-full">
                      <ResponsiveContainer width="100%" height="100%">
                        <AreaChart data={overview?.timeseries ?? []}>
                          <CartesianGrid strokeDasharray="3 3" stroke="#27272a" />
                          <XAxis dataKey="ts" stroke="#71717a" fontSize={11} />
                          <YAxis stroke="#71717a" fontSize={11} allowDecimals={false} />
                          <ReTooltip
                            contentStyle={{
                              backgroundColor: "#18181b",
                              borderColor: "#27272a",
                              fontSize: 12,
                            }}
                          />
                          <Area
                            type="monotone"
                            dataKey="waf_blocked"
                            name={t("wafChartLegendBlocked")}
                            stroke="#fb7185"
                            fill="#fb7185"
                            fillOpacity={0.25}
                          />
                          <Area
                            type="monotone"
                            dataKey="waf_monitored"
                            name={t("wafChartLegendMonitored")}
                            stroke="#fbbf24"
                            fill="#fbbf24"
                            fillOpacity={0.22}
                          />
                        </AreaChart>
                      </ResponsiveContainer>
                    </div>
                  </div>
                </div>
                </div>

                {/* Recent requests */}
                <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
                  <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
                    <h3 className="text-sm font-semibold">
                      {t("recentRequests")}{" "}
                      <span className="font-mono text-xs text-zinc-400">({filteredRequests.length})</span>
                    </h3>
                    <div className="flex flex-wrap items-center gap-2 text-xs">
                      <div className="relative">
                        <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-zinc-500" />
                        <input
                          value={reqSearch}
                          onChange={(e) => setReqSearch(e.target.value)}
                          placeholder={t("searchRequestsPlaceholder")}
                          className="w-56 rounded-lg border border-zinc-700 bg-zinc-950 py-1.5 pl-8 pr-2.5 text-xs focus:border-sky-500 focus:outline-none"
                        />
                      </div>
                      <select
                        value={reqStatusGroup}
                        onChange={(e) => setReqStatusGroup(e.target.value as any)}
                        className="rounded-lg border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-xs"
                      >
                        <option value="all">{t("statusAll")}</option>
                        <option value="2xx">2xx</option>
                        <option value="3xx">3xx</option>
                        <option value="4xx">4xx</option>
                        <option value="5xx">5xx</option>
                      </select>
                      <select
                        value={reqWafFilter}
                        onChange={(e) => setReqWafFilter(e.target.value as any)}
                        className="rounded-lg border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-xs"
                      >
                        <option value="all">{t("wafFilterAny")}</option>
                        <option value="flagged">{t("wafFilterFlagged")}</option>
                        <option value="blocked">{t("filterBlocked")}</option>
                        <option value="monitored">{t("filterMonitored")}</option>
                      </select>
                      <TimeRangeFilter value={reqTimeFilter} onChange={setReqTimeFilter} />
                      {(reqSearch ||
                        reqStatusGroup !== "all" ||
                        reqWafFilter !== "all" ||
                        reqTimeFilter.preset !== "all") && (
                        <button
                          type="button"
                          onClick={() => {
                            setReqSearch("");
                            setReqStatusGroup("all");
                            setReqWafFilter("all");
                            setReqTimeFilter(DEFAULT_TIME_FILTER);
                          }}
                          className="inline-flex items-center gap-1 rounded-lg border border-zinc-700 bg-zinc-800 px-2.5 py-1.5 text-xs hover:bg-zinc-700"
                        >
                          <RotateCcw className="h-3 w-3" /> {t("clearFilters")}
                        </button>
                      )}
                    </div>
                  </div>
                  <div className="max-h-72 overflow-auto rounded-lg border border-zinc-800">
                    <table className="w-full text-left text-xs">
                      <thead className="sticky top-0 bg-zinc-950 text-zinc-400">
                        <tr>
                          <th className="px-3 py-2">{t("colTime")}</th>
                          <th className="px-3 py-2">{t("colStatus")}</th>
                          <th className="px-3 py-2">{t("colRequest")}</th>
                          <th className="px-3 py-2">{t("colCache")}</th>
                          <th className="px-3 py-2">{t("colWaf")}</th>
                          <th className="px-3 py-2">{t("colBot")}</th>
                          <th className="px-3 py-2">{t("colOtel")}</th>
                          <th className="px-3 py-2">{t("colLatency")}</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-zinc-800/70">
                        {filteredRequests.length === 0 ? (
                          <tr>
                            <td colSpan={8} className="px-3 py-6 text-center text-zinc-500">
                              {t("noMatchingRequests")}
                            </td>
                          </tr>
                        ) : (
                          filteredRequests.map((r) => (
                            <tr key={r.request_id} className="hover:bg-zinc-800/30">
                              <td
                                className="px-3 py-1.5 font-mono text-[11px] text-zinc-400 whitespace-nowrap"
                                title={formatEventDateTime(r.timestamp)}
                              >
                                {formatEventTime(r.timestamp)}
                              </td>
                              <td className="px-3 py-1.5 font-mono font-semibold">
                                <span
                                  className={
                                    r.status >= 500
                                      ? "text-rose-400"
                                      : r.status >= 400
                                      ? "text-amber-400"
                                      : "text-emerald-400"
                                  }
                                >
                                  {r.status}
                                </span>
                              </td>
                              <td className="px-3 py-1.5 font-mono">
                                {r.method} {r.path}
                              </td>
                              <td className="px-3 py-1.5 font-mono text-sky-400">{r.cache_status}</td>
                              <td className="px-3 py-1.5 text-zinc-300">{r.waf_status}</td>
                              <td className="px-3 py-1.5 font-mono text-zinc-400">{r.bot_score}</td>
                              <td className="px-3 py-1.5 font-mono text-zinc-400">{r.otel_decision}</td>
                              <td className="px-3 py-1.5 font-mono text-zinc-300">{r.duration_ms}ms</td>
                            </tr>
                          ))
                        )}
                      </tbody>
                    </table>
                  </div>
                </div>
              </Tabs.Content>

              <Tabs.Content value="waf">
                <Suspense fallback={<div className="p-6 text-xs text-zinc-400">Loading...</div>}>
                  <WafPanel notify={notify} paused={paused} />
                </Suspense>
              </Tabs.Content>
              <Tabs.Content value="cache">
                <Suspense fallback={<div className="p-6 text-xs text-zinc-400">Loading...</div>}>
                  <CachePanel notify={notify} paused={paused} />
                </Suspense>
              </Tabs.Content>
              <Tabs.Content value="bot">
                <Suspense fallback={<div className="p-6 text-xs text-zinc-400">Loading...</div>}>
                  <BotPanel notify={notify} paused={paused} />
                </Suspense>
              </Tabs.Content>
              <Tabs.Content value="geoip">
                <Suspense fallback={<div className="p-6 text-xs text-zinc-400">Loading...</div>}>
                  <GeoIpPanel notify={notify} dark={dark} paused={paused} />
                </Suspense>
              </Tabs.Content>
              <Tabs.Content value="ipacl">
                <Suspense fallback={<div className="p-6 text-xs text-zinc-400">Loading...</div>}>
                  <IpAclPanel notify={notify} paused={paused} />
                </Suspense>
              </Tabs.Content>
              <Tabs.Content value="upstreams">
                <Suspense fallback={<div className="p-6 text-xs text-zinc-400">Loading...</div>}>
                  <UpstreamsPanel notify={notify} paused={paused} />
                </Suspense>
              </Tabs.Content>
              <Tabs.Content value="storage">
                <Suspense fallback={<div className="p-6 text-xs text-zinc-400">Loading...</div>}>
                  <StoragePanel notify={notify} paused={paused} />
                </Suspense>
              </Tabs.Content>
              <Tabs.Content value="config">
                <Suspense fallback={<div className="p-6 text-xs text-zinc-400">Loading...</div>}>
                  <ConfigPanel notify={notify} dark={dark} />
                </Suspense>
              </Tabs.Content>
            </Tabs.Root>
          </main>
        </div>

        <Toast.Root
          open={toast.open}
          onOpenChange={(o) => setToast((t) => ({ ...t, open: o }))}
          className={`fixed bottom-4 right-4 z-50 rounded-xl border px-4 py-3 text-xs font-medium shadow-2xl ${
            toast.err
              ? "border-rose-500/40 bg-rose-950 text-rose-200"
              : "border-emerald-500/40 bg-zinc-900 text-emerald-200"
          }`}
        >
          <Toast.Description>{toast.msg}</Toast.Description>
        </Toast.Root>
        <Toast.Viewport />
      </Toast.Provider>
    </Tooltip.Provider>
  );
}
