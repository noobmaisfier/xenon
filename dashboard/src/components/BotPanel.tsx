import React, { useEffect, useMemo, useState } from "react";
import * as Switch from "@radix-ui/react-switch";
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
import { Activity, BarChart3, Bot, PieChart as PieIcon, Search, RotateCcw, ShieldBan } from "lucide-react";
import { api } from "../api";
import { useI18n } from "../i18n";
import type { BotDetectionConfig, BotEventRecord, BotMetricsSummary } from "../types";
import {
  TimeRangeFilter,
  DEFAULT_TIME_FILTER,
  computeTimeBounds,
  matchesTimeBounds,
  formatEventTime,
  formatEventDateTime,
  type TimeFilterState,
} from "./TimeRangeFilter";

const ACTION_COLORS: Record<string, string> = {
  allow: "#34d399",
  verified_bot: "#38bdf8",
  monitor: "#a78bfa",
  challenge: "#fbbf24",
  block: "#fb7185",
};

export const BotPanel: React.FC<{ notify: (msg: string, err?: boolean) => void; paused?: boolean }> = ({
  notify,
  paused = false,
}) => {
  const { t } = useI18n();
  const [cfg, setCfg] = useState<BotDetectionConfig | null>(null);
  const [counts, setCounts] = useState({ blocked: 0, challenged: 0 });
  const [summary, setSummary] = useState<BotMetricsSummary | null>(null);
  const [events, setEvents] = useState<BotEventRecord[]>([]);
  const [actionFilter, setActionFilter] = useState<"all" | "block" | "challenge" | "verified_bot" | "allow">("all");
  const [botSearch, setBotSearch] = useState("");
  const [minScore, setMinScore] = useState<number>(0);
  const [botTimeFilter, setBotTimeFilter] = useState<TimeFilterState>(DEFAULT_TIME_FILTER);
  const [loadError, setLoadError] = useState<string | null>(null);

  const load = async () => {
    try {
      const st = await api.botStats();
      setCfg(st.config);
      setCounts({ blocked: st.blocked, challenged: st.challenged });
      setSummary(st.summary ?? null);
      setLoadError(null);
    } catch (e: any) {
      setLoadError(e?.message || "Failed to load bot stats");
      notify(e.message, true);
    }
  };

  const fetchEvents = () => {
    const bounds = computeTimeBounds(botTimeFilter);
    api.botEvents(300, bounds.since, bounds.until).then(setEvents).catch(() => {});
  };

  useEffect(() => {
    load();
  }, []);

  useEffect(() => {
    fetchEvents();
    if (paused) return;
    const id = setInterval(() => {
      if (document.hidden) return;
      api
        .botStats()
        .then((st) => {
          setCounts({ blocked: st.blocked, challenged: st.challenged });
          setSummary(st.summary ?? null);
        })
        .catch(() => {});
      fetchEvents();
    }, 4000);
    return () => clearInterval(id);
  }, [paused, botTimeFilter]);

  const hasBotFilters =
    actionFilter !== "all" ||
    botSearch.trim() !== "" ||
    minScore > 0 ||
    botTimeFilter.preset !== "all";
  const filteredEvents = useMemo(() => {
    const q = botSearch.trim().toLowerCase();
    const bounds = computeTimeBounds(botTimeFilter);
    return events.filter((ev) => {
      if (!matchesTimeBounds(ev.timestamp, bounds)) return false;
      if (actionFilter !== "all" && ev.action !== actionFilter) return false;
      if (minScore > 0 && ev.score < minScore) return false;
      if (q) {
        const hay = `${ev.client_ip} ${ev.path} ${ev.user_agent} ${ev.signals.join(" ")}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [events, actionFilter, minScore, botSearch, botTimeFilter]);

  const save = async () => {
    if (!cfg) return;
    try {
      const res = await api.updateBotConfig(cfg);
      notify(t("botUpdated", { gen: res.generation }));
    } catch (e: any) {
      notify(e.message, true);
    }
  };

  const decisionData = useMemo(
    () =>
      (summary?.by_action ?? []).map((a) => ({
        name: a.action,
        value: a.count,
        color: ACTION_COLORS[a.action] ?? "#71717a",
      })),
    [summary]
  );

  const scoreDistData = useMemo(() => {
    const bins = [
      { range: "0-20", count: 0, fill: "#34d399" },
      { range: "21-40", count: 0, fill: "#38bdf8" },
      { range: "41-60", count: 0, fill: "#a78bfa" },
      { range: "61-84", count: 0, fill: "#fbbf24" },
      { range: "85-100", count: 0, fill: "#fb7185" },
    ];
    for (const ev of events) {
      if (ev.score <= 20) bins[0].count += 1;
      else if (ev.score <= 40) bins[1].count += 1;
      else if (ev.score <= 60) bins[2].count += 1;
      else if (ev.score < 85) bins[3].count += 1;
      else bins[4].count += 1;
    }
    return bins;
  }, [events]);

  const topSignalsData = useMemo(() => {
    const countsMap: Record<string, number> = {};
    for (const ev of events) {
      for (const s of ev.signals) {
        const clean = s.split(":")[0];
        countsMap[clean] = (countsMap[clean] ?? 0) + 1;
      }
    }
    return Object.entries(countsMap)
      .map(([signal, count]) => ({ signal, count }))
      .sort((a, b) => b.count - a.count)
      .slice(0, 7);
  }, [events]);

  if (!cfg) {
    if (loadError) {
      return (
        <div className="flex items-center justify-between gap-3 rounded-xl border border-rose-500/40 bg-rose-500/10 p-4 text-sm text-rose-200">
          <span>{loadError}</span>
          <button
            onClick={() => {
              setLoadError(null);
              load();
            }}
            className="rounded-lg border border-rose-400/50 bg-rose-500/20 px-3 py-1 text-xs font-medium text-rose-100 hover:bg-rose-500/30"
          >
            Retry
          </button>
        </div>
      );
    }
    return <div className="text-sm text-zinc-400">{t("botLoading")}</div>;
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
        <div className="flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-violet-500/15 text-violet-400">
            <Bot className="h-5 w-5" />
          </div>
          <div>
            <h2 className="text-base font-semibold">{t("botTitle")}</h2>
            <p className="text-xs text-zinc-400">{t("botSubtitle")}</p>
          </div>
        </div>
        <div className="flex items-center gap-3">
          <span className="text-xs text-zinc-400">
            {t("botBlockedCount")} <strong className="text-rose-400">{counts.blocked}</strong> · {t("botChallengedCount")}{" "}
            <strong className="text-amber-400">{counts.challenged}</strong>
          </span>
          <label className="flex items-center gap-2 text-xs">
            <span>{t("active")}</span>
            <Switch.Root
              checked={cfg.enabled}
              onCheckedChange={(v) => setCfg({ ...cfg, enabled: v })}
              className="relative h-6 w-11 rounded-full bg-zinc-700 data-[state=checked]:bg-emerald-500"
            >
              <Switch.Thumb className="block h-5 w-5 translate-x-0.5 rounded-full bg-white transition data-[state=checked]:translate-x-5" />
            </Switch.Root>
          </label>
          <button
            onClick={save}
            className="rounded-lg bg-sky-500 px-4 py-1.5 text-xs font-semibold text-zinc-950 hover:bg-sky-400"
          >
            {t("apply")}
          </button>
        </div>
      </div>

      <div className="grid gap-4 md:grid-cols-3">
        <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
          <label className="block text-xs text-zinc-400">{t("modeLabel")}</label>
          <div className="mt-2 flex gap-2 text-xs">
            {(["enforce", "monitor"] as const).map((m) => (
              <button
                key={m}
                onClick={() => setCfg({ ...cfg, mode: m })}
                className={`flex-1 rounded-lg py-2 font-semibold capitalize ${
                  cfg.mode === m ? "bg-sky-500/20 text-sky-300 border border-sky-500/40" : "bg-zinc-800 text-zinc-400"
                }`}
              >
                {m}
              </button>
            ))}
          </div>
        </div>
        <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
          <label className="block text-xs text-zinc-400">
            {t("powThreshold", { val: cfg.challenge_threshold })}
          </label>
          <input
            type="range"
            min={20}
            max={95}
            value={cfg.challenge_threshold}
            onChange={(e) => setCfg({ ...cfg, challenge_threshold: Number(e.target.value) })}
            className="mt-3 w-full"
          />
        </div>
        <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
          <label className="block text-xs text-zinc-400">
            {t("blockThreshold", { val: cfg.block_threshold })}
          </label>
          <input
            type="range"
            min={30}
            max={100}
            value={cfg.block_threshold}
            onChange={(e) => setCfg({ ...cfg, block_threshold: Number(e.target.value) })}
            className="mt-3 w-full"
          />
        </div>
      </div>

      {/* Bot Analytics Charts */}
      <div className="grid gap-4 lg:grid-cols-3">
        <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
          <div className="mb-2 flex items-center gap-2 text-xs font-semibold text-zinc-200">
            <PieIcon className="h-3.5 w-3.5 text-violet-400" />
            {t("botChartDecisions", { total: summary?.total_evaluated ?? 0 })}
          </div>
          {decisionData.length === 0 ? (
            <div className="flex h-44 items-center justify-center text-xs text-zinc-500">
              {t("botChartNoData")}
            </div>
          ) : (
            <div className="flex items-center gap-3">
              <div className="h-44 w-44 shrink-0">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={decisionData}
                      dataKey="value"
                      nameKey="name"
                      innerRadius={40}
                      outerRadius={66}
                      paddingAngle={2}
                    >
                      {decisionData.map((entry) => (
                        <Cell key={entry.name} fill={entry.color} />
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
              <div className="flex-1 space-y-1.5 text-xs">
                {decisionData.map((d) => (
                  <div key={d.name} className="flex items-center justify-between">
                    <span className="inline-flex items-center gap-1.5 text-zinc-300">
                      <span
                        className="h-2.5 w-2.5 rounded-full"
                        style={{ backgroundColor: d.color }}
                      />
                      {d.name}
                    </span>
                    <span className="font-mono font-semibold text-zinc-100">{d.value}</span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>

        <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
          <div className="mb-2 flex items-center gap-2 text-xs font-semibold text-zinc-200">
            <Activity className="h-3.5 w-3.5 text-amber-400" />
            {t("botChartScoreDist")}
          </div>
          {events.length === 0 ? (
            <div className="flex h-44 items-center justify-center text-xs text-zinc-500">
              {t("botChartNoData")}
            </div>
          ) : (
            <div className="h-44 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={scoreDistData} margin={{ top: 8, right: 8, left: -12, bottom: 0 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#27272a" vertical={false} />
                  <XAxis dataKey="range" stroke="#a1a1aa" fontSize={10} />
                  <YAxis stroke="#71717a" fontSize={10} allowDecimals={false} />
                  <ReTooltip
                    contentStyle={{
                      backgroundColor: "#18181b",
                      borderColor: "#27272a",
                      fontSize: 12,
                    }}
                  />
                  <Bar dataKey="count" radius={[4, 4, 0, 0]}>
                    {scoreDistData.map((entry) => (
                      <Cell key={entry.range} fill={entry.fill} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>

        <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
          <div className="mb-2 flex items-center gap-2 text-xs font-semibold text-zinc-200">
            <BarChart3 className="h-3.5 w-3.5 text-rose-400" />
            {t("botChartTopSignals")}
          </div>
          {topSignalsData.length === 0 ? (
            <div className="flex h-44 items-center justify-center text-xs text-zinc-500">
              {t("botChartNoData")}
            </div>
          ) : (
            <div className="h-44 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart
                  data={topSignalsData}
                  layout="vertical"
                  margin={{ top: 4, right: 12, left: 4, bottom: 0 }}
                >
                  <CartesianGrid strokeDasharray="3 3" stroke="#27272a" horizontal={false} />
                  <XAxis type="number" stroke="#71717a" fontSize={10} allowDecimals={false} />
                  <YAxis
                    type="category"
                    dataKey="signal"
                    stroke="#a1a1aa"
                    fontSize={10}
                    width={120}
                  />
                  <ReTooltip
                    contentStyle={{
                      backgroundColor: "#18181b",
                      borderColor: "#27272a",
                      fontSize: 12,
                    }}
                  />
                  <Bar dataKey="count" fill="#a78bfa" radius={[0, 4, 4, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>
      </div>

      <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-sm font-semibold">
            {t("recentBotEvents", { count: filteredEvents.length })}
          </h3>
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <div className="relative">
              <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-zinc-500" />
              <input
                value={botSearch}
                onChange={(e) => setBotSearch(e.target.value)}
                placeholder={t("botEventsSearchPlaceholder")}
                className="w-56 rounded-lg border border-zinc-700 bg-zinc-950 py-1.5 pl-8 pr-2.5 text-xs focus:border-sky-500 focus:outline-none"
              />
            </div>
            <select
              value={minScore}
              onChange={(e) => setMinScore(Number(e.target.value))}
              className="rounded-lg border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-xs"
            >
              <option value={0}>{t("botScoreAll")}</option>
              <option value={30}>{t("botScoreMin", { n: 30 })}</option>
              <option value={50}>{t("botScoreMin", { n: 50 })}</option>
              <option value={80}>{t("botScoreMin", { n: 80 })}</option>
            </select>
            <TimeRangeFilter value={botTimeFilter} onChange={setBotTimeFilter} />
            <div className="flex gap-1 rounded-lg bg-zinc-950 p-1 text-xs">
              {(["all", "block", "challenge", "verified_bot"] as const).map((act) => (
                <button
                  key={act}
                  onClick={() => setActionFilter(act)}
                  className={`rounded px-2 py-1 ${
                    actionFilter === act ? "bg-zinc-800 text-zinc-100" : "text-zinc-400"
                  }`}
                >
                  {act === "all" ? t("filterAll") : act}
                </button>
              ))}
            </div>
            {hasBotFilters && (
              <button
                type="button"
                onClick={() => {
                  setActionFilter("all");
                  setBotSearch("");
                  setMinScore(0);
                  setBotTimeFilter(DEFAULT_TIME_FILTER);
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
                <th className="px-3 py-2">{t("colAction")}</th>
                <th className="px-3 py-2">{t("colScore")}</th>
                <th className="px-3 py-2">{t("colIp")}</th>
                <th className="px-3 py-2">{t("colPath")}</th>
                <th className="px-3 py-2">{t("colSignals")}</th>
                <th className="px-3 py-2">{t("colUserAgent")}</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-zinc-800/70">
              {filteredEvents.length === 0 ? (
                <tr>
                  <td colSpan={7} className="px-3 py-6 text-center text-zinc-500">
                    {events.length === 0 ? t("noBotEvents") : t("noMatchingEvents")}
                  </td>
                </tr>
              ) : (
                filteredEvents.map((ev, i) => (
                  <tr key={`${ev.request_id}-${i}`} className="hover:bg-zinc-800/30">
                    <td
                      className="px-3 py-2 font-mono text-[11px] text-zinc-400 whitespace-nowrap"
                      title={formatEventDateTime(ev.timestamp)}
                    >
                      {formatEventTime(ev.timestamp)}
                    </td>
                    <td className="px-3 py-2">
                      <span
                        className={`rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase ${
                          ev.action === "block"
                            ? "bg-rose-500/20 text-rose-300"
                            : ev.action === "challenge"
                            ? "bg-amber-500/20 text-amber-300"
                            : ev.action === "verified_bot"
                            ? "bg-emerald-500/20 text-emerald-300"
                            : "bg-zinc-800 text-zinc-300"
                        }`}
                      >
                        {ev.action}
                      </span>
                    </td>
                    <td className="px-3 py-2 font-mono font-bold">{ev.score}</td>
                    <td className="px-3 py-2 font-mono">
                      <div className="inline-flex items-center gap-1.5">
                        <button
                          type="button"
                          onClick={() => setBotSearch(ev.client_ip)}
                          title={t("clickToFilter")}
                          className="text-zinc-300 hover:text-sky-400 hover:underline"
                        >
                          {ev.client_ip}
                        </button>
                        <button
                          type="button"
                          onClick={async () => {
                            try {
                              const res = await api.ipAclAction(ev.client_ip, "deny_global");
                              notify(t("ipAclQuickBlocked", { cidr: res.cidr, gen: res.generation }));
                            } catch (err: any) {
                              notify(err.message, true);
                            }
                          }}
                          title={t("ipAclBlockIpBtn")}
                          className="rounded p-0.5 text-zinc-500 hover:bg-rose-500/20 hover:text-rose-400"
                        >
                          <ShieldBan className="h-3 w-3" />
                        </button>
                      </div>
                    </td>
                    <td className="px-3 py-2 font-mono text-zinc-300">{ev.path}</td>
                    <td className="px-3 py-2 text-zinc-300">{ev.signals.join(", ") || "-"}</td>
                    <td className="px-3 py-2 max-w-xs truncate text-zinc-400">{ev.user_agent}</td>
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
