import React, { useEffect, useMemo, useState } from "react";
import * as Select from "@radix-ui/react-select";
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
import { BarChart3, ChevronDown, Database, PieChart as PieIcon, RotateCcw, Search, Trash2 } from "lucide-react";
import { api } from "../api";
import { useI18n } from "../i18n";
import type { CacheStats, PurgeEventRecord } from "../types";
import {
  TimeRangeFilter,
  DEFAULT_TIME_FILTER,
  computeTimeBounds,
  matchesTimeBounds,
  formatEventTime,
  formatEventDateTime,
  type TimeFilterState,
} from "./TimeRangeFilter";

export const CachePanel: React.FC<{ notify: (msg: string, err?: boolean) => void; paused?: boolean }> = ({
  notify,
  paused = false,
}) => {
  const { t } = useI18n();
  const [stats, setStats] = useState<CacheStats | null>(null);
  const [purges, setPurges] = useState<PurgeEventRecord[]>([]);
  const [kind, setKind] = useState<"tags" | "url" | "prefix" | "all">("tags");
  const [targetsRaw, setTargetsRaw] = useState("");
  const [busy, setBusy] = useState(false);
  const [purgeSearch, setPurgeSearch] = useState("");
  const [purgeKindFilter, setPurgeKindFilter] = useState<"any" | "tags" | "url" | "prefix" | "all">("any");
  const [purgeTimeFilter, setPurgeTimeFilter] = useState<TimeFilterState>(DEFAULT_TIME_FILTER);
  const [loadError, setLoadError] = useState<string | null>(null);

  const load = async () => {
    try {
      const bounds = computeTimeBounds(purgeTimeFilter);
      const res = await api.cacheStats(100, bounds.since, bounds.until);
      setStats(res.stats);
      setPurges(res.recent_purges);
      setLoadError(null);
    } catch (e: any) {
      setLoadError(e?.message || "Failed to load cache stats");
      notify(e.message, true);
    }
  };

  useEffect(() => {
    load();
    if (paused) return;
    const id = setInterval(() => {
      if (!document.hidden) load();
    }, 4000);
    return () => clearInterval(id);
  }, [paused, purgeTimeFilter]);

  const filteredPurges = useMemo(() => {
    const q = purgeSearch.trim().toLowerCase();
    const bounds = computeTimeBounds(purgeTimeFilter);
    return purges.filter((p) => {
      if (!matchesTimeBounds(p.timestamp, bounds)) return false;
      if (purgeKindFilter !== "any" && p.kind !== purgeKindFilter) return false;
      if (q) {
        const hay = `${p.kind} ${p.targets.join(" ")} ${p.actor}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [purges, purgeKindFilter, purgeSearch, purgeTimeFilter]);

  const handlePurge = async () => {
    const targets = targetsRaw
      .split(/[\s,]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    if (kind !== "all" && targets.length === 0) {
      notify(t("purgeTargetRequired"), true);
      return;
    }
    setBusy(true);
    try {
      const res = await api.purgeCache(kind, targets);
      notify(t("purgeSuccess", { count: res.purged_entries }));
      setTargetsRaw("");
      load();
    } catch (e: any) {
      notify(e.message, true);
    } finally {
      setBusy(false);
    }
  };

  const outcomesData = useMemo(() => {
    if (!stats) return [];
    return [
      { name: "HIT", value: stats.hits, color: "#34d399" },
      { name: "STALE (SWR)", value: stats.stale_hits, color: "#fbbf24" },
      { name: "MISS", value: stats.misses, color: "#38bdf8" },
      { name: "BYPASS", value: stats.bypasses, color: "#71717a" },
    ];
  }, [stats]);

  const tierActivityData = useMemo(() => {
    if (!stats) return [];
    const l1HitsEst = Math.max(0, stats.hits + stats.stale_hits - stats.l2_hits);
    return [
      { name: "L1 Hits", value: l1HitsEst, fill: "#34d399" },
      { name: "L2 Redis Hits", value: stats.l2_hits, fill: "#38bdf8" },
      { name: "L2 Writes", value: stats.l2_writes, fill: "#818cf8" },
      { name: "Tags", value: stats.tracked_tags, fill: "#fbbf24" },
      { name: "URLs", value: stats.tracked_urls, fill: "#a78bfa" },
    ];
  }, [stats]);

  const purgesByKindData = useMemo(() => {
    const counts: Record<string, { kind: string; ops: number; entries: number }> = {
      tags: { kind: "tags", ops: 0, entries: 0 },
      url: { kind: "url", ops: 0, entries: 0 },
      prefix: { kind: "prefix", ops: 0, entries: 0 },
      all: { kind: "all", ops: 0, entries: 0 },
    };
    for (const p of purges) {
      const k = p.kind.toLowerCase();
      if (!counts[k]) counts[k] = { kind: k, ops: 0, entries: 0 };
      counts[k].ops += 1;
      counts[k].entries += p.purged_entries;
    }
    return Object.values(counts).filter((x) => x.ops > 0);
  }, [purges]);

  if (!stats) {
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
    return <div className="text-sm text-zinc-400">{t("cacheLoading")}</div>;
  }

  const totalLookups = stats.hits + stats.stale_hits + stats.misses;
  const hitRate = totalLookups > 0 ? (((stats.hits + stats.stale_hits) / totalLookups) * 100).toFixed(1) : "0.0";

  return (
    <div className="space-y-6">
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
          <div className="text-xs text-zinc-400">{t("cacheBackendL2")}</div>
          <div className="mt-1 flex items-center gap-2 text-lg font-bold capitalize">
            <Database className="h-4 w-4 text-sky-400" />
            {stats.backend}
            <span
              className={`ml-auto rounded px-2 py-0.5 text-[10px] font-semibold ${
                stats.redis_connected ? "bg-emerald-500/20 text-emerald-300" : "bg-zinc-800 text-zinc-400"
              }`}
            >
              {stats.redis_connected ? t("redisOk") : t("local")}
            </span>
          </div>
        </div>
        <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
          <div className="text-xs text-zinc-400">{t("cacheHitRatioSwr")}</div>
          <div className="mt-1 text-2xl font-bold text-emerald-400">{hitRate}%</div>
          <div className="text-[11px] text-zinc-500">
            {stats.hits} HIT · {stats.stale_hits} STALE · {stats.misses} MISS
          </div>
        </div>
        <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
          <div className="text-xs text-zinc-400">{t("l1EntriesTags")}</div>
          <div className="mt-1 text-2xl font-bold">{stats.l1_entries}</div>
          <div className="text-[11px] text-zinc-500">
            {t("trackedTagsUrls", { tags: stats.tracked_tags, urls: stats.tracked_urls })}
          </div>
        </div>
        <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
          <div className="text-xs text-zinc-400">{t("redisL2Activity")}</div>
          <div className="mt-1 text-2xl font-bold">{stats.l2_hits}</div>
          <div className="text-[11px] text-zinc-500">
            {t("l2WritesPurges", { writes: stats.l2_writes, purges: stats.purges })}
          </div>
        </div>
      </div>

      {/* Cache & Purge Charts */}
      <div className="grid gap-4 lg:grid-cols-3">
        <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
          <div className="mb-2 flex items-center gap-2 text-xs font-semibold text-zinc-200">
            <PieIcon className="h-3.5 w-3.5 text-emerald-400" />
            {t("cacheChartOutcomes")}
          </div>
          {stats.hits + stats.stale_hits + stats.misses + stats.bypasses === 0 ? (
            <div className="flex h-44 items-center justify-center text-xs text-zinc-500">
              {t("cacheChartNoActivity")}
            </div>
          ) : (
            <div className="flex items-center gap-3">
              <div className="h-44 w-44 shrink-0">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={outcomesData.filter((d) => d.value > 0)}
                      dataKey="value"
                      nameKey="name"
                      innerRadius={40}
                      outerRadius={66}
                      paddingAngle={2}
                    >
                      {outcomesData
                        .filter((d) => d.value > 0)
                        .map((entry) => (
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
              <div className="flex-1 space-y-2 text-xs">
                {outcomesData.map((d) => (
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
            <BarChart3 className="h-3.5 w-3.5 text-sky-400" />
            {t("cacheChartTierActivity")}
          </div>
          <div className="h-44 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={tierActivityData} margin={{ top: 8, right: 8, left: -12, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#27272a" vertical={false} />
                <XAxis dataKey="name" stroke="#a1a1aa" fontSize={10} />
                <YAxis stroke="#71717a" fontSize={10} allowDecimals={false} />
                <ReTooltip
                  contentStyle={{
                    backgroundColor: "#18181b",
                    borderColor: "#27272a",
                    fontSize: 12,
                  }}
                />
                <Bar dataKey="value" radius={[4, 4, 0, 0]}>
                  {tierActivityData.map((entry) => (
                    <Cell key={entry.name} fill={entry.fill} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
          <div className="mb-2 flex items-center gap-2 text-xs font-semibold text-zinc-200">
            <Trash2 className="h-3.5 w-3.5 text-rose-400" />
            {t("cacheChartPurgesByKind")}
          </div>
          {purgesByKindData.length === 0 ? (
            <div className="flex h-44 items-center justify-center text-xs text-zinc-500">
              {t("cacheChartNoPurges")}
            </div>
          ) : (
            <div className="h-44 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={purgesByKindData} margin={{ top: 8, right: 8, left: -12, bottom: 0 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#27272a" vertical={false} />
                  <XAxis dataKey="kind" stroke="#a1a1aa" fontSize={10} />
                  <YAxis stroke="#71717a" fontSize={10} allowDecimals={false} />
                  <ReTooltip
                    contentStyle={{
                      backgroundColor: "#18181b",
                      borderColor: "#27272a",
                      fontSize: 12,
                    }}
                  />
                  <Bar dataKey="entries" name="Entries" fill="#fb7185" radius={[4, 4, 0, 0]} />
                  <Bar dataKey="ops" name="Ops" fill="#38bdf8" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>
      </div>

      {/* Purge tool */}
      <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
        <h3 className="mb-1 text-sm font-semibold">{t("purgeTitle")}</h3>
        <p className="mb-4 text-xs text-zinc-400">{t("purgeDesc")}</p>
        <div className="flex flex-wrap gap-3">
          <Select.Root value={kind} onValueChange={(v) => setKind(v as any)}>
            <Select.Trigger className="inline-flex w-48 items-center justify-between rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 text-xs">
              <Select.Value />
              <ChevronDown className="h-4 w-4 text-zinc-400" />
            </Select.Trigger>
            <Select.Portal>
              <Select.Content className="rounded-lg border border-zinc-700 bg-zinc-900 p-1 shadow-xl">
                <Select.Viewport>
                  <Select.Item value="tags" className="cursor-pointer rounded px-3 py-1.5 text-xs hover:bg-zinc-800">
                    <Select.ItemText>{t("purgeKindTags")}</Select.ItemText>
                  </Select.Item>
                  <Select.Item value="url" className="cursor-pointer rounded px-3 py-1.5 text-xs hover:bg-zinc-800">
                    <Select.ItemText>{t("purgeKindUrl")}</Select.ItemText>
                  </Select.Item>
                  <Select.Item value="prefix" className="cursor-pointer rounded px-3 py-1.5 text-xs hover:bg-zinc-800">
                    <Select.ItemText>{t("purgeKindPrefix")}</Select.ItemText>
                  </Select.Item>
                  <Select.Item value="all" className="cursor-pointer rounded px-3 py-1.5 text-xs text-rose-300 hover:bg-zinc-800">
                    <Select.ItemText>{t("purgeKindAll")}</Select.ItemText>
                  </Select.Item>
                </Select.Viewport>
              </Select.Content>
            </Select.Portal>
          </Select.Root>

          {kind !== "all" && (
            <input
              value={targetsRaw}
              onChange={(e) => setTargetsRaw(e.target.value)}
              placeholder={
                kind === "tags"
                  ? t("purgePlaceholderTags")
                  : kind === "url"
                  ? t("purgePlaceholderUrl")
                  : t("purgePlaceholderPrefix")
              }
              className="flex-1 rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-xs"
            />
          )}

          <button
            disabled={busy}
            onClick={handlePurge}
            className="inline-flex items-center gap-1.5 rounded-lg bg-rose-500 px-4 py-2 text-xs font-semibold text-white hover:bg-rose-400 disabled:opacity-50"
          >
            <Trash2 className="h-3.5 w-3.5" />
            {busy ? t("purging") : t("purgeNow")}
          </button>
        </div>
      </div>

      {/* History */}
      <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-sm font-semibold">
            {t("purgeHistory")} <span className="font-mono text-xs text-zinc-400">({filteredPurges.length})</span>
          </h3>
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <div className="relative">
              <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-zinc-500" />
              <input
                value={purgeSearch}
                onChange={(e) => setPurgeSearch(e.target.value)}
                placeholder={t("purgeHistorySearchPlaceholder")}
                className="w-52 rounded-lg border border-zinc-700 bg-zinc-950 py-1.5 pl-8 pr-2.5 text-xs focus:border-sky-500 focus:outline-none"
              />
            </div>
            <select
              value={purgeKindFilter}
              onChange={(e) => setPurgeKindFilter(e.target.value as any)}
              className="rounded-lg border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-xs"
            >
              <option value="any">{t("purgeFilterAllTypes")}</option>
              <option value="tags">tags</option>
              <option value="url">url</option>
              <option value="prefix">prefix</option>
              <option value="all">all</option>
            </select>
            <TimeRangeFilter value={purgeTimeFilter} onChange={setPurgeTimeFilter} />
            {(purgeSearch || purgeKindFilter !== "any" || purgeTimeFilter.preset !== "all") && (
              <button
                type="button"
                onClick={() => {
                  setPurgeSearch("");
                  setPurgeKindFilter("any");
                  setPurgeTimeFilter(DEFAULT_TIME_FILTER);
                }}
                className="inline-flex items-center gap-1 rounded-lg border border-zinc-700 bg-zinc-800 px-2.5 py-1.5 text-xs hover:bg-zinc-700"
              >
                <RotateCcw className="h-3 w-3" /> {t("clearFilters")}
              </button>
            )}
          </div>
        </div>
        <div className="space-y-2 text-xs">
          {filteredPurges.length === 0 && (
            <div className="text-zinc-500">{purges.length === 0 ? t("noPurges") : t("noMatchingEvents")}</div>
          )}
          {filteredPurges.map((p, idx) => (
            <div
              key={idx}
              className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-zinc-800 bg-zinc-950/60 px-3 py-2"
            >
              <div className="flex items-center gap-2">
                <span
                  className="font-mono text-[11px] text-zinc-400"
                  title={formatEventDateTime(p.timestamp)}
                >
                  {formatEventTime(p.timestamp)}
                </span>
                <span className="rounded bg-zinc-800 px-1.5 py-0.5 font-mono uppercase text-sky-400">{p.kind}</span>
                <span className="font-mono text-zinc-200">{p.targets.join(", ") || "*"}</span>
              </div>
              <div className="text-zinc-400">
                {t("purgeEntriesActor", { count: p.purged_entries })}{" "}
                <span className="text-zinc-200">{p.actor}</span>
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};
