import React, { useEffect, useState } from "react";
import * as Select from "@radix-ui/react-select";
import { Database, Trash2, ChevronDown } from "lucide-react";
import { api } from "../api";
import { useI18n } from "../i18n";
import type { CacheStats, PurgeEventRecord } from "../types";

export const CachePanel: React.FC<{ notify: (msg: string, err?: boolean) => void }> = ({ notify }) => {
  const { t } = useI18n();
  const [stats, setStats] = useState<CacheStats | null>(null);
  const [purges, setPurges] = useState<PurgeEventRecord[]>([]);
  const [kind, setKind] = useState<"tags" | "url" | "prefix" | "all">("tags");
  const [targetsRaw, setTargetsRaw] = useState("");
  const [busy, setBusy] = useState(false);

  const load = async () => {
    try {
      const res = await api.cacheStats();
      setStats(res.stats);
      setPurges(res.recent_purges);
    } catch (e: any) {
      notify(e.message, true);
    }
  };

  useEffect(() => {
    load();
    const id = setInterval(load, 4000);
    return () => clearInterval(id);
  }, []);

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

  if (!stats) return <div className="text-sm text-zinc-400">{t("cacheLoading")}</div>;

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
        <h3 className="mb-3 text-sm font-semibold">{t("purgeHistory")}</h3>
        <div className="space-y-2 text-xs">
          {purges.length === 0 && <div className="text-zinc-500">{t("noPurges")}</div>}
          {purges.map((p, idx) => (
            <div
              key={idx}
              className="flex items-center justify-between rounded-lg border border-zinc-800 bg-zinc-950/60 px-3 py-2"
            >
              <div>
                <span className="rounded bg-zinc-800 px-1.5 py-0.5 font-mono uppercase text-sky-400">{p.kind}</span>
                <span className="ml-2 font-mono text-zinc-200">{p.targets.join(", ") || "*"}</span>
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
