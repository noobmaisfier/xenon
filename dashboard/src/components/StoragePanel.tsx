import React, { useEffect, useMemo, useState } from "react";
import {
  HardDrive,
  History,
  RotateCcw,
  ShieldAlert,
  FileText,
  RefreshCw,
  AlertTriangle,
  Eye,
  X,
  Search,
} from "lucide-react";
import { api } from "../api";
import { useI18n } from "../i18n";
import type {
  AuditEntry,
  ConfigVersion,
  ConfigVersionSummary,
  SecurityHourlyStat,
  StoreStats,
} from "../types";
import {
  TimeRangeFilter,
  DEFAULT_TIME_FILTER,
  computeTimeBounds,
  formatEventDateTime,
  type TimeFilterState,
} from "./TimeRangeFilter";

function formatBytes(bytes = 0): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`;
}

function sourceBadgeClass(source: string): string {
  switch (source) {
    case "rollback":
      return "border-amber-500/40 bg-amber-500/15 text-amber-300";
    case "api":
      return "border-sky-500/40 bg-sky-500/15 text-sky-300";
    case "sighup":
    case "file_watcher":
      return "border-purple-500/40 bg-purple-500/15 text-purple-300";
    default:
      return "border-zinc-600 bg-zinc-800 text-zinc-300";
  }
}

export const StoragePanel: React.FC<{
  notify: (msg: string, err?: boolean) => void;
  paused: boolean;
}> = ({ notify, paused }) => {
  const { t } = useI18n();
  const [status, setStatus] = useState<StoreStats | null>(null);
  const [versions, setVersions] = useState<ConfigVersionSummary[]>([]);
  const [audit, setAudit] = useState<AuditEntry[]>([]);
  const [stats, setStats] = useState<SecurityHourlyStat[]>([]);
  const [loading, setLoading] = useState(true);

  const [selectedVersion, setSelectedVersion] = useState<ConfigVersion | null>(null);
  const [loadingVersion, setLoadingVersion] = useState(false);
  const [rollingBackId, setRollingBackId] = useState<number | null>(null);
  const [confirmRollbackId, setConfirmRollbackId] = useState<number | null>(null);

  const [auditSearch, setAuditSearch] = useState("");
  const [auditActionFilter, setAuditActionFilter] = useState("");
  const [knownAuditActions, setKnownAuditActions] = useState<string[]>([]);
  const [auditTimeFilter, setAuditTimeFilter] = useState<TimeFilterState>(DEFAULT_TIME_FILTER);

  const [statsKind, setStatsKind] = useState<string>("");
  const [statsHours, setStatsHours] = useState<number>(24);

  const loadAll = async () => {
    try {
      const bounds = computeTimeBounds(auditTimeFilter);
      const [st, hist, aud, sec] = await Promise.all([
        api.storageStatus(),
        api.configHistory(100),
        api.auditLog({
          action: auditActionFilter || undefined,
          limit: 200,
          since: bounds.since,
          until: bounds.until,
        }),
        api.securityStats({
          kind: statsKind || undefined,
          hours: statsHours,
        }),
      ]);
      const audEntries = aud.entries ?? [];
      setStatus(st);
      setVersions(hist.versions ?? []);
      setAudit(audEntries);
      setKnownAuditActions((prev) => {
        const next = new Set(prev);
        for (const a of audEntries) next.add(a.action);
        if (auditActionFilter) next.add(auditActionFilter);
        return Array.from(next).sort();
      });
      setStats(sec.stats ?? []);
    } catch (e: any) {
      notify(e.message, true);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadAll();
    if (paused) return;
    const id = setInterval(loadAll, 5000);
    return () => clearInterval(id);
  }, [paused, auditActionFilter, auditTimeFilter, statsKind, statsHours]);

  const inspectVersion = async (id: number) => {
    setConfirmRollbackId(null);
    setLoadingVersion(true);
    try {
      const v = await api.configVersion(id);
      setSelectedVersion(v);
    } catch (e: any) {
      notify(e.message, true);
    } finally {
      setLoadingVersion(false);
    }
  };

  const handleRollback = async (id: number) => {
    setRollingBackId(id);
    try {
      const res = await api.rollbackConfig(id);
      notify(t("storageRollbackOk", { id, gen: res.generation }));
      setConfirmRollbackId(null);
      setSelectedVersion(null);
      await loadAll();
    } catch (e: any) {
      notify(e.message, true);
    } finally {
      setRollingBackId(null);
    }
  };

  const filteredAudit = useMemo(() => {
    const q = auditSearch.trim().toLowerCase();
    if (!q) return audit;
    return audit.filter((a) =>
      `${a.actor} ${a.action} ${a.target} ${a.details_json}`.toLowerCase().includes(q)
    );
  }, [audit, auditSearch]);

  const aggregatedStats = useMemo(() => {
    const map = new Map<
      string,
      { kind: string; key_id: string; category: string; mode: string; route_id: string; count: number }
    >();
    for (const row of stats) {
      const k = `${row.kind}|${row.key_id}|${row.category}|${row.mode}|${row.route_id}`;
      const existing = map.get(k);
      if (existing) {
        existing.count += row.count;
      } else {
        map.set(k, {
          kind: row.kind,
          key_id: row.key_id,
          category: row.category,
          mode: row.mode,
          route_id: row.route_id,
          count: row.count,
        });
      }
    }
    return Array.from(map.values()).sort((a, b) => b.count - a.count).slice(0, 50);
  }, [stats]);

  const eventCapPct = useMemo(() => {
    if (!status?.max_security_events) return 0;
    return Math.min(100, ((status.security_events ?? 0) / status.max_security_events) * 100);
  }, [status]);

  if (loading && !status) {
    return <div className="text-xs text-zinc-500">{t("loading")}</div>;
  }

  if (status && !status.enabled) {
    return (
      <div className="rounded-xl border border-amber-500/30 bg-amber-500/10 p-6 text-sm text-amber-200">
        <div className="flex items-center gap-2 font-semibold">
          <HardDrive className="h-4 w-4" />
          {t("storageDisabledTitle")}
        </div>
        <p className="mt-1 text-xs text-amber-200/80">{t("storageDisabledDesc")}</p>
      </div>
    );
  }

  const selectedHasRedacted = selectedVersion?.yaml_body.includes("<redacted>") ?? false;

  return (
    <div className="space-y-6">
      {/* KPI Overview */}
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-5">
        <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
          <div className="text-xs text-zinc-400">{t("storageDbSize")}</div>
          <div className="mt-1 text-xl font-bold font-mono text-sky-400">
            {formatBytes(status?.db_bytes)}
          </div>
          <div className="text-[11px] text-zinc-500">
            WAL: {formatBytes(status?.wal_bytes)}
          </div>
        </div>
        <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
          <div className="text-xs text-zinc-400">{t("storageConfigVersions")}</div>
          <div className="mt-1 text-xl font-bold font-mono">
            {status?.config_versions ?? 0}
          </div>
          <div className="text-[11px] text-zinc-500">
            {t("storageMaxLabel", { max: status?.config_history_limit ?? 0 })}
          </div>
        </div>
        <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
          <div className="text-xs text-zinc-400">{t("storageSecurityEvents")}</div>
          <div className="mt-1 text-xl font-bold font-mono">
            {status?.security_events ?? 0}
          </div>
          <div className="mt-1 h-1.5 w-full overflow-hidden rounded-full bg-zinc-800">
            <div
              className={`h-full transition-all ${
                eventCapPct > 85 ? "bg-rose-500" : eventCapPct > 60 ? "bg-amber-400" : "bg-emerald-400"
              }`}
              style={{ width: `${eventCapPct}%` }}
            />
          </div>
          <div className="mt-0.5 text-[11px] text-zinc-500">
            {status?.retention_days ?? 7}d · max {status?.max_security_events ?? 0}
          </div>
        </div>
        <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
          <div className="text-xs text-zinc-400">{t("storageAuditEntries")}</div>
          <div className="mt-1 text-xl font-bold font-mono">
            {status?.audit_entries ?? 0}
          </div>
          <div className="text-[11px] text-zinc-500">
            TS: {status?.timeseries_rows ?? 0} · Stats: {status?.hourly_stat_rows ?? 0}
          </div>
        </div>
        <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
          <div className="text-xs text-zinc-400">{t("storageDroppedWrites")}</div>
          <div
            className={`mt-1 text-xl font-bold font-mono ${
              (status?.dropped_events ?? 0) > 0 ? "text-rose-400" : "text-emerald-400"
            }`}
          >
            {status?.dropped_events ?? 0}
          </div>
          <div className="truncate font-mono text-[11px] text-zinc-500" title={status?.db_path}>
            {status?.db_path ?? ""}
          </div>
        </div>
      </div>

      {/* Config History & Rollback */}
      <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="flex items-center gap-2 text-sm font-semibold">
              <History className="h-4 w-4 text-sky-400" />
              {t("storageHistoryTitle", { count: versions.length })}
            </h3>
            <p className="text-xs text-zinc-400">{t("storageHistoryDesc")}</p>
          </div>
          <button
            type="button"
            onClick={loadAll}
            className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-700 bg-zinc-800 px-3 py-1.5 text-xs hover:bg-zinc-700"
          >
            <RefreshCw className="h-3.5 w-3.5" /> {t("storageRefresh")}
          </button>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-zinc-800 text-[11px] uppercase text-zinc-400">
              <tr>
                <th className="px-3 py-2">ID</th>
                <th className="px-3 py-2">{t("storageColTime")}</th>
                <th className="px-3 py-2">{t("storageColSource")}</th>
                <th className="px-3 py-2">{t("storageColActor")}</th>
                <th className="px-3 py-2">Gen</th>
                <th className="px-3 py-2">SHA-256</th>
                <th className="px-3 py-2">{t("storageColComment")}</th>
                <th className="px-3 py-2 text-right">{t("storageColActions")}</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-zinc-800/70">
              {versions.length === 0 ? (
                <tr>
                  <td colSpan={8} className="px-3 py-6 text-center text-zinc-500">
                    {t("storageNoVersions")}
                  </td>
                </tr>
              ) : (
                versions.map((v, idx) => (
                  <tr key={v.id} className="hover:bg-zinc-800/30">
                    <td className="px-3 py-2 font-mono font-semibold text-zinc-200 whitespace-nowrap">
                      #{v.id}
                      {idx === 0 && (
                        <span className="ml-1.5 rounded bg-emerald-500/15 px-1.5 py-0.5 text-[10px] font-medium text-emerald-400">
                          {t("storageLatestBadge")}
                        </span>
                      )}
                      {v.has_redacted_secrets && (
                        <span
                          title={t("storageRedactedWarning")}
                          className="ml-1.5 rounded border border-amber-500/30 bg-amber-500/10 px-1.5 py-0.5 text-[10px] font-medium text-amber-300"
                        >
                          {t("storageRedactedBadge")}
                        </span>
                      )}
                    </td>
                    <td className="px-3 py-2 font-mono text-[11px] text-zinc-400 whitespace-nowrap">
                      {formatEventDateTime(new Date(v.created_at).toISOString())}
                    </td>
                    <td className="px-3 py-2">
                      <span
                        className={`inline-flex rounded border px-1.5 py-0.5 font-mono text-[10px] ${sourceBadgeClass(
                          v.source
                        )}`}
                      >
                        {v.source}
                      </span>
                    </td>
                    <td className="px-3 py-2 font-mono text-zinc-300">{v.actor}</td>
                    <td className="px-3 py-2 font-mono text-zinc-400">#{v.generation}</td>
                    <td className="px-3 py-2 font-mono text-[11px] text-zinc-500">
                      {v.sha256.slice(0, 12)}
                    </td>
                    <td className="px-3 py-2 text-zinc-400">{v.comment ?? "—"}</td>
                    <td className="px-3 py-2 text-right whitespace-nowrap">
                      <button
                        type="button"
                        onClick={() => inspectVersion(v.id)}
                        disabled={loadingVersion}
                        className="mr-1.5 inline-flex items-center gap-1 rounded border border-zinc-700 bg-zinc-800 px-2 py-1 text-[11px] text-zinc-200 hover:bg-zinc-700 disabled:opacity-50"
                      >
                        <Eye className="h-3 w-3" /> {t("storageInspect")}
                      </button>
                      {idx > 0 &&
                        (confirmRollbackId === v.id ? (
                          <span className="inline-flex items-center gap-1">
                            <button
                              type="button"
                              onClick={() => handleRollback(v.id)}
                              disabled={rollingBackId === v.id}
                              className="inline-flex items-center gap-1 rounded bg-amber-500 px-2 py-1 text-[11px] font-semibold text-zinc-950 hover:bg-amber-400 disabled:opacity-50"
                            >
                              <RotateCcw className="h-3 w-3" /> {t("storageConfirm")}
                            </button>
                            <button
                              type="button"
                              onClick={() => setConfirmRollbackId(null)}
                              className="rounded border border-zinc-700 bg-zinc-800 px-2 py-1 text-[11px] text-zinc-300 hover:bg-zinc-700"
                            >
                              {t("cancel")}
                            </button>
                          </span>
                        ) : (
                          <button
                            type="button"
                            onClick={() => setConfirmRollbackId(v.id)}
                            disabled={rollingBackId === v.id || v.has_redacted_secrets}
                            title={v.has_redacted_secrets ? t("storageRedactedWarning") : undefined}
                            className="inline-flex items-center gap-1 rounded border border-amber-500/40 bg-amber-500/15 px-2 py-1 text-[11px] text-amber-300 hover:bg-amber-500/25 disabled:cursor-not-allowed disabled:opacity-40"
                          >
                            <RotateCcw className="h-3 w-3" /> {t("storageRollback")}
                          </button>
                        ))}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

        {/* Inline snapshot viewer */}
        {selectedVersion && (
          <div className="mt-4 rounded-xl border border-zinc-700 bg-zinc-950 p-4">
            <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-xs font-semibold text-zinc-200">
                <span>
                  {t("storageSnapshotTitle", { id: selectedVersion.id })} · {selectedVersion.source} ·{" "}
                  {selectedVersion.actor}
                </span>
              </div>
              <div className="flex items-center gap-2">
                {!selectedHasRedacted && versions[0]?.id !== selectedVersion.id &&
                  (confirmRollbackId === selectedVersion.id ? (
                    <span className="inline-flex items-center gap-1.5">
                      <button
                        type="button"
                        onClick={() => handleRollback(selectedVersion.id)}
                        disabled={rollingBackId === selectedVersion.id}
                        className="inline-flex items-center gap-1 rounded-lg bg-amber-500 px-3 py-1 text-xs font-semibold text-zinc-950 hover:bg-amber-400 disabled:opacity-50"
                      >
                        <RotateCcw className="h-3 w-3" /> {t("storageConfirmRollback")}
                      </button>
                      <button
                        type="button"
                        onClick={() => setConfirmRollbackId(null)}
                        className="rounded-lg border border-zinc-700 bg-zinc-800 px-2.5 py-1 text-xs text-zinc-300 hover:bg-zinc-700"
                      >
                        {t("cancel")}
                      </button>
                    </span>
                  ) : (
                    <button
                      type="button"
                      onClick={() => setConfirmRollbackId(selectedVersion.id)}
                      disabled={rollingBackId === selectedVersion.id}
                      className="inline-flex items-center gap-1 rounded-lg bg-amber-500 px-3 py-1 text-xs font-semibold text-zinc-950 hover:bg-amber-400 disabled:opacity-50"
                    >
                      <RotateCcw className="h-3 w-3" /> {t("storageRollback")}
                    </button>
                  ))}
                <button
                  type="button"
                  onClick={() => setSelectedVersion(null)}
                  className="rounded border border-zinc-700 p-1 text-zinc-400 hover:bg-zinc-800 hover:text-zinc-100"
                >
                  <X className="h-3.5 w-3.5" />
                </button>
              </div>
            </div>
            {selectedHasRedacted && (
              <div className="mb-2 flex items-start gap-2 rounded-lg border border-amber-500/30 bg-amber-500/10 p-2.5 text-[11px] text-amber-200">
                <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                <span>{t("storageRedactedWarning")}</span>
              </div>
            )}
            <pre className="max-h-96 overflow-auto rounded-lg border border-zinc-800 bg-zinc-900/80 p-3 font-mono text-[11px] text-zinc-200">
              {selectedVersion.yaml_body}
            </pre>
          </div>
        )}
      </div>

      {/* Security Hourly Aggregates (for WAF FP tuning) */}
      <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="flex items-center gap-2 text-sm font-semibold">
              <ShieldAlert className="h-4 w-4 text-rose-400" />
              {t("storageHourlyStatsTitle")}
            </h3>
            <p className="text-xs text-zinc-400">{t("storageHourlyStatsDesc")}</p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <select
              value={statsKind}
              onChange={(e) => setStatsKind(e.target.value)}
              className="rounded-lg border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-xs text-zinc-200"
            >
              <option value="">{t("filterAll")}</option>
              <option value="waf">waf</option>
              <option value="bot">bot</option>
              <option value="ip_acl">ip_acl</option>
            </select>
            <select
              value={statsHours}
              onChange={(e) => setStatsHours(Number(e.target.value))}
              className="rounded-lg border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-xs text-zinc-200"
            >
              <option value={24}>24h</option>
              <option value={168}>7d</option>
              <option value={720}>30d</option>
            </select>
          </div>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-zinc-800 text-[11px] uppercase text-zinc-400">
              <tr>
                <th className="px-3 py-2">{t("storageColKind")}</th>
                <th className="px-3 py-2">{t("storageColRuleAction")}</th>
                <th className="px-3 py-2">{t("colCategory")}</th>
                <th className="px-3 py-2">{t("colMode")}</th>
                <th className="px-3 py-2">Route</th>
                <th className="px-3 py-2 text-right">{t("storageColCount")}</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-zinc-800/70">
              {aggregatedStats.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-3 py-6 text-center text-zinc-500">
                    {t("storageNoStats")}
                  </td>
                </tr>
              ) : (
                aggregatedStats.map((row, idx) => (
                  <tr key={idx} className="hover:bg-zinc-800/30">
                    <td className="px-3 py-1.5 font-mono text-[11px] text-sky-400">{row.kind}</td>
                    <td className="px-3 py-1.5 font-mono font-semibold text-zinc-200">
                      {row.key_id}
                    </td>
                    <td className="px-3 py-1.5 text-zinc-400">{row.category || "—"}</td>
                    <td className="px-3 py-1.5 font-mono text-zinc-300">{row.mode}</td>
                    <td className="px-3 py-1.5 font-mono text-zinc-400">{row.route_id || "—"}</td>
                    <td className="px-3 py-1.5 text-right font-mono font-semibold text-amber-300">
                      {row.count}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Admin Audit Log */}
      <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="flex items-center gap-2 text-sm font-semibold">
              <FileText className="h-4 w-4 text-emerald-400" />
              {t("storageAuditTitle", { count: filteredAudit.length })}
            </h3>
            <p className="text-xs text-zinc-400">{t("storageAuditDesc")}</p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <TimeRangeFilter value={auditTimeFilter} onChange={setAuditTimeFilter} />
            <select
              value={auditActionFilter}
              onChange={(e) => setAuditActionFilter(e.target.value)}
              className="rounded-lg border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-xs text-zinc-200"
            >
              <option value="">{t("filterAll")}</option>
              {knownAuditActions.map((act) => (
                <option key={act} value={act}>
                  {act}
                </option>
              ))}
            </select>
            <div className="relative">
              <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-zinc-500" />
              <input
                value={auditSearch}
                onChange={(e) => setAuditSearch(e.target.value)}
                placeholder={t("storageAuditSearchPlaceholder")}
                className="rounded-lg border border-zinc-700 bg-zinc-950 py-1.5 pl-8 pr-2.5 text-xs text-zinc-100"
              />
            </div>
          </div>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-zinc-800 text-[11px] uppercase text-zinc-400">
              <tr>
                <th className="px-3 py-2">{t("storageColTime")}</th>
                <th className="px-3 py-2">{t("storageColActor")}</th>
                <th className="px-3 py-2">{t("storageColAction")}</th>
                <th className="px-3 py-2">{t("storageColTarget")}</th>
                <th className="px-3 py-2">{t("storageColDetails")}</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-zinc-800/70">
              {filteredAudit.length === 0 ? (
                <tr>
                  <td colSpan={5} className="px-3 py-6 text-center text-zinc-500">
                    {t("storageNoAudit")}
                  </td>
                </tr>
              ) : (
                filteredAudit.map((entry) => (
                  <tr key={entry.id} className="hover:bg-zinc-800/30">
                    <td className="px-3 py-1.5 font-mono text-[11px] text-zinc-400 whitespace-nowrap">
                      {formatEventDateTime(new Date(entry.ts_ms).toISOString())}
                    </td>
                    <td className="px-3 py-1.5 font-mono text-zinc-200">{entry.actor}</td>
                    <td className="px-3 py-1.5 font-mono text-sky-400">{entry.action}</td>
                    <td className="px-3 py-1.5 font-mono text-zinc-300">{entry.target || "—"}</td>
                    <td
                      className="max-w-md truncate px-3 py-1.5 font-mono text-[11px] text-zinc-500"
                      title={entry.details_json}
                    >
                      {entry.details_json}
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
