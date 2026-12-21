import React, { useEffect, useMemo, useState } from "react";
import * as Switch from "@radix-ui/react-switch";
import * as Dialog from "@radix-ui/react-dialog";
import { ShieldAlert, ShieldCheck, Plus, Trash2, CheckCircle2, Eye, Ban, PowerOff, ListFilter, Search, RotateCcw } from "lucide-react";
import { api } from "../api";
import { useI18n } from "../i18n";
import type {
  CategoryMode,
  CrsRuleInfo,
  CustomRule,
  WafCategories,
  WafConfig,
  WafEventRecord,
  WafMetricsSummary,
} from "../types";
import { WafCategoryPage, type CategoryMetaItem } from "./WafCategoryPage";
import { WafCharts } from "./WafCharts";
import {
  TimeRangeFilter,
  DEFAULT_TIME_FILTER,
  computeTimeBounds,
  matchesTimeBounds,
  formatEventTime,
  formatEventDateTime,
  type TimeFilterState,
} from "./TimeRangeFilter";

const CATEGORY_META: CategoryMetaItem[] = [
  { key: "xss", labelKey: "cat_xss_label", crs: "CRS 941", hintKey: "cat_xss_hint" },
  { key: "sqli", labelKey: "cat_sqli_label", crs: "CRS 942", hintKey: "cat_sqli_hint" },
  { key: "rce_native", labelKey: "cat_rce_native_label", crs: "CRS 932", hintKey: "cat_rce_native_hint" },
  { key: "os_file_access", labelKey: "cat_os_file_access_label", crs: "CRS 930", hintKey: "cat_os_file_access_hint" },
  { key: "rfi", labelKey: "cat_rfi_label", crs: "CRS 931", hintKey: "cat_rfi_hint" },
  { key: "protocol_enforcement", labelKey: "cat_protocol_enforcement_label", crs: "CRS 920", hintKey: "cat_protocol_enforcement_hint" },
  { key: "generic_nodejs", labelKey: "cat_generic_nodejs_label", crs: "CRS 934", hintKey: "cat_generic_nodejs_hint" },
  { key: "session_fixation", labelKey: "cat_session_fixation_label", crs: "CRS 943", hintKey: "cat_session_fixation_hint" },
  { key: "php", labelKey: "cat_php_label", crs: "CRS 933", hintKey: "cat_php_hint" },
  { key: "java", labelKey: "cat_java_label", crs: "CRS 944", hintKey: "cat_java_hint" },
  { key: "nosql_mongodb", labelKey: "cat_nosql_mongodb_label", crs: "942290", hintKey: "cat_nosql_mongodb_hint" },
  { key: "header_injection", labelKey: "cat_header_injection_label", crs: "CRS 921", hintKey: "cat_header_injection_hint" },
];

export const WafPanel: React.FC<{ notify: (msg: string, err?: boolean) => void; paused?: boolean }> = ({
  notify,
  paused = false,
}) => {
  const { t } = useI18n();
  const [cfg, setCfg] = useState<WafConfig | null>(null);
  const [wafSummary, setWafSummary] = useState<WafMetricsSummary | null>(null);
  const [crsRules, setCrsRules] = useState<CrsRuleInfo[]>([]);
  const [events, setEvents] = useState<WafEventRecord[]>([]);
  const [filterMode, setFilterMode] = useState<"all" | "blocked" | "monitored">("all");
  const [eventSearch, setEventSearch] = useState("");
  const [eventCategoryFilter, setEventCategoryFilter] = useState("all");
  const [eventMethodFilter, setEventMethodFilter] = useState("all");
  const [eventTimeFilter, setEventTimeFilter] = useState<TimeFilterState>(DEFAULT_TIME_FILTER);
  const [saving, setSaving] = useState(false);

  // Active category detail page (null = WAF overview)
  const [activeCategoryKey, setActiveCategoryKey] = useState<keyof WafCategories | null>(null);

  // New exclusion form
  const [exclPath, setExclPath] = useState("");
  const [exclName, setExclName] = useState("");

  // New custom YAML rule dialog
  const [ruleOpen, setRuleOpen] = useState(false);
  const [newRuleName, setNewRuleName] = useState("");
  const [newRulePathRegex, setNewRulePathRegex] = useState("");
  const [newRuleAction, setNewRuleAction] = useState<"block" | "monitor">("block");
  const [loadError, setLoadError] = useState<string | null>(null);

  const load = async () => {
    try {
      const [st, rulesRes] = await Promise.all([
        api.wafStatus(),
        api.wafRules().catch(() => ({ rules: [] })),
      ]);
      setCfg(st.config);
      setWafSummary(st.summary ?? null);
      setCrsRules(rulesRes.rules);
      setLoadError(null);
    } catch (e: any) {
      setLoadError(e?.message || "Failed to load WAF status");
      notify(e.message, true);
    }
  };

  const fetchEvents = () => {
    const bounds = computeTimeBounds(eventTimeFilter);
    api.wafEvents(300, bounds.since, bounds.until).then(setEvents).catch(() => {});
  };

  useEffect(() => {
    load();
  }, []);

  useEffect(() => {
    fetchEvents();
    if (paused) return;
    const id = setInterval(() => {
      if (document.hidden) return;
      fetchEvents();
      api
        .wafStatus()
        .then((st) => setWafSummary(st.summary ?? null))
        .catch(() => {});
    }, 4000);
    return () => clearInterval(id);
  }, [paused, eventTimeFilter]);

  const saveWaf = async (next: WafConfig) => {
    setSaving(true);
    try {
      const res = await api.updateWafConfig(next);
      setCfg(next);
      const rulesRes = await api.wafRules().catch(() => ({ rules: crsRules }));
      setCrsRules(rulesRes.rules);
      notify(t("wafUpdated", { gen: res.generation }));
    } catch (e: any) {
      notify(t("wafValidationErr", { err: e.message }), true);
    } finally {
      setSaving(false);
    }
  };

  const validateOnly = async () => {
    if (!cfg) return;
    try {
      await api.validateWafConfig(cfg);
      notify(t("wafSyntaxValid"));
    } catch (e: any) {
      notify(t("wafSyntaxInvalid", { err: e.message }), true);
    }
  };

  const ruleCountsByCat = useMemo(() => {
    const counts: Record<string, number> = {};
    for (const r of crsRules) {
      counts[r.category] = (counts[r.category] || 0) + 1;
    }
    return counts;
  }, [crsRules]);

  const overrideCountsByCat = useMemo(() => {
    const counts: Record<string, number> = {};
    const ovs = cfg?.rule_overrides ?? {};
    for (const r of crsRules) {
      if (ovs[r.id]) {
        counts[r.category] = (counts[r.category] || 0) + 1;
      }
    }
    return counts;
  }, [crsRules, cfg?.rule_overrides]);

  const eventCategories = useMemo(
    () => Array.from(new Set(events.map((e) => e.category).filter(Boolean))).sort(),
    [events]
  );
  const eventMethods = useMemo(
    () => Array.from(new Set(events.map((e) => e.method).filter(Boolean))).sort(),
    [events]
  );
  const hasEventFilters =
    filterMode !== "all" ||
    eventCategoryFilter !== "all" ||
    eventMethodFilter !== "all" ||
    eventTimeFilter.preset !== "all" ||
    eventSearch.trim() !== "";

  const filteredEvents = useMemo(() => {
    const q = eventSearch.trim().toLowerCase();
    const bounds = computeTimeBounds(eventTimeFilter);
    return events.filter((e) => {
      if (!matchesTimeBounds(e.timestamp, bounds)) return false;
      if (filterMode !== "all" && e.mode !== filterMode) return false;
      if (eventCategoryFilter !== "all" && e.category !== eventCategoryFilter) return false;
      if (eventMethodFilter !== "all" && e.method !== eventMethodFilter) return false;
      if (q) {
        const hay = `${e.client_ip} ${e.uri} ${e.rule_id} ${e.category} ${e.message}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [events, filterMode, eventCategoryFilter, eventMethodFilter, eventSearch, eventTimeFilter]);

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
    return <div className="text-sm text-zinc-400">{t("wafLoading")}</div>;
  }

  const ruleOverrides = cfg.rule_overrides ?? {};

  const setRuleOverride = (ruleId: string, mode: CategoryMode | null) => {
    const nextOverrides = { ...ruleOverrides };
    if (mode === null) {
      delete nextOverrides[ruleId];
    } else {
      nextOverrides[ruleId] = mode;
    }
    setCfg({ ...cfg, rule_overrides: nextOverrides });
  };

  const resetCategoryOverrides = (cat: keyof WafCategories) => {
    const idsInCat = new Set(crsRules.filter((r) => r.category === cat).map((r) => r.id));
    const nextOverrides: Record<string, CategoryMode> = {};
    for (const [id, m] of Object.entries(ruleOverrides)) {
      if (!idsInCat.has(id)) nextOverrides[id] = m;
    }
    setCfg({ ...cfg, rule_overrides: nextOverrides });
  };

  const setCategoryMode = (key: keyof WafCategories, mode: CategoryMode) => {
    const next: WafConfig = { ...cfg, categories: { ...cfg.categories, [key]: mode } };
    setCfg(next);
  };

  const activeCategoryMeta = activeCategoryKey
    ? CATEGORY_META.find((c) => c.key === activeCategoryKey)
    : undefined;

  if (activeCategoryMeta) {
    return (
      <WafCategoryPage
        category={activeCategoryMeta}
        cfg={cfg}
        rules={crsRules}
        events={events}
        saving={saving}
        onBack={() => setActiveCategoryKey(null)}
        onSetCategoryMode={setCategoryMode}
        onSetRuleOverride={setRuleOverride}
        onResetCategoryOverrides={resetCategoryOverrides}
        onApply={() => saveWaf(cfg)}
      />
    );
  }

  const addExclusion = () => {
    if (!exclPath.trim()) return;
    const next: WafConfig = {
      ...cfg,
      exclusions: [
        ...cfg.exclusions,
        {
          name: exclName.trim() || `exclude_${cfg.exclusions.length + 1}`,
          path_prefix: exclPath.trim(),
          methods: [],
          action: "bypass_all",
          disable_rules: [],
        },
      ],
    };
    setCfg(next);
    setExclName("");
    setExclPath("");
  };

  const addCustomRule = () => {
    if (!newRuleName.trim() || !newRulePathRegex.trim()) return;
    const maxId = cfg.custom_rules.reduce((m, r) => Math.max(m, r.id), 100000);
    const rule: CustomRule = {
      id: maxId + 1,
      name: newRuleName.trim(),
      enabled: true,
      phase: "before_crs",
      action: newRuleAction,
      status: 403,
      match: {
        path_regex: newRulePathRegex.trim(),
        methods: [],
        ip_cidrs: [],
      },
    };
    setCfg({ ...cfg, custom_rules: [...cfg.custom_rules, rule] });
    setNewRuleName("");
    setNewRulePathRegex("");
    setRuleOpen(false);
  };

  return (
    <div className="space-y-6">
      {/* Header controls */}
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-zinc-800 bg-zinc-900/70 p-4">
        <div className="flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-sky-500/15 text-sky-400">
            <ShieldCheck className="h-5 w-5" />
          </div>
          <div>
            <h2 className="text-base font-semibold">{t("wafTitle")}</h2>
            <p className="text-xs text-zinc-400">
              {t("wafSubtitle", { level: cfg.paranoia_level, kb: (cfg.max_body_bytes / 1024).toFixed(0) })}
            </p>
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-3">
          <label className="flex items-center gap-2 text-xs text-zinc-300">
            <span>{t("wafEnabled")}</span>
            <Switch.Root
              checked={cfg.enabled}
              onCheckedChange={(v) => setCfg({ ...cfg, enabled: v })}
              className="relative h-6 w-11 rounded-full bg-zinc-700 transition data-[state=checked]:bg-emerald-500"
            >
              <Switch.Thumb className="block h-5 w-5 translate-x-0.5 rounded-full bg-white transition data-[state=checked]:translate-x-5" />
            </Switch.Root>
          </label>
          <button
            onClick={validateOnly}
            className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-700 bg-zinc-800 px-3 py-1.5 text-xs font-medium hover:bg-zinc-700"
          >
            <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400" />
            {t("testSyntax")}
          </button>
          <button
            disabled={saving}
            onClick={() => saveWaf(cfg)}
            className="inline-flex items-center gap-1.5 rounded-lg bg-sky-500 px-4 py-1.5 text-xs font-semibold text-zinc-950 hover:bg-sky-400 disabled:opacity-50"
          >
            {saving ? t("applying") : t("applyHotReload")}
          </button>
        </div>
      </div>

      {/* WAF General Engine & Paranoia Settings */}
      <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-sm font-semibold text-zinc-200">{t("wafGeneralSettings")}</h3>
          <span className="text-[11px] text-zinc-500">{t("wafParanoiaHint")}</span>
        </div>
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-5 text-xs">
          <div>
            <label className="mb-1.5 block text-[11px] text-zinc-400">
              {t("wafParanoiaLevel")}
            </label>
            <div className="grid grid-cols-4 gap-1 rounded-lg bg-zinc-950 p-1">
              {[1, 2, 3, 4].map((pl) => (
                <button
                  key={pl}
                  type="button"
                  onClick={() => setCfg({ ...cfg, paranoia_level: pl })}
                  className={`rounded py-1 font-mono font-semibold transition ${
                    cfg.paranoia_level === pl
                      ? "bg-sky-500/20 text-sky-300 border border-sky-500/40"
                      : "text-zinc-400 hover:text-zinc-200"
                  }`}
                >
                  PL{pl}
                </button>
              ))}
            </div>
          </div>

          <div>
            <label className="mb-1.5 block text-[11px] text-zinc-400">
              {t("wafInboundThreshold")}
            </label>
            <input
              type="number"
              min={1}
              max={100}
              value={cfg.anomaly_threshold_inbound}
              onChange={(e) =>
                setCfg({
                  ...cfg,
                  anomaly_threshold_inbound: Math.max(1, Number(e.target.value) || 5),
                })
              }
              className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 font-mono"
            />
          </div>

          <div>
            <label className="mb-1.5 block text-[11px] text-zinc-400">
              {t("wafOutboundThreshold")}
            </label>
            <input
              type="number"
              min={1}
              max={100}
              value={cfg.anomaly_threshold_outbound}
              onChange={(e) =>
                setCfg({
                  ...cfg,
                  anomaly_threshold_outbound: Math.max(1, Number(e.target.value) || 4),
                })
              }
              className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 font-mono"
            />
          </div>

          <div>
            <label className="mb-1.5 block text-[11px] text-zinc-400">
              {t("wafMaxBodyKb")}
            </label>
            <input
              type="number"
              min={16}
              max={65536}
              value={Math.max(1, Math.round(cfg.max_body_bytes / 1024))}
              onChange={(e) =>
                setCfg({
                  ...cfg,
                  max_body_bytes: Math.max(16, Number(e.target.value) || 1024) * 1024,
                })
              }
              className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 font-mono"
            />
          </div>

          <div>
            <label className="mb-1.5 block text-[11px] text-zinc-400">
              {t("wafBlockStatus")}
            </label>
            <select
              value={cfg.block_status}
              onChange={(e) => setCfg({ ...cfg, block_status: Number(e.target.value) || 403 })}
              className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 font-mono"
            >
              <option value={403}>403 Forbidden</option>
              <option value={406}>406 Not Acceptable</option>
              <option value={429}>429 Too Many Requests</option>
              <option value={400}>400 Bad Request</option>
            </select>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-6 pt-1 text-xs">
          <label className="flex items-center gap-2 text-zinc-300">
            <Switch.Root
              checked={cfg.inspect_response_body}
              onCheckedChange={(v) => setCfg({ ...cfg, inspect_response_body: v })}
              className="relative h-5 w-9 rounded-full bg-zinc-700 data-[state=checked]:bg-sky-500"
            >
              <Switch.Thumb className="block h-4 w-4 translate-x-0.5 rounded-full bg-white transition data-[state=checked]:translate-x-4" />
            </Switch.Root>
            <span>{t("wafInspectResponseBody")}</span>
          </label>
          <label className="flex items-center gap-2 text-zinc-300">
            <Switch.Root
              checked={Boolean(cfg.skip_waf_on_cache_hit)}
              onCheckedChange={(v) => setCfg({ ...cfg, skip_waf_on_cache_hit: v })}
              className="relative h-5 w-9 rounded-full bg-zinc-700 data-[state=checked]:bg-emerald-500"
            >
              <Switch.Thumb className="block h-4 w-4 translate-x-0.5 rounded-full bg-white transition data-[state=checked]:translate-x-4" />
            </Switch.Root>
            <span>{t("wafSkipOnCacheHit")}</span>
          </label>
        </div>
      </div>

      {/* CRS Categories */}
      <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
        <h3 className="mb-3 text-sm font-semibold text-zinc-200">{t("crsCategoriesTitle")}</h3>
        <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
          {CATEGORY_META.map((item) => {
            const val = cfg.categories[item.key];
            const totalInCat = ruleCountsByCat[item.key] ?? 0;
            const ovInCat = overrideCountsByCat[item.key] ?? 0;
            return (
              <div
                key={item.key}
                className="flex flex-col justify-between gap-2.5 rounded-lg border border-zinc-800 bg-zinc-950/60 p-3"
              >
                <div>
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-semibold text-zinc-100">{t(item.labelKey)}</span>
                    <span className="rounded bg-zinc-800 px-1.5 py-0.5 font-mono text-[10px] text-zinc-400">
                      {item.crs}
                    </span>
                  </div>
                  <p className="mt-0.5 text-[11px] text-zinc-500">{t(item.hintKey)}</p>
                </div>
                <div className="space-y-2">
                  <div className="grid grid-cols-3 gap-1 rounded-md bg-zinc-900 p-1 text-[11px]">
                    {(["block", "monitor", "off"] as CategoryMode[]).map((mode) => {
                      const active = val === mode;
                      const cls =
                        mode === "block" && active
                          ? "bg-rose-500/20 text-rose-300 border border-rose-500/40"
                          : mode === "monitor" && active
                          ? "bg-amber-500/20 text-amber-300 border border-amber-500/40"
                          : mode === "off" && active
                          ? "bg-zinc-700 text-zinc-200 border border-zinc-600"
                          : "text-zinc-400 hover:text-zinc-200";
                      return (
                        <button
                          key={mode}
                          onClick={() => setCategoryMode(item.key, mode)}
                          className={`flex items-center justify-center gap-1 rounded py-1 font-medium capitalize ${cls}`}
                        >
                          {mode === "block" && <Ban className="h-3 w-3" />}
                          {mode === "monitor" && <Eye className="h-3 w-3" />}
                          {mode === "off" && <PowerOff className="h-3 w-3" />}
                          {mode}
                        </button>
                      );
                    })}
                  </div>
                  {totalInCat > 0 && (
                    <button
                      type="button"
                      onClick={() => setActiveCategoryKey(item.key)}
                      className="w-full flex items-center justify-between rounded-md border border-zinc-800 bg-zinc-900/80 px-2.5 py-1.5 text-[11px] font-medium text-sky-400 hover:border-sky-500/40 hover:bg-sky-500/10 transition"
                    >
                      <span className="inline-flex items-center gap-1.5">
                        <ListFilter className="h-3 w-3" />
                        {t("manageCategoryRules", { count: totalInCat })}
                      </span>
                      {ovInCat > 0 && (
                        <span className="rounded bg-amber-500/20 px-1.5 py-0.5 text-[10px] text-amber-300">
                          {t("overridesCount", { count: ovInCat })}
                        </span>
                      )}
                    </button>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      </div>

      {/* Monitoring Overrides + Custom Rules + Exclusions */}
      <div className="grid gap-4 lg:grid-cols-2">
        {/* Monitoring Overrides */}
        <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
          <h3 className="mb-1 text-sm font-semibold text-zinc-200">{t("monitoringOverridesTitle")}</h3>
          <p className="mb-3 text-xs text-zinc-400">{t("monitoringOverridesDesc")}</p>
          <div className="space-y-2">
            {cfg.monitoring_overrides.map((ov, idx) => (
              <div
                key={ov.name}
                className="flex items-center justify-between rounded-lg border border-zinc-800 bg-zinc-950/60 px-3 py-2"
              >
                <div>
                  <div className="text-xs font-semibold text-amber-300">{ov.name}</div>
                  <div className="font-mono text-[11px] text-zinc-400">
                    IDs: {ov.rule_ids.join(", ")}
                    {ov.content_types.length > 0 && ` · CT: ${ov.content_types.join(",")}`}
                  </div>
                </div>
                <Switch.Root
                  checked={ov.enabled}
                  onCheckedChange={(checked) => {
                    const next = [...cfg.monitoring_overrides];
                    next[idx] = { ...ov, enabled: checked };
                    setCfg({ ...cfg, monitoring_overrides: next });
                  }}
                  className="relative h-5 w-10 rounded-full bg-zinc-700 data-[state=checked]:bg-amber-500"
                >
                  <Switch.Thumb className="block h-4 w-4 translate-x-0.5 rounded-full bg-white transition data-[state=checked]:translate-x-5" />
                </Switch.Root>
              </div>
            ))}
          </div>
        </div>

        {/* Endpoint Exclusions */}
        <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
          <h3 className="mb-1 text-sm font-semibold text-zinc-200">{t("exclusionsTitle")}</h3>
          <p className="mb-3 text-xs text-zinc-400">{t("exclusionsDesc")}</p>
          <div className="mb-3 flex gap-2">
            <input
              value={exclName}
              onChange={(e) => setExclName(e.target.value)}
              placeholder={t("exclNamePlaceholder")}
              className="w-36 rounded-lg border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-xs"
            />
            <input
              value={exclPath}
              onChange={(e) => setExclPath(e.target.value)}
              placeholder={t("exclPathPlaceholder")}
              className="flex-1 rounded-lg border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-xs font-mono"
            />
            <button
              onClick={addExclusion}
              className="inline-flex items-center gap-1 rounded-lg bg-zinc-800 px-3 py-1.5 text-xs font-medium hover:bg-zinc-700"
            >
              <Plus className="h-3.5 w-3.5" /> {t("add")}
            </button>
          </div>
          <div className="space-y-2 max-h-48 overflow-y-auto">
            {cfg.exclusions.length === 0 && (
              <div className="text-xs text-zinc-500">{t("noExclusions")}</div>
            )}
            {cfg.exclusions.map((ex, i) => (
              <div
                key={`${ex.name}-${i}`}
                className="flex items-center justify-between rounded-lg border border-zinc-800 bg-zinc-950/60 px-3 py-2 text-xs"
              >
                <div>
                  <span className="font-semibold text-zinc-200">{ex.name}</span>
                  <span className="ml-2 font-mono text-sky-400">
                    {ex.path_exact || ex.path_prefix || ex.path_regex}
                  </span>
                </div>
                <button
                  onClick={() =>
                    setCfg({
                      ...cfg,
                      exclusions: cfg.exclusions.filter((_, idx) => idx !== i),
                    })
                  }
                  className="text-zinc-500 hover:text-rose-400"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                </button>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Custom Rules + Raw SecLang */}
      <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4 space-y-4">
        <div className="flex items-center justify-between">
          <div>
            <h3 className="text-sm font-semibold text-zinc-200">{t("customRulesTitle")}</h3>
            <p className="text-xs text-zinc-400">{t("customRulesDesc")}</p>
          </div>
          <Dialog.Root open={ruleOpen} onOpenChange={setRuleOpen}>
            <Dialog.Trigger asChild>
              <button className="inline-flex items-center gap-1.5 rounded-lg bg-zinc-800 px-3 py-1.5 text-xs font-medium hover:bg-zinc-700">
                <Plus className="h-3.5 w-3.5" /> {t("newSimpleRule")}
              </button>
            </Dialog.Trigger>
            <Dialog.Portal>
              <Dialog.Overlay className="fixed inset-0 bg-black/70" />
              <Dialog.Content className="fixed left-1/2 top-1/2 w-full max-w-md -translate-x-1/2 -translate-y-1/2 rounded-xl border border-zinc-800 bg-zinc-900 p-5 shadow-2xl">
                <Dialog.Title className="text-base font-semibold">{t("newWafRule")}</Dialog.Title>
                <div className="mt-4 space-y-3">
                  <input
                    value={newRuleName}
                    onChange={(e) => setNewRuleName(e.target.value)}
                    placeholder={t("ruleNamePlaceholder")}
                    className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 text-xs"
                  />
                  <input
                    value={newRulePathRegex}
                    onChange={(e) => setNewRulePathRegex(e.target.value)}
                    placeholder={t("ruleRegexPlaceholder")}
                    className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-xs"
                  />
                  <div className="flex gap-2 text-xs">
                    <button
                      onClick={() => setNewRuleAction("block")}
                      className={`flex-1 rounded-lg py-2 font-medium ${
                        newRuleAction === "block" ? "bg-rose-500/20 text-rose-300 border border-rose-500/40" : "bg-zinc-800"
                      }`}
                    >
                      {t("block403")}
                    </button>
                    <button
                      onClick={() => setNewRuleAction("monitor")}
                      className={`flex-1 rounded-lg py-2 font-medium ${
                        newRuleAction === "monitor" ? "bg-amber-500/20 text-amber-300 border border-amber-500/40" : "bg-zinc-800"
                      }`}
                    >
                      {t("monitor")}
                    </button>
                  </div>
                </div>
                <div className="mt-5 flex justify-end gap-2">
                  <Dialog.Close asChild>
                    <button className="rounded-lg px-3 py-1.5 text-xs text-zinc-400 hover:bg-zinc-800">
                      {t("cancel")}
                    </button>
                  </Dialog.Close>
                  <button
                    onClick={addCustomRule}
                    className="rounded-lg bg-sky-500 px-4 py-1.5 text-xs font-semibold text-zinc-950"
                  >
                    {t("add")}
                  </button>
                </div>
              </Dialog.Content>
            </Dialog.Portal>
          </Dialog.Root>
        </div>

        <div className="space-y-2">
          {cfg.custom_rules.map((r, i) => (
            <div
              key={r.id}
              className="flex items-center justify-between rounded-lg border border-zinc-800 bg-zinc-950/60 px-3 py-2 text-xs"
            >
              <div className="flex items-center gap-2">
                <span className="font-mono text-zinc-500">#{r.id}</span>
                <span className="font-semibold text-zinc-200">{r.name}</span>
                <span
                  className={`rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase ${
                    r.action === "block"
                      ? "bg-rose-500/20 text-rose-300"
                      : "bg-amber-500/20 text-amber-300"
                  }`}
                >
                  {r.action}
                </span>
                <span className="font-mono text-zinc-400">
                  {r.match.path_regex || r.match.path_prefix || r.match.path_exact}
                </span>
              </div>
              <button
                onClick={() =>
                  setCfg({
                    ...cfg,
                    custom_rules: cfg.custom_rules.filter((_, idx) => idx !== i),
                  })
                }
                className="text-zinc-500 hover:text-rose-400"
              >
                <Trash2 className="h-3.5 w-3.5" />
              </button>
            </div>
          ))}
        </div>

        <div>
          <label className="mb-1 block text-xs font-medium text-zinc-400">
            {t("seclangBeforeCrs")}
          </label>
          <textarea
            value={cfg.custom_seclang_before_crs}
            onChange={(e) => setCfg({ ...cfg, custom_seclang_before_crs: e.target.value })}
            rows={3}
            placeholder='SecRule REQUEST_HEADERS:User-Agent "@rx sqlmap" "id:101001,phase:1,deny,status:403,log"'
            className="w-full rounded-lg border border-zinc-800 bg-zinc-950 p-2.5 font-mono text-xs text-zinc-200"
          />
        </div>
      </div>

      {/* WAF Analytics Charts */}
      <WafCharts
        cfg={cfg}
        rules={crsRules}
        summary={wafSummary}
        onOpenCategory={(cat) => setActiveCategoryKey(cat)}
      />

      {/* Live WAF Events */}
      <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <ShieldAlert className="h-4 w-4 text-rose-400" />
            <h3 className="text-sm font-semibold">
              {t("recentWafEvents", { count: filteredEvents.length })}
            </h3>
          </div>
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <div className="relative">
              <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-zinc-500" />
              <input
                value={eventSearch}
                onChange={(e) => setEventSearch(e.target.value)}
                placeholder={t("wafEventsSearchPlaceholder")}
                className="w-56 rounded-lg border border-zinc-700 bg-zinc-950 py-1.5 pl-8 pr-2.5 text-xs focus:border-sky-500 focus:outline-none"
              />
            </div>
            <select
              value={eventCategoryFilter}
              onChange={(e) => setEventCategoryFilter(e.target.value)}
              className="rounded-lg border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-xs"
            >
              <option value="all">{t("allCategories")}</option>
              {eventCategories.map((c) => (
                <option key={c} value={c}>
                  {c}
                </option>
              ))}
            </select>
            <select
              value={eventMethodFilter}
              onChange={(e) => setEventMethodFilter(e.target.value)}
              className="rounded-lg border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-xs"
            >
              <option value="all">{t("allMethods")}</option>
              {eventMethods.map((m) => (
                <option key={m} value={m}>
                  {m}
                </option>
              ))}
            </select>
            <TimeRangeFilter value={eventTimeFilter} onChange={setEventTimeFilter} />
            <div className="flex gap-1 rounded-lg bg-zinc-950 p-1 text-xs">
              {(["all", "blocked", "monitored"] as const).map((m) => (
                <button
                  key={m}
                  onClick={() => setFilterMode(m)}
                  className={`rounded px-2.5 py-1 capitalize ${
                    filterMode === m ? "bg-zinc-800 text-zinc-100" : "text-zinc-400"
                  }`}
                >
                  {m === "all" ? t("filterAll") : m === "blocked" ? t("filterBlocked") : t("filterMonitored")}
                </button>
              ))}
            </div>
            {hasEventFilters && (
              <button
                type="button"
                onClick={() => {
                  setFilterMode("all");
                  setEventSearch("");
                  setEventCategoryFilter("all");
                  setEventMethodFilter("all");
                  setEventTimeFilter(DEFAULT_TIME_FILTER);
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
                <th className="px-3 py-2">{t("colMode")}</th>
                <th className="px-3 py-2">{t("colRuleId")}</th>
                <th className="px-3 py-2">{t("colCategory")}</th>
                <th className="px-3 py-2">{t("colRequest")}</th>
                <th className="px-3 py-2">{t("colIp")}</th>
                <th className="px-3 py-2">{t("colMessage")}</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-zinc-800/70">
              {filteredEvents.length === 0 ? (
                <tr>
                  <td colSpan={7} className="px-3 py-6 text-center text-zinc-500">
                    {events.length === 0 ? t("noWafEvents") : t("noMatchingEvents")}
                  </td>
                </tr>
              ) : (
                filteredEvents.map((ev, idx) => (
                  <tr key={`${ev.request_id}-${ev.rule_id}-${idx}`} className="hover:bg-zinc-800/30">
                    <td
                      className="px-3 py-2 font-mono text-[11px] text-zinc-400 whitespace-nowrap"
                      title={formatEventDateTime(ev.timestamp)}
                    >
                      {formatEventTime(ev.timestamp)}
                    </td>
                    <td className="px-3 py-2">
                      <span
                        className={`rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase ${
                          ev.mode === "blocked"
                            ? "bg-rose-500/20 text-rose-300"
                            : "bg-amber-500/20 text-amber-300"
                        }`}
                      >
                        {ev.mode}
                      </span>
                    </td>
                    <td className="px-3 py-2 font-mono">
                      <button
                        type="button"
                        onClick={() => setEventSearch(String(ev.rule_id))}
                        title={t("clickToFilter")}
                        className="text-sky-400 hover:underline"
                      >
                        {ev.rule_id}
                      </button>
                    </td>
                    <td className="px-3 py-2 text-zinc-300">{ev.category}</td>
                    <td className="px-3 py-2 font-mono text-zinc-200 max-w-xs truncate">
                      {ev.method} {ev.uri}
                    </td>
                    <td className="px-3 py-2 font-mono">
                      <div className="inline-flex items-center gap-1.5">
                        <button
                          type="button"
                          onClick={() => setEventSearch(ev.client_ip)}
                          title={t("clickToFilter")}
                          className="text-zinc-400 hover:text-sky-400 hover:underline"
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
                          <Ban className="h-3 w-3" />
                        </button>
                      </div>
                    </td>
                    <td className="px-3 py-2 text-zinc-300 max-w-sm truncate">{ev.message}</td>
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
