import React, { useMemo, useState } from "react";
import * as Dialog from "@radix-ui/react-dialog";
import { ArrowLeft, Ban, Copy, Eye, Info, PowerOff, RotateCcw, Shield, ShieldAlert } from "lucide-react";
import { useI18n, type TranslationKey } from "../i18n";
import type { CategoryMode, CrsRuleInfo, WafCategories, WafConfig, WafEventRecord } from "../types";

export interface CategoryMetaItem {
  key: keyof WafCategories;
  labelKey: TranslationKey;
  crs: string;
  hintKey: TranslationKey;
}

interface Props {
  category: CategoryMetaItem;
  cfg: WafConfig;
  rules: CrsRuleInfo[];
  events: WafEventRecord[];
  saving: boolean;
  onBack: () => void;
  onSetCategoryMode: (key: keyof WafCategories, mode: CategoryMode) => void;
  onSetRuleOverride: (ruleId: string, mode: CategoryMode | null) => void;
  onResetCategoryOverrides: (key: keyof WafCategories) => void;
  onApply: () => void;
}

export const WafCategoryPage: React.FC<Props> = ({
  category,
  cfg,
  rules,
  events,
  saving,
  onBack,
  onSetCategoryMode,
  onSetRuleOverride,
  onResetCategoryOverrides,
  onApply,
}) => {
  const { t } = useI18n();
  const [search, setSearch] = useState("");
  const [plFilter, setPlFilter] = useState<number>(0);
  const [statusFilter, setStatusFilter] = useState<CategoryMode | "all">("all");
  const [onlyOverridden, setOnlyOverridden] = useState(false);
  const [detailRule, setDetailRule] = useState<CrsRuleInfo | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const ruleOverrides = cfg.rule_overrides ?? {};
  const catMode = cfg.categories[category.key];

  const categoryRules = useMemo(
    () => rules.filter((r) => r.category === category.key),
    [rules, category.key]
  );

  const computeEffective = (r: CrsRuleInfo): CategoryMode => {
    const ov = ruleOverrides[r.id];
    if (ov) return ov;
    if (r.override_mode == null && r.category_mode === catMode) {
      return r.effective_mode;
    }
    return catMode;
  };

  const summary = useMemo(() => {
    let block = 0;
    let monitor = 0;
    let off = 0;
    let overridden = 0;
    for (const r of categoryRules) {
      if (ruleOverrides[r.id]) overridden += 1;
      const eff = computeEffective(r);
      if (eff === "block") block += 1;
      else if (eff === "monitor") monitor += 1;
      else off += 1;
    }
    return { block, monitor, off, overridden };
  }, [categoryRules, ruleOverrides, catMode]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return categoryRules.filter((r) => {
      if (plFilter > 0 && r.paranoia_level !== plFilter) return false;
      if (onlyOverridden && !ruleOverrides[r.id]) return false;
      const eff = computeEffective(r);
      if (statusFilter !== "all" && eff !== statusFilter) return false;
      if (q) {
        const hay = `${r.id} ${r.msg} ${r.operator} ${r.targets.join(" ")} ${r.tags.join(" ")}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [categoryRules, search, plFilter, statusFilter, onlyOverridden, ruleOverrides, catMode]);

  const categoryEvents = useMemo(
    () => events.filter((e) => e.category === category.key).slice(0, 25),
    [events, category.key]
  );

  const crsFile = categoryRules[0]?.file ?? "";

  const copySecLang = async (rule: CrsRuleInfo) => {
    try {
      await navigator.clipboard.writeText(rule.raw_seclang);
      setCopiedId(rule.id);
      setTimeout(() => setCopiedId(null), 1500);
    } catch {
      // ignore clipboard errors in non-HTTPS contexts
    }
  };

  return (
    <div className="space-y-5">
      {/* Top sticky header bar for this category */}
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-zinc-800 bg-zinc-900/80 p-4">
        <div className="space-y-1">
          <button
            type="button"
            onClick={onBack}
            className="inline-flex items-center gap-1.5 text-xs font-medium text-sky-400 hover:text-sky-300"
          >
            <ArrowLeft className="h-3.5 w-3.5" />
            {t("backToCategories")}
          </button>
          <div className="flex flex-wrap items-center gap-2.5">
            <h2 className="text-lg font-semibold text-zinc-100">{t(category.labelKey)}</h2>
            <span className="rounded bg-zinc-800 px-2 py-0.5 font-mono text-xs text-zinc-300">
              {category.crs}
            </span>
            {crsFile && (
              <span className="font-mono text-[11px] text-zinc-500">{crsFile}</span>
            )}
          </div>
          <p className="text-xs text-zinc-400">
            {t(category.hintKey)} ·{" "}
            <span className="text-zinc-300">
              {t("rulesSummaryStats", {
                block: summary.block,
                monitor: summary.monitor,
                off: summary.off,
              })}
            </span>
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <div className="flex items-center gap-2">
            <span className="text-xs text-zinc-400">{t("categoryGlobalMode")}</span>
            <div className="grid grid-cols-3 gap-1 rounded-lg bg-zinc-950 p-1 text-xs">
              {(["block", "monitor", "off"] as CategoryMode[]).map((mode) => {
                const active = catMode === mode;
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
                    type="button"
                    onClick={() => onSetCategoryMode(category.key, mode)}
                    className={`flex items-center gap-1 rounded px-2.5 py-1 font-medium capitalize ${cls}`}
                  >
                    {mode === "block" && <Ban className="h-3 w-3" />}
                    {mode === "monitor" && <Eye className="h-3 w-3" />}
                    {mode === "off" && <PowerOff className="h-3 w-3" />}
                    {mode}
                  </button>
                );
              })}
            </div>
          </div>

          {summary.overridden > 0 && (
            <button
              type="button"
              onClick={() => onResetCategoryOverrides(category.key)}
              className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-700 bg-zinc-800 px-3 py-1.5 text-xs text-zinc-200 hover:bg-zinc-700"
            >
              <RotateCcw className="h-3.5 w-3.5" />
              {t("resetOverrides")} ({summary.overridden})
            </button>
          )}

          <button
            type="button"
            disabled={saving}
            onClick={onApply}
            className="inline-flex items-center gap-1.5 rounded-lg bg-sky-500 px-4 py-1.5 text-xs font-semibold text-zinc-950 hover:bg-sky-400 disabled:opacity-50"
          >
            {saving ? t("applying") : t("applyHotReload")}
          </button>
        </div>
      </div>

      {/* Filters toolbar */}
      <div className="flex flex-wrap items-center gap-2 rounded-xl border border-zinc-800 bg-zinc-900/60 p-3">
        <input
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          placeholder={t("searchRulesPlaceholder")}
          className="flex-1 min-w-[240px] rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-1.5 text-xs text-zinc-100"
        />
        <select
          value={plFilter}
          onChange={(e) => setPlFilter(Number(e.target.value))}
          className="rounded-lg border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-xs text-zinc-200"
        >
          <option value={0}>{t("allPl")}</option>
          <option value={1}>PL 1</option>
          <option value={2}>PL 2</option>
          <option value={3}>PL 3</option>
          <option value={4}>PL 4</option>
        </select>
        <select
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value as CategoryMode | "all")}
          className="rounded-lg border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-xs text-zinc-200"
        >
          <option value="all">{t("statusFilterAll")}</option>
          <option value="block">Block</option>
          <option value="monitor">Monitor</option>
          <option value="off">Off</option>
        </select>
        <label className="flex items-center gap-1.5 rounded-lg border border-zinc-800 bg-zinc-950 px-2.5 py-1.5 text-xs text-zinc-300 cursor-pointer">
          <input
            type="checkbox"
            checked={onlyOverridden}
            onChange={(e) => setOnlyOverridden(e.target.checked)}
            className="accent-amber-500"
          />
          {t("onlyOverridden")}
        </label>
      </div>

      {/* Rules table for this category */}
      <div className="overflow-auto rounded-xl border border-zinc-800 bg-zinc-900/60">
        <table className="w-full text-left text-xs">
          <thead className="bg-zinc-950 text-zinc-400">
            <tr>
              <th className="px-3 py-2.5">{t("colRuleId")}</th>
              <th className="px-3 py-2.5">PL</th>
              <th className="px-3 py-2.5">{t("colMessage")}</th>
              <th className="px-3 py-2.5">{t("ruleEffectiveCol")}</th>
              <th className="px-3 py-2.5 text-right">{t("ruleActionCol")}</th>
              <th className="px-3 py-2.5 text-right"></th>
            </tr>
          </thead>
          <tbody className="divide-y divide-zinc-800/70">
            {filtered.length === 0 ? (
              <tr>
                <td colSpan={6} className="px-3 py-8 text-center text-zinc-500">
                  {t("noCrsRulesFound")}
                </td>
              </tr>
            ) : (
              filtered.map((rule) => {
                const explicitOv = ruleOverrides[rule.id];
                const effective = computeEffective(rule);
                const effBadge =
                  effective === "block"
                    ? "bg-rose-500/20 text-rose-300 border-rose-500/40"
                    : effective === "monitor"
                    ? "bg-amber-500/20 text-amber-300 border-amber-500/40"
                    : "bg-zinc-800 text-zinc-400 border-zinc-700";

                return (
                  <tr
                    key={rule.id}
                    onClick={() => setDetailRule(rule)}
                    className="cursor-pointer hover:bg-zinc-800/40 transition"
                  >
                    <td className="px-3 py-2.5 font-mono font-semibold text-sky-400 whitespace-nowrap">
                      {rule.id}
                    </td>
                    <td className="px-3 py-2.5 whitespace-nowrap">
                      <span className="rounded bg-zinc-800 px-1.5 py-0.5 font-mono text-[10px] text-zinc-300">
                        PL{rule.paranoia_level}
                      </span>
                    </td>
                    <td className="px-3 py-2.5 text-zinc-200">
                      <div className="font-medium">{rule.msg}</div>
                      <div className="mt-1 flex flex-wrap items-center gap-1.5 text-[10px] text-zinc-400">
                        <span className="rounded bg-zinc-950 px-1.5 py-0.5 border border-zinc-800">
                          {rule.severity}
                        </span>
                        <span className="rounded bg-zinc-950 px-1.5 py-0.5 border border-zinc-800">
                          Phase {rule.phase}
                        </span>
                        {rule.operator && (
                          <span className="font-mono text-zinc-500 max-w-xs truncate">
                            {rule.operator}
                          </span>
                        )}
                      </div>
                    </td>
                    <td className="px-3 py-2.5 whitespace-nowrap">
                      <span
                        className={`inline-flex items-center rounded border px-1.5 py-0.5 text-[10px] font-semibold uppercase ${effBadge}`}
                      >
                        {effective}
                      </span>
                      {explicitOv && (
                        <span className="ml-1.5 text-[10px] text-amber-400">
                          ({t("overriddenBadge")})
                        </span>
                      )}
                    </td>
                    <td
                      className="px-3 py-2.5 text-right whitespace-nowrap"
                      onClick={(e) => e.stopPropagation()}
                    >
                      <div className="inline-flex rounded-md bg-zinc-950 p-0.5 text-[11px]">
                        <button
                          type="button"
                          onClick={() => onSetRuleOverride(rule.id, null)}
                          className={`rounded px-2 py-0.5 ${
                            !explicitOv
                              ? "bg-sky-500/20 text-sky-300 border border-sky-500/40"
                              : "text-zinc-400 hover:text-zinc-200"
                          }`}
                        >
                          {t("inheritCat")}
                        </button>
                        {(["block", "monitor", "off"] as CategoryMode[]).map((mode) => {
                          const active = explicitOv === mode;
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
                              type="button"
                              onClick={() => onSetRuleOverride(rule.id, mode)}
                              className={`rounded px-2 py-0.5 capitalize ${cls}`}
                            >
                              {mode}
                            </button>
                          );
                        })}
                      </div>
                    </td>
                    <td
                      className="px-3 py-2.5 text-right whitespace-nowrap"
                      onClick={(e) => e.stopPropagation()}
                    >
                      <button
                        type="button"
                        onClick={() => setDetailRule(rule)}
                        className="inline-flex items-center gap-1 rounded-md border border-zinc-700 bg-zinc-800 px-2 py-1 text-[11px] text-zinc-200 hover:bg-zinc-700"
                      >
                        <Info className="h-3 w-3 text-sky-400" />
                        {t("viewDetails")}
                      </button>
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>

      {/* Recent detections for this category */}
      <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
        <div className="mb-3 flex items-center gap-2">
          <ShieldAlert className="h-4 w-4 text-rose-400" />
          <h3 className="text-sm font-semibold text-zinc-200">
            {t("catRecentDetections", { cat: t(category.labelKey), count: categoryEvents.length })}
          </h3>
        </div>
        <div className="max-h-60 overflow-auto rounded-lg border border-zinc-800">
          <table className="w-full text-left text-xs">
            <thead className="sticky top-0 bg-zinc-950 text-zinc-400">
              <tr>
                <th className="px-3 py-2">{t("colMode")}</th>
                <th className="px-3 py-2">{t("colRuleId")}</th>
                <th className="px-3 py-2">{t("colRequest")}</th>
                <th className="px-3 py-2">{t("colIp")}</th>
                <th className="px-3 py-2">{t("colMessage")}</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-zinc-800/70">
              {categoryEvents.length === 0 ? (
                <tr>
                  <td colSpan={5} className="px-3 py-5 text-center text-zinc-500">
                    {t("noWafEvents")}
                  </td>
                </tr>
              ) : (
                categoryEvents.map((ev, idx) => (
                  <tr key={`${ev.request_id}-${ev.rule_id}-${idx}`} className="hover:bg-zinc-800/30">
                    <td className="px-3 py-1.5">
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
                    <td className="px-3 py-1.5 font-mono text-sky-400">{ev.rule_id}</td>
                    <td className="px-3 py-1.5 font-mono text-zinc-200 max-w-xs truncate">
                      {ev.method} {ev.uri}
                    </td>
                    <td className="px-3 py-1.5 font-mono text-zinc-400">{ev.client_ip}</td>
                    <td className="px-3 py-1.5 text-zinc-300 max-w-sm truncate">{ev.message}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Rule Detail Dialog */}
      <Dialog.Root open={detailRule !== null} onOpenChange={(o) => !o && setDetailRule(null)}>
        <Dialog.Portal>
          <Dialog.Overlay className="fixed inset-0 z-40 bg-black/70" />
          <Dialog.Content className="fixed left-1/2 top-1/2 z-50 max-h-[88vh] w-[95vw] max-w-3xl -translate-x-1/2 -translate-y-1/2 overflow-y-auto rounded-2xl border border-zinc-800 bg-zinc-900 p-6 shadow-2xl">
            {detailRule && (() => {
              const explicitOv = ruleOverrides[detailRule.id];
              const effective = computeEffective(detailRule);
              return (
                <div className="space-y-4">
                  <div className="flex flex-wrap items-start justify-between gap-3 border-b border-zinc-800 pb-3">
                    <div>
                      <Dialog.Title className="flex items-center gap-2 text-base font-semibold text-zinc-100">
                        <Shield className="h-4 w-4 text-sky-400" />
                        {t("ruleDetailsTitle", { id: detailRule.id })}
                      </Dialog.Title>
                      <p className="mt-1 text-sm text-zinc-300">{detailRule.msg}</p>
                    </div>
                    <div className="inline-flex rounded-lg bg-zinc-950 p-1 text-xs">
                      <button
                        type="button"
                        onClick={() => onSetRuleOverride(detailRule.id, null)}
                        className={`rounded px-2.5 py-1 ${
                          !explicitOv
                            ? "bg-sky-500/20 text-sky-300 border border-sky-500/40"
                            : "text-zinc-400 hover:text-zinc-200"
                        }`}
                      >
                        {t("inheritCat")} ({catMode})
                      </button>
                      {(["block", "monitor", "off"] as CategoryMode[]).map((mode) => (
                        <button
                          key={mode}
                          type="button"
                          onClick={() => onSetRuleOverride(detailRule.id, mode)}
                          className={`rounded px-2.5 py-1 capitalize ${
                            explicitOv === mode
                              ? mode === "block"
                                ? "bg-rose-500/20 text-rose-300 border border-rose-500/40"
                                : mode === "monitor"
                                ? "bg-amber-500/20 text-amber-300 border border-amber-500/40"
                                : "bg-zinc-700 text-zinc-200 border border-zinc-600"
                              : "text-zinc-400 hover:text-zinc-200"
                          }`}
                        >
                          {mode}
                        </button>
                      ))}
                    </div>
                  </div>

                  {/* Metadata grid */}
                  <div className="grid gap-3 sm:grid-cols-3 text-xs">
                    <div className="rounded-lg border border-zinc-800 bg-zinc-950/60 p-2.5">
                      <div className="text-zinc-500">{t("rulePhase")}</div>
                      <div className="mt-1 font-medium text-zinc-200">
                        {detailRule.phase === 1 ? t("rulePhase1") : t("rulePhase2")}
                      </div>
                    </div>
                    <div className="rounded-lg border border-zinc-800 bg-zinc-950/60 p-2.5">
                      <div className="text-zinc-500">{t("ruleSeverity")} · PL</div>
                      <div className="mt-1 font-medium text-zinc-200">
                        {detailRule.severity} · PL{detailRule.paranoia_level}
                      </div>
                    </div>
                    <div className="rounded-lg border border-zinc-800 bg-zinc-950/60 p-2.5">
                      <div className="text-zinc-500">{t("ruleEffectiveCol")}</div>
                      <div className="mt-1 font-semibold uppercase text-sky-400">{effective}</div>
                    </div>
                  </div>

                  {detailRule.description && (
                    <div>
                      <h4 className="mb-1 text-xs font-semibold text-zinc-300">
                        {t("ruleDescription")}
                      </h4>
                      <pre className="whitespace-pre-wrap rounded-lg border border-zinc-800 bg-zinc-950/70 p-3 text-xs text-zinc-300 font-sans">
                        {detailRule.description}
                      </pre>
                    </div>
                  )}

                  <div>
                    <h4 className="mb-1.5 text-xs font-semibold text-zinc-300">
                      {t("ruleTargets")}
                    </h4>
                    <div className="flex flex-wrap gap-1.5">
                      {detailRule.targets.map((tgt) => (
                        <span
                          key={tgt}
                          className="rounded border border-zinc-800 bg-zinc-950 px-2 py-0.5 font-mono text-[11px] text-sky-300"
                        >
                          {tgt}
                        </span>
                      ))}
                    </div>
                  </div>

                  <div>
                    <h4 className="mb-1 text-xs font-semibold text-zinc-300">
                      {t("ruleOperator")}
                    </h4>
                    <pre className="overflow-x-auto rounded-lg border border-zinc-800 bg-zinc-950 p-2.5 font-mono text-[11px] text-amber-300">
                      {detailRule.operator}
                    </pre>
                  </div>

                  {detailRule.transforms.length > 0 && (
                    <div>
                      <h4 className="mb-1.5 text-xs font-semibold text-zinc-300">
                        {t("ruleTransforms")}
                      </h4>
                      <div className="flex flex-wrap gap-1.5">
                        {detailRule.transforms.map((tr) => (
                          <span
                            key={tr}
                            className="rounded border border-zinc-800 bg-zinc-950 px-2 py-0.5 font-mono text-[11px] text-emerald-300"
                          >
                            t:{tr}
                          </span>
                        ))}
                      </div>
                    </div>
                  )}

                  {detailRule.tags.length > 0 && (
                    <div>
                      <h4 className="mb-1.5 text-xs font-semibold text-zinc-300">
                        {t("ruleTags")}
                      </h4>
                      <div className="flex flex-wrap gap-1.5">
                        {detailRule.tags.map((tg) => (
                          <span
                            key={tg}
                            className="rounded bg-zinc-800 px-2 py-0.5 font-mono text-[10px] text-zinc-300"
                          >
                            {tg}
                          </span>
                        ))}
                      </div>
                    </div>
                  )}

                  <div>
                    <div className="mb-1.5 flex items-center justify-between">
                      <h4 className="text-xs font-semibold text-zinc-300">
                        {t("ruleRawSecLang")}
                      </h4>
                      <button
                        type="button"
                        onClick={() => copySecLang(detailRule)}
                        className="inline-flex items-center gap-1 rounded border border-zinc-700 bg-zinc-800 px-2 py-1 text-[11px] text-zinc-200 hover:bg-zinc-700"
                      >
                        <Copy className="h-3 w-3" />
                        {copiedId === detailRule.id ? t("copied") : t("copySecLang")}
                      </button>
                    </div>
                    <pre className="max-h-60 overflow-auto rounded-lg border border-zinc-800 bg-zinc-950 p-3 font-mono text-[11px] text-zinc-300">
                      {detailRule.raw_seclang}
                    </pre>
                  </div>

                  <div className="flex justify-end gap-2 pt-2">
                    <Dialog.Close asChild>
                      <button
                        type="button"
                        className="rounded-lg border border-zinc-700 bg-zinc-800 px-4 py-1.5 text-xs font-medium text-zinc-200 hover:bg-zinc-700"
                      >
                        {t("close")}
                      </button>
                    </Dialog.Close>
                  </div>
                </div>
              );
            })()}
          </Dialog.Content>
        </Dialog.Portal>
      </Dialog.Root>
    </div>
  );
};
