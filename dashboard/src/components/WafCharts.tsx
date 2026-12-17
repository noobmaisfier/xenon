import React, { useMemo } from "react";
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
import { BarChart3, PieChart as PieIcon, ShieldAlert } from "lucide-react";
import { useI18n } from "../i18n";
import type {
  CategoryMode,
  CrsRuleInfo,
  WafCategories,
  WafConfig,
  WafMetricsSummary,
} from "../types";

interface Props {
  cfg: WafConfig;
  rules: CrsRuleInfo[];
  summary: WafMetricsSummary | null;
  onOpenCategory: (cat: keyof WafCategories) => void;
}

const COVERAGE_COLORS: Record<CategoryMode, string> = {
  block: "#fb7185",
  monitor: "#fbbf24",
  off: "#52525b",
};

export const WafCharts: React.FC<Props> = ({ cfg, rules, summary, onOpenCategory }) => {
  const { t } = useI18n();
  const ruleOverrides = cfg.rule_overrides ?? {};

  const coverageData = useMemo(() => {
    const counts: Record<CategoryMode, number> = { block: 0, monitor: 0, off: 0 };
    for (const r of rules) {
      const catMode = cfg.categories[r.category as keyof WafCategories] ?? r.category_mode;
      const ov = ruleOverrides[r.id];
      const eff: CategoryMode =
        ov ?? (r.override_mode == null && r.category_mode === catMode ? r.effective_mode : catMode);
      counts[eff] += 1;
    }
    return [
      { name: "Block", mode: "block" as CategoryMode, value: counts.block },
      { name: "Monitor", mode: "monitor" as CategoryMode, value: counts.monitor },
      { name: "Off", mode: "off" as CategoryMode, value: counts.off },
    ];
  }, [rules, cfg.categories, ruleOverrides]);

  const byCategoryData = useMemo(
    () => (summary?.by_category ?? []).slice(0, 8),
    [summary]
  );

  const topRulesData = useMemo(
    () => (summary?.top_rules ?? []).slice(0, 8),
    [summary]
  );

  const knownCategories = new Set<string>(Object.keys(cfg.categories));

  return (
    <div className="grid gap-4 lg:grid-cols-3">
      {/* 1. CRS Coverage Donut */}
      <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
        <div className="mb-2 flex items-center gap-2 text-xs font-semibold text-zinc-200">
          <PieIcon className="h-3.5 w-3.5 text-sky-400" />
          {t("wafChartCoverage", { total: rules.length })}
        </div>
        <div className="flex items-center gap-3">
          <div className="h-44 w-44 shrink-0">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={coverageData}
                  dataKey="value"
                  nameKey="name"
                  innerRadius={42}
                  outerRadius={68}
                  paddingAngle={2}
                >
                  {coverageData.map((entry) => (
                    <Cell key={entry.mode} fill={COVERAGE_COLORS[entry.mode]} />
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
            {coverageData.map((item) => (
              <div key={item.mode} className="flex items-center justify-between">
                <span className="inline-flex items-center gap-1.5 text-zinc-300">
                  <span
                    className="h-2.5 w-2.5 rounded-full"
                    style={{ backgroundColor: COVERAGE_COLORS[item.mode] }}
                  />
                  {item.name}
                </span>
                <span className="font-mono font-semibold text-zinc-100">{item.value}</span>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* 2. Detections by Category */}
      <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
        <div className="mb-2 flex items-center gap-2 text-xs font-semibold text-zinc-200">
          <BarChart3 className="h-3.5 w-3.5 text-rose-400" />
          {t("wafChartByCategory")}
        </div>
        {byCategoryData.length === 0 ? (
          <div className="flex h-44 items-center justify-center text-xs text-zinc-500">
            {t("wafChartNoDetections")}
          </div>
        ) : (
          <div className="h-44 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart
                data={byCategoryData}
                layout="vertical"
                margin={{ top: 4, right: 12, left: 4, bottom: 0 }}
              >
                <CartesianGrid strokeDasharray="3 3" stroke="#27272a" horizontal={false} />
                <XAxis type="number" stroke="#71717a" fontSize={10} allowDecimals={false} />
                <YAxis
                  type="category"
                  dataKey="category"
                  stroke="#a1a1aa"
                  fontSize={10}
                  width={95}
                />
                <ReTooltip
                  contentStyle={{
                    backgroundColor: "#18181b",
                    borderColor: "#27272a",
                    fontSize: 12,
                  }}
                />
                <Bar
                  dataKey="blocked"
                  name={t("wafChartLegendBlocked")}
                  stackId="a"
                  fill="#fb7185"
                  className="cursor-pointer"
                  onClick={(d: any) => {
                    if (d?.category && knownCategories.has(d.category)) {
                      onOpenCategory(d.category as keyof WafCategories);
                    }
                  }}
                />
                <Bar
                  dataKey="monitored"
                  name={t("wafChartLegendMonitored")}
                  stackId="a"
                  fill="#fbbf24"
                  className="cursor-pointer"
                  onClick={(d: any) => {
                    if (d?.category && knownCategories.has(d.category)) {
                      onOpenCategory(d.category as keyof WafCategories);
                    }
                  }}
                />
              </BarChart>
            </ResponsiveContainer>
          </div>
        )}
      </div>

      {/* 3. Top Triggered CRS Rules */}
      <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
        <div className="mb-2 flex items-center gap-2 text-xs font-semibold text-zinc-200">
          <ShieldAlert className="h-3.5 w-3.5 text-amber-400" />
          {t("wafChartTopRules")}
        </div>
        {topRulesData.length === 0 ? (
          <div className="flex h-44 items-center justify-center text-xs text-zinc-500">
            {t("wafChartNoDetections")}
          </div>
        ) : (
          <div className="h-44 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart
                data={topRulesData}
                layout="vertical"
                margin={{ top: 4, right: 12, left: 4, bottom: 0 }}
              >
                <CartesianGrid strokeDasharray="3 3" stroke="#27272a" horizontal={false} />
                <XAxis type="number" stroke="#71717a" fontSize={10} allowDecimals={false} />
                <YAxis
                  type="category"
                  dataKey="rule_id"
                  stroke="#a1a1aa"
                  fontSize={10}
                  width={60}
                />
                <ReTooltip
                  contentStyle={{
                    backgroundColor: "#18181b",
                    borderColor: "#27272a",
                    fontSize: 12,
                  }}
                  formatter={(value: any, name: any, props: any) => [
                    `${value} (${props?.payload?.category ?? ""})`,
                    name,
                  ]}
                />
                <Bar
                  dataKey="blocked"
                  name={t("wafChartLegendBlocked")}
                  stackId="r"
                  fill="#fb7185"
                  className="cursor-pointer"
                  onClick={(d: any) => {
                    if (d?.category && knownCategories.has(d.category)) {
                      onOpenCategory(d.category as keyof WafCategories);
                    }
                  }}
                />
                <Bar
                  dataKey="monitored"
                  name={t("wafChartLegendMonitored")}
                  stackId="r"
                  fill="#fbbf24"
                  className="cursor-pointer"
                  onClick={(d: any) => {
                    if (d?.category && knownCategories.has(d.category)) {
                      onOpenCategory(d.category as keyof WafCategories);
                    }
                  }}
                />
              </BarChart>
            </ResponsiveContainer>
          </div>
        )}
      </div>
    </div>
  );
};
