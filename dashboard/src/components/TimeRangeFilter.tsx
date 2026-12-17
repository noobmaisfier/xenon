import React from "react";
import { Clock } from "lucide-react";
import { useI18n } from "../i18n";

export type TimePreset = "all" | "5m" | "15m" | "1h" | "24h" | "7d" | "30d" | "custom";

export interface TimeFilterState {
  preset: TimePreset;
  from: string;
  to: string;
}

export const DEFAULT_TIME_FILTER: TimeFilterState = {
  preset: "all",
  from: "",
  to: "",
};

const PRESET_MS: Record<Exclude<TimePreset, "all" | "custom">, number> = {
  "5m": 5 * 60 * 1000,
  "15m": 15 * 60 * 1000,
  "1h": 60 * 60 * 1000,
  "24h": 24 * 60 * 60 * 1000,
  "7d": 7 * 24 * 60 * 60 * 1000,
  "30d": 30 * 24 * 60 * 60 * 1000,
};

export interface TimeBounds {
  since?: string;
  until?: string;
  sinceMs?: number;
  untilMs?: number;
}

export function computeTimeBounds(state: TimeFilterState): TimeBounds {
  if (state.preset === "all") return {};
  if (state.preset === "custom") {
    const out: TimeBounds = {};
    if (state.from) {
      const ms = new Date(state.from).getTime();
      if (!Number.isNaN(ms)) {
        out.sinceMs = ms;
        out.since = new Date(ms).toISOString();
      }
    }
    if (state.to) {
      const ms = new Date(state.to).getTime();
      if (!Number.isNaN(ms)) {
        out.untilMs = ms;
        out.until = new Date(ms).toISOString();
      }
    }
    return out;
  }
  const sinceMs = Date.now() - PRESET_MS[state.preset];
  return {
    sinceMs,
    since: new Date(sinceMs).toISOString(),
  };
}

export function matchesTimeBounds(isoTimestamp: string, bounds: TimeBounds): boolean {
  if (bounds.sinceMs === undefined && bounds.untilMs === undefined) return true;
  const ms = new Date(isoTimestamp).getTime();
  if (Number.isNaN(ms)) return true;
  if (bounds.sinceMs !== undefined && ms < bounds.sinceMs) return false;
  if (bounds.untilMs !== undefined && ms > bounds.untilMs) return false;
  return true;
}

export function formatEventTime(isoTimestamp: string): string {
  const d = new Date(isoTimestamp);
  if (Number.isNaN(d.getTime())) return isoTimestamp;
  return d.toLocaleTimeString([], {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  });
}

export function formatEventDateTime(isoTimestamp: string): string {
  const d = new Date(isoTimestamp);
  if (Number.isNaN(d.getTime())) return isoTimestamp;
  return d.toLocaleString();
}

export const TimeRangeFilter: React.FC<{
  value: TimeFilterState;
  onChange: (next: TimeFilterState) => void;
}> = ({ value, onChange }) => {
  const { t } = useI18n();

  return (
    <div className="flex flex-wrap items-center gap-1.5 text-xs">
      <div className="relative flex items-center">
        <Clock className="pointer-events-none absolute left-2.5 h-3.5 w-3.5 text-zinc-500" />
        <select
          value={value.preset}
          onChange={(e) =>
            onChange({
              ...value,
              preset: e.target.value as TimePreset,
            })
          }
          className="rounded-lg border border-zinc-700 bg-zinc-950 py-1.5 pl-8 pr-2.5 text-xs"
        >
          <option value="all">{t("timeRangeAll")}</option>
          <option value="5m">{t("timeRange5m")}</option>
          <option value="15m">{t("timeRange15m")}</option>
          <option value="1h">{t("timeRange1h")}</option>
          <option value="24h">{t("timeRange24h")}</option>
          <option value="7d">{t("timeRange7d")}</option>
          <option value="30d">{t("timeRange30d")}</option>
          <option value="custom">{t("timeRangeCustom")}</option>
        </select>
      </div>

      {value.preset === "custom" && (
        <div className="flex flex-wrap items-center gap-1.5">
          <input
            type="datetime-local"
            value={value.from}
            onChange={(e) => onChange({ ...value, from: e.target.value })}
            aria-label={t("timeRangeFrom")}
            title={t("timeRangeFrom")}
            className="rounded-lg border border-zinc-700 bg-zinc-950 px-2 py-1 text-[11px] font-mono focus:border-sky-500 focus:outline-none"
          />
          <span className="text-zinc-500">→</span>
          <input
            type="datetime-local"
            value={value.to}
            onChange={(e) => onChange({ ...value, to: e.target.value })}
            aria-label={t("timeRangeTo")}
            title={t("timeRangeTo")}
            className="rounded-lg border border-zinc-700 bg-zinc-950 px-2 py-1 text-[11px] font-mono focus:border-sky-500 focus:outline-none"
          />
        </div>
      )}
    </div>
  );
};
