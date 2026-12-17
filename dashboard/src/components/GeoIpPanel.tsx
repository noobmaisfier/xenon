import React, { useEffect, useMemo, useRef, useState } from "react";
import * as Switch from "@radix-ui/react-switch";
import createGlobe, { type Arc, type Marker } from "cobe";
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
import { Globe, MapPin, PieChart as PieIcon, Plus, Search, ShieldCheck, Trash2 } from "lucide-react";
import { api } from "../api";
import { useI18n } from "../i18n";
import { locationToAngles, lookupCountryGeo } from "../data/countryCoords";
import type { GeoIpConfig, GeoIpMetricsSummary } from "../types";
import { GeoWorldMap, type CountryTrafficStat } from "./GeoWorldMap";

export const GeoIpPanel: React.FC<{
  notify: (msg: string, err?: boolean) => void;
  dark?: boolean;
  paused?: boolean;
}> = ({ notify, dark = true, paused = false }) => {
  const { t } = useI18n();
  const [cfg, setCfg] = useState<GeoIpConfig | null>(null);
  const [mmdbExists, setMmdbExists] = useState(false);
  const [summary, setSummary] = useState<GeoIpMetricsSummary | null>(null);
  const [saving, setSaving] = useState(false);

  // Globe & Map interaction state
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const [viewMode, setViewMode] = useState<"map" | "globe">("map");
  const [focusedCountry, setFocusedCountry] = useState<string | null>(null);
  const phiRef = useRef(0.6);
  const thetaRef = useRef(0.32);
  const targetPhiRef = useRef<number | null>(null);
  const targetThetaRef = useRef<number | null>(null);
  const dragStartRef = useRef<{ x: number; y: number; phi: number; theta: number } | null>(null);

  // Policy & CIDR form state
  const [allowInput, setAllowInput] = useState("");
  const [blockInput, setBlockInput] = useState("");
  const [newCidrCountry, setNewCidrCountry] = useState("");
  const [newCidrValue, setNewCidrValue] = useState("");
  const [countrySearch, setCountrySearch] = useState("");
  const [countryPolicyFilter, setCountryPolicyFilter] = useState<"all" | "allow" | "block" | "default">("all");
  const [cidrSearch, setCidrSearch] = useState("");

  const syncCsvInputs = (g: GeoIpConfig) => {
    setAllowInput((g.allow_countries ?? []).join(", "));
    setBlockInput((g.block_countries ?? []).join(", "));
  };

  const load = async (initial = false) => {
    try {
      const res = await api.geoipStatus();
      setSummary(res.summary);
      setMmdbExists(res.mmdb_exists);
      if (initial) {
        setCfg(res.config);
        syncCsvInputs(res.config);
      }
    } catch (e: any) {
      if (initial) notify(e.message, true);
    }
  };

  useEffect(() => {
    load(true);
  }, []);

  useEffect(() => {
    if (paused) return;
    const id = setInterval(() => load(false), 4000);
    return () => clearInterval(id);
  }, [paused]);

  const markersAndArcs = useMemo(() => {
    const markers: Marker[] = [];
    const arcs: Arc[] = [];
    const seen = new Set<string>();
    const allowSet = new Set((cfg?.allow_countries ?? []).map((c) => c.toUpperCase()));
    const blockSet = new Set((cfg?.block_countries ?? []).map((c) => c.toUpperCase()));

    const pushCountry = (code: string, blockedCount: number, totalCount: number) => {
      const upper = code.toUpperCase();
      if (seen.has(upper)) return;
      const geo = lookupCountryGeo(upper);
      if (!geo) return;
      seen.add(upper);

      const isBlocked = blockSet.has(upper) || blockedCount > 0;
      const isAllowed = allowSet.has(upper);
      const color: [number, number, number] = isBlocked
        ? [0.98, 0.44, 0.52]
        : isAllowed
        ? [0.2, 0.83, 0.6]
        : [0.22, 0.74, 0.97];
      const size = totalCount > 0 ? Math.min(0.11, 0.045 + Math.log10(totalCount + 1) * 0.022) : 0.045;
      markers.push({
        id: upper,
        location: [geo.lat, geo.lon],
        size,
        color,
      });

      if (totalCount > 0 && upper !== "FR") {
        arcs.push({
          id: `arc-${upper}`,
          from: [geo.lat, geo.lon],
          to: [48.86, 2.35],
          color,
        });
      }
    };

    for (const c of summary?.by_country ?? []) {
      pushCountry(c.country, c.blocked, c.total);
    }
    for (const c of cfg?.allow_countries ?? []) pushCountry(c, 0, 0);
    for (const c of cfg?.block_countries ?? []) pushCountry(c, 1, 0);
    for (const c of Object.keys(cfg?.custom_cidrs ?? {})) pushCountry(c, 0, 0);

    return { markers, arcs };
  }, [summary, cfg]);

  const markersRef = useRef<{ markers: Marker[]; arcs: Arc[] }>({ markers: [], arcs: [] });
  useEffect(() => {
    markersRef.current = markersAndArcs;
  }, [markersAndArcs]);

  useEffect(() => {
    if (viewMode !== "globe") return;
    const canvas = canvasRef.current;
    if (!canvas) return;
    let raf = 0;
    let globe: ReturnType<typeof createGlobe> | null = null;
    try {
      globe = createGlobe(canvas, {
        devicePixelRatio: Math.min(window.devicePixelRatio || 1, 2),
        width: 480,
        height: 480,
        phi: phiRef.current,
        theta: thetaRef.current,
        dark: dark ? 1 : 0,
        diffuse: dark ? 1.2 : 1.1,
        mapSamples: 16000,
        mapBrightness: dark ? 5.5 : 3.2,
        baseColor: dark ? [0.12, 0.14, 0.2] : [0.94, 0.96, 0.99],
        markerColor: [0.22, 0.74, 0.97],
        glowColor: dark ? [0.16, 0.24, 0.42] : [0.82, 0.89, 0.97],
        shading: dark ? 1 : 0.4,
        mapColor: dark ? undefined : [0.42, 0.52, 0.66],
        markers: markersRef.current.markers,
        arcs: markersRef.current.arcs,
        arcColor: [0.22, 0.74, 0.97],
        arcWidth: 0.45,
        arcHeight: 0.25,
        flatten: 0,
      });

      const tick = () => {
        if (!globe) return;
        if (dragStartRef.current === null) {
          if (targetPhiRef.current !== null && targetThetaRef.current !== null) {
            phiRef.current += (targetPhiRef.current - phiRef.current) * 0.08;
            thetaRef.current += (targetThetaRef.current - thetaRef.current) * 0.08;
            if (Math.abs(targetPhiRef.current - phiRef.current) < 0.005) {
              targetPhiRef.current = null;
              targetThetaRef.current = null;
            }
          } else {
            phiRef.current += 0.0035;
          }
        }
        globe.update({
          phi: phiRef.current,
          theta: thetaRef.current,
          flatten: 0,
          markers: markersRef.current.markers,
          arcs: markersRef.current.arcs,
        });
        raf = requestAnimationFrame(tick);
      };
      raf = requestAnimationFrame(tick);
    } catch {
      // WebGL fallback safely handled if environment lacks GPU context
    }
    return () => {
      cancelAnimationFrame(raf);
      globe?.destroy();
    };
  }, [cfg !== null, dark, viewMode]);

  const focusCountry = (code: string) => {
    const geo = lookupCountryGeo(code);
    setFocusedCountry(code.toUpperCase());
    if (geo) {
      const [phi, theta] = locationToAngles(geo.lat, geo.lon);
      targetPhiRef.current = phi;
      targetThetaRef.current = Math.max(-0.9, Math.min(0.9, theta * 0.7));
    }
  };

  const splitCodes = (s: string) =>
    s
      .split(",")
      .map((x) => x.trim().toUpperCase())
      .filter(Boolean);

  const saveGeoip = async (overrideCfg?: GeoIpConfig) => {
    const base = overrideCfg ?? cfg;
    if (!base) return;
    const next: GeoIpConfig = overrideCfg
      ? base
      : {
          ...base,
          allow_countries: splitCodes(allowInput),
          block_countries: splitCodes(blockInput),
        };
    setSaving(true);
    try {
      const res = await api.updateGeoipConfig(next);
      setCfg(next);
      syncCsvInputs(next);
      notify(t("geoipUpdated", { gen: res.generation }));
    } catch (e: any) {
      notify(e.message, true);
    } finally {
      setSaving(false);
    }
  };

  const setQuickCountryPolicy = (code: string, action: "allow" | "block" | "clear") => {
    if (!cfg) return;
    const upper = code.toUpperCase();
    let allow = splitCodes(allowInput).filter((c) => c !== upper);
    let block = splitCodes(blockInput).filter((c) => c !== upper);
    if (action === "allow") allow = [...allow, upper];
    if (action === "block") block = [...block, upper];
    const next: GeoIpConfig = { ...cfg, allow_countries: allow, block_countries: block };
    setCfg(next);
    syncCsvInputs(next);
  };

  const addCustomCidr = () => {
    if (!cfg || !newCidrCountry.trim() || !newCidrValue.trim()) return;
    const code = newCidrCountry.trim().toUpperCase();
    const existing = cfg.custom_cidrs?.[code] ?? [];
    const nextCidrs = {
      ...(cfg.custom_cidrs ?? {}),
      [code]: [...existing, newCidrValue.trim()],
    };
    setCfg({ ...cfg, custom_cidrs: nextCidrs });
    setNewCidrValue("");
  };

  const removeCustomCidr = (code: string, cidr: string) => {
    if (!cfg) return;
    const remaining = (cfg.custom_cidrs?.[code] ?? []).filter((x) => x !== cidr);
    const nextCidrs = { ...(cfg.custom_cidrs ?? {}) };
    if (remaining.length === 0) {
      delete nextCidrs[code];
    } else {
      nextCidrs[code] = remaining;
    }
    setCfg({ ...cfg, custom_cidrs: nextCidrs });
  };

  const mergedCountries = useMemo(() => {
    const allowSet = new Set(splitCodes(allowInput));
    const blockSet = new Set(splitCodes(blockInput));
    const map = new Map<
      string,
      { country: string; name: string; allowed: number; blocked: number; total: number; policy: string }
    >();

    for (const c of summary?.by_country ?? []) {
      const upper = c.country.toUpperCase();
      map.set(upper, {
        country: upper,
        name: lookupCountryGeo(upper)?.name ?? upper,
        allowed: c.allowed,
        blocked: c.blocked,
        total: c.total,
        policy: blockSet.has(upper) ? "block" : allowSet.has(upper) ? "allow" : "default",
      });
    }
    for (const upper of [...allowSet, ...blockSet, ...Object.keys(cfg?.custom_cidrs ?? {})]) {
      if (!map.has(upper)) {
        map.set(upper, {
          country: upper,
          name: lookupCountryGeo(upper)?.name ?? upper,
          allowed: 0,
          blocked: 0,
          total: 0,
          policy: blockSet.has(upper) ? "block" : allowSet.has(upper) ? "allow" : "default",
        });
      }
    }
    return Array.from(map.values()).sort((a, b) => b.total - a.total || a.country.localeCompare(b.country));
  }, [summary, allowInput, blockInput, cfg?.custom_cidrs]);

  const statsByCode = useMemo(() => {
    const out = new Map<string, CountryTrafficStat>();
    for (const row of mergedCountries) {
      out.set(row.country, {
        country: row.country,
        allowed: row.allowed,
        blocked: row.blocked,
        total: row.total,
        policy: row.policy as "allow" | "block" | "default",
      });
    }
    return out;
  }, [mergedCountries]);

  const filteredCountries = useMemo(() => {
    const q = countrySearch.trim().toLowerCase();
    return mergedCountries.filter((row) => {
      if (countryPolicyFilter !== "all" && row.policy !== countryPolicyFilter) return false;
      if (q && !`${row.country} ${row.name}`.toLowerCase().includes(q)) return false;
      return true;
    });
  }, [mergedCountries, countrySearch, countryPolicyFilter]);

  if (!cfg) return <div className="text-sm text-zinc-400">Loading GeoIP...</div>;

  const totalAllowed = summary?.total_allowed ?? 0;
  const totalBlocked = summary?.total_blocked ?? 0;
  const decisionPie = [
    { name: t("geoipAllowed"), value: totalAllowed, color: "#34d399" },
    { name: t("geoipBlocked"), value: totalBlocked, color: "#fb7185" },
  ];
  const topCountries = (summary?.by_country ?? []).slice(0, 8);

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-zinc-800 bg-zinc-900/70 p-4">
        <div className="flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-emerald-500/15 text-emerald-400">
            <Globe className="h-5 w-5" />
          </div>
          <div>
            <h2 className="text-base font-semibold">{t("geoipPageTitle")}</h2>
            <p className="text-xs text-zinc-400">{t("geoipPageSubtitle")}</p>
          </div>
        </div>
        <div className="flex items-center gap-3">
          <label className="flex items-center gap-2 text-xs text-zinc-300">
            <span>{t("enableGeoip")}</span>
            <Switch.Root
              checked={cfg.enabled}
              onCheckedChange={(v) => setCfg({ ...cfg, enabled: v })}
              className="relative h-6 w-11 rounded-full bg-zinc-700 data-[state=checked]:bg-emerald-500"
            >
              <Switch.Thumb className="block h-5 w-5 translate-x-0.5 rounded-full bg-white transition data-[state=checked]:translate-x-5" />
            </Switch.Root>
          </label>
          <button
            type="button"
            disabled={saving}
            onClick={() => saveGeoip()}
            className="rounded-lg bg-sky-500 px-4 py-1.5 text-xs font-semibold text-zinc-950 hover:bg-sky-400 disabled:opacity-50"
          >
            {saving ? t("applying") : t("applyHotReload")}
          </button>
        </div>
      </div>

      {/* KPI Cards */}
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
          <div className="text-xs text-zinc-400">{t("geoipMmdbStatus")}</div>
          <div className="mt-1 flex items-center gap-2 text-sm font-semibold text-zinc-100">
            <ShieldCheck className="h-4 w-4 text-emerald-400" />
            {mmdbExists ? t("geoipMmdbFound") : t("geoipCidrOnly")}
          </div>
          <div className="mt-1 font-mono text-[11px] text-zinc-500">
            Header: {cfg.header_name || "X-Geo-Country"}
          </div>
        </div>
        <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
          <div className="text-xs text-zinc-400">{t("geoipAllowed")}</div>
          <div className="mt-1 text-2xl font-bold text-emerald-400">{totalAllowed}</div>
          <div className="text-[11px] text-zinc-500">Allow list: {splitCodes(allowInput).length || "*"}</div>
        </div>
        <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
          <div className="text-xs text-zinc-400">{t("geoipBlocked")}</div>
          <div className="mt-1 text-2xl font-bold text-rose-400">{totalBlocked}</div>
          <div className="text-[11px] text-zinc-500">Block list: {splitCodes(blockInput).length}</div>
        </div>
        <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
          <div className="text-xs text-zinc-400">{t("geoipCountriesSeen")}</div>
          <div className="mt-1 text-2xl font-bold text-sky-400">
            {summary?.by_country.length ?? 0}
          </div>
          <div className="text-[11px] text-zinc-500">
            Custom CIDRs: {Object.keys(cfg.custom_cidrs ?? {}).length}
          </div>
        </div>
      </div>

      {/* Full-width Interactive Map / 3D Globe */}
      <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2 text-xs font-semibold text-zinc-200">
            <Globe className="h-4 w-4 text-sky-400" />
            <span>{t("geoipGlobeTitle")}</span>
            {focusedCountry && (
              <div className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-700 bg-zinc-950/90 px-2 py-0.5 text-[11px]">
                <span className="font-mono font-bold text-sky-400">{focusedCountry}</span>
                <span className="text-zinc-300">
                  {lookupCountryGeo(focusedCountry)?.name ?? focusedCountry}
                </span>
                <button
                  type="button"
                  onClick={() => setQuickCountryPolicy(focusedCountry, "allow")}
                  className="ml-1 rounded px-1.5 py-0.5 text-emerald-400 hover:bg-emerald-500/15"
                >
                  {t("geoipActionAllow")}
                </button>
                <button
                  type="button"
                  onClick={() => setQuickCountryPolicy(focusedCountry, "block")}
                  className="rounded px-1.5 py-0.5 text-rose-400 hover:bg-rose-500/15"
                >
                  {t("geoipActionBlock")}
                </button>
                <button
                  type="button"
                  onClick={() => setQuickCountryPolicy(focusedCountry, "clear")}
                  className="rounded px-1.5 py-0.5 text-zinc-400 hover:bg-zinc-800"
                >
                  {t("geoipActionClear")}
                </button>
              </div>
            )}
          </div>
          <div className="inline-flex rounded-lg bg-zinc-950 p-0.5 text-[11px]">
            <button
              type="button"
              onClick={() => setViewMode("map")}
              className={`rounded px-3 py-1 font-medium ${
                viewMode === "map" ? "bg-sky-500/20 text-sky-300" : "text-zinc-400 hover:text-zinc-200"
              }`}
            >
              {t("geoipGlobeFlat")}
            </button>
            <button
              type="button"
              onClick={() => setViewMode("globe")}
              className={`rounded px-3 py-1 font-medium ${
                viewMode === "globe" ? "bg-sky-500/20 text-sky-300" : "text-zinc-400 hover:text-zinc-200"
              }`}
            >
              {t("geoipGlobe3D")}
            </button>
          </div>
        </div>

        {viewMode === "map" ? (
          <GeoWorldMap
            dark={dark}
            statsByCode={statsByCode}
            focusedCountry={focusedCountry}
            onSelectCountry={(code) => focusCountry(code)}
            labels={{
              allowed: t("geoipAllowed"),
              blocked: t("geoipBlocked"),
              policy: t("geoipPolicyCol"),
              clickHint: t("geoipMapClickHint"),
              resetView: t("geoipResetView"),
            }}
          />
        ) : (
          <div className="flex flex-col lg:flex-row items-center justify-center gap-6 py-2">
            <div
              className="flex items-center justify-center cursor-grab active:cursor-grabbing select-none"
              style={{ width: 460, height: 460, maxWidth: "100%" }}
              onPointerDown={(e) => {
                dragStartRef.current = {
                  x: e.clientX,
                  y: e.clientY,
                  phi: phiRef.current,
                  theta: thetaRef.current,
                };
              }}
              onPointerMove={(e) => {
                if (!dragStartRef.current) return;
                const dx = e.clientX - dragStartRef.current.x;
                const dy = e.clientY - dragStartRef.current.y;
                phiRef.current = dragStartRef.current.phi + dx * 0.008;
                thetaRef.current = Math.max(-1.1, Math.min(1.1, dragStartRef.current.theta + dy * 0.006));
              }}
              onPointerUp={() => {
                dragStartRef.current = null;
              }}
              onPointerLeave={() => {
                dragStartRef.current = null;
              }}
            >
              {/* Empty wrapper solely for cobe's canvas DOM container */}
              <div style={{ width: 460, height: 460 }}>
                <canvas ref={canvasRef} style={{ width: 460, height: 460, display: "block" }} />
              </div>
            </div>

            {mergedCountries.length > 0 && (
              <div className="w-full lg:w-72 space-y-2">
                <div className="text-xs font-semibold text-zinc-300">
                  {t("geoipCountriesSeen")} ({filteredCountries.length})
                </div>
                <div className="flex items-center gap-1.5">
                  <div className="relative flex-1">
                    <Search className="pointer-events-none absolute left-2 top-1.5 h-3 w-3 text-zinc-500" />
                    <input
                      value={countrySearch}
                      onChange={(e) => setCountrySearch(e.target.value)}
                      placeholder={t("geoipCountriesSearchPlaceholder")}
                      className="w-full rounded border border-zinc-700 bg-zinc-950 py-1 pl-6 pr-2 text-[11px] focus:border-sky-500 focus:outline-none"
                    />
                  </div>
                  <select
                    value={countryPolicyFilter}
                    onChange={(e) => setCountryPolicyFilter(e.target.value as any)}
                    className="rounded border border-zinc-700 bg-zinc-950 px-1.5 py-1 text-[11px]"
                  >
                    <option value="all">{t("geoipPolicyAll")}</option>
                    <option value="allow">{t("geoipActionAllow")}</option>
                    <option value="block">{t("geoipActionBlock")}</option>
                    <option value="default">{t("geoipActionClear")}</option>
                  </select>
                </div>
                <div className="flex flex-wrap lg:flex-col gap-1.5 max-h-80 overflow-y-auto pr-1">
                  {filteredCountries.slice(0, 20).map((row) => (
                    <button
                      key={row.country}
                      type="button"
                      onClick={() => focusCountry(row.country)}
                      className={`flex items-center justify-between rounded-lg border px-2.5 py-1.5 text-left text-xs transition ${
                        focusedCountry === row.country
                          ? "border-sky-500/60 bg-sky-500/10"
                          : "border-zinc-800 bg-zinc-950/60 hover:border-zinc-700"
                      }`}
                    >
                      <span className="truncate">
                        <strong className="font-mono text-sky-400">{row.country}</strong>{" "}
                        <span className="text-zinc-300">{row.name}</span>
                      </span>
                      <span className="ml-2 font-mono text-[11px] text-zinc-400">{row.total}</span>
                    </button>
                  ))}
                </div>
              </div>
            )}
          </div>
        )}

        <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-zinc-500">
          <span>{t("geoipGlobeHint")}</span>
          <div className="flex items-center gap-4">
            <span className="inline-flex items-center gap-1.5 text-emerald-400">
              <span className="h-2.5 w-2.5 rounded-full bg-emerald-400" /> {t("geoipAllowed")}
            </span>
            <span className="inline-flex items-center gap-1.5 text-rose-400">
              <span className="h-2.5 w-2.5 rounded-full bg-rose-400" /> {t("geoipBlocked")}
            </span>
            <span className="inline-flex items-center gap-1.5 text-sky-400">
              <span className="h-2.5 w-2.5 rounded-full bg-sky-400" /> {t("geoipTrafficSeen")}
            </span>
          </div>
        </div>
      </div>

      {/* GeoIP Charts Side-by-Side */}
      <div className="grid gap-4 lg:grid-cols-2">
        <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
          <div className="mb-2 flex items-center gap-2 text-xs font-semibold text-zinc-200">
            <MapPin className="h-3.5 w-3.5 text-emerald-400" />
            {t("geoipChartTopCountries")}
          </div>
          {topCountries.length === 0 ? (
            <div className="flex h-52 items-center justify-center text-xs text-zinc-500">
              {t("geoipNoTrafficYet")}
            </div>
          ) : (
            <div className="h-52 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart
                  data={topCountries}
                  layout="vertical"
                  margin={{ top: 4, right: 16, left: 4, bottom: 0 }}
                >
                  <CartesianGrid strokeDasharray="3 3" stroke="#27272a" horizontal={false} />
                  <XAxis type="number" stroke="#71717a" fontSize={10} allowDecimals={false} />
                  <YAxis
                    type="category"
                    dataKey="country"
                    stroke="#a1a1aa"
                    fontSize={10}
                    width={70}
                  />
                  <ReTooltip
                    contentStyle={{
                      backgroundColor: "#18181b",
                      borderColor: "#27272a",
                      fontSize: 12,
                    }}
                  />
                  <Bar
                    dataKey="allowed"
                    name={t("geoipAllowed")}
                    stackId="g"
                    fill="#34d399"
                    className="cursor-pointer"
                    onClick={(d: any) => d?.country && focusCountry(d.country)}
                  />
                  <Bar
                    dataKey="blocked"
                    name={t("geoipBlocked")}
                    stackId="g"
                    fill="#fb7185"
                    className="cursor-pointer"
                    onClick={(d: any) => d?.country && focusCountry(d.country)}
                  />
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>

        <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
          <div className="mb-2 flex items-center gap-2 text-xs font-semibold text-zinc-200">
            <PieIcon className="h-3.5 w-3.5 text-sky-400" />
            {t("geoipChartDecisions")}
          </div>
          {totalAllowed + totalBlocked === 0 ? (
            <div className="flex h-52 items-center justify-center text-xs text-zinc-500">
              {t("geoipNoTrafficYet")}
            </div>
          ) : (
            <div className="flex h-52 items-center gap-6">
              <div className="h-44 w-44 shrink-0">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={decisionPie.filter((d) => d.value > 0)}
                      dataKey="value"
                      nameKey="name"
                      innerRadius={38}
                      outerRadius={66}
                      paddingAngle={2}
                    >
                      {decisionPie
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
              <div className="flex-1 space-y-3 text-xs">
                {decisionPie.map((d) => (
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
      </div>

      {/* Country Table & GeoIP Policy Settings */}
      <div className="grid gap-4 lg:grid-cols-12">
        <div className="lg:col-span-7 rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
          <h3 className="mb-3 text-sm font-semibold text-zinc-200">{t("geoipCountryTableTitle")}</h3>
          <div className="max-h-72 overflow-auto rounded-lg border border-zinc-800">
            <table className="w-full text-left text-xs">
              <thead className="sticky top-0 bg-zinc-950 text-zinc-400">
                <tr>
                  <th className="px-3 py-2">{t("geoipCountryCol")}</th>
                  <th className="px-3 py-2">{t("geoipAllowed")}</th>
                  <th className="px-3 py-2">{t("geoipBlocked")}</th>
                  <th className="px-3 py-2">{t("geoipPolicyCol")}</th>
                  <th className="px-3 py-2 text-right">{t("ruleActionCol")}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-800/70">
                {mergedCountries.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="px-3 py-6 text-center text-zinc-500">
                      {t("geoipNoTrafficYet")}
                    </td>
                  </tr>
                ) : (
                  mergedCountries.map((row) => (
                    <tr
                      key={row.country}
                      onClick={() => focusCountry(row.country)}
                      className="cursor-pointer hover:bg-zinc-800/30"
                    >
                      <td className="px-3 py-2">
                        <span className="font-mono font-semibold text-sky-400">{row.country}</span>
                        <span className="ml-2 text-zinc-300">{row.name}</span>
                      </td>
                      <td className="px-3 py-2 font-mono text-emerald-400">{row.allowed}</td>
                      <td className="px-3 py-2 font-mono text-rose-400">{row.blocked}</td>
                      <td className="px-3 py-2">
                        <span
                          className={`rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase ${
                            row.policy === "block"
                              ? "bg-rose-500/20 text-rose-300"
                              : row.policy === "allow"
                              ? "bg-emerald-500/20 text-emerald-300"
                              : "bg-zinc-800 text-zinc-400"
                          }`}
                        >
                          {row.policy}
                        </span>
                      </td>
                      <td
                        className="px-3 py-2 text-right whitespace-nowrap"
                        onClick={(e) => e.stopPropagation()}
                      >
                        <div className="inline-flex rounded bg-zinc-950 p-0.5 text-[10px]">
                          <button
                            type="button"
                            onClick={() => setQuickCountryPolicy(row.country, "clear")}
                            className="rounded px-2 py-0.5 text-zinc-400 hover:text-zinc-200"
                          >
                            {t("geoipActionClear")}
                          </button>
                          <button
                            type="button"
                            onClick={() => setQuickCountryPolicy(row.country, "allow")}
                            className="rounded px-2 py-0.5 text-emerald-300 hover:bg-emerald-500/15"
                          >
                            {t("geoipActionAllow")}
                          </button>
                          <button
                            type="button"
                            onClick={() => setQuickCountryPolicy(row.country, "block")}
                            className="rounded px-2 py-0.5 text-rose-300 hover:bg-rose-500/15"
                          >
                            {t("geoipActionBlock")}
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>

        {/* GeoIP Config & Custom CIDRs */}
        <div className="lg:col-span-5 rounded-xl border border-zinc-800 bg-zinc-900/60 p-4 space-y-3 text-xs">
          <h3 className="text-sm font-semibold text-zinc-200">{t("geoipTitle")}</h3>
          <div className="grid grid-cols-2 gap-2">
            <div>
              <label className="mb-1 block text-[11px] text-zinc-400">{t("geoipDbPath")}</label>
              <input
                value={cfg.db_path ?? ""}
                onChange={(e) => setCfg({ ...cfg, db_path: e.target.value || null })}
                placeholder="/etc/xenon/GeoLite2-Country.mmdb"
                className="w-full rounded border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 font-mono"
              />
            </div>
            <div>
              <label className="mb-1 block text-[11px] text-zinc-400">{t("geoipHeaderName")}</label>
              <input
                value={cfg.header_name}
                onChange={(e) => setCfg({ ...cfg, header_name: e.target.value })}
                className="w-full rounded border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 font-mono"
              />
            </div>
          </div>

          <div className="grid grid-cols-2 gap-2">
            <div>
              <label className="mb-1 block text-[11px] text-zinc-400">{t("allowCountriesLabel")}</label>
              <input
                value={allowInput}
                onChange={(e) => setAllowInput(e.target.value)}
                placeholder="FR, DE, US"
                className="w-full rounded border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 font-mono"
              />
            </div>
            <div>
              <label className="mb-1 block text-[11px] text-zinc-400">{t("blockCountriesLabel")}</label>
              <input
                value={blockInput}
                onChange={(e) => setBlockInput(e.target.value)}
                placeholder="KP"
                className="w-full rounded border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 font-mono"
              />
            </div>
          </div>

          <div className="pt-1 space-y-2">
            <div className="text-[11px] font-semibold text-zinc-300">{t("geoipCustomCidrsTitle")}</div>
            <div className="flex gap-1.5">
              <input
                value={newCidrCountry}
                onChange={(e) => setNewCidrCountry(e.target.value)}
                placeholder={t("geoipCidrCountryPlaceholder")}
                className="w-32 rounded border border-zinc-700 bg-zinc-950 px-2 py-1 font-mono"
              />
              <input
                value={newCidrValue}
                onChange={(e) => setNewCidrValue(e.target.value)}
                placeholder={t("geoipCidrValuePlaceholder")}
                className="flex-1 rounded border border-zinc-700 bg-zinc-950 px-2 py-1 font-mono"
              />
              <button
                type="button"
                onClick={addCustomCidr}
                className="inline-flex items-center gap-1 rounded bg-zinc-800 px-2.5 py-1 hover:bg-zinc-700"
              >
                <Plus className="h-3 w-3" /> {t("geoipAddCidrBtn")}
              </button>
            </div>
            <div className="relative">
              <Search className="pointer-events-none absolute left-2 top-1.5 h-3 w-3 text-zinc-500" />
              <input
                value={cidrSearch}
                onChange={(e) => setCidrSearch(e.target.value)}
                placeholder={t("geoipCidrSearchPlaceholder")}
                className="w-full rounded border border-zinc-700 bg-zinc-950 py-1 pl-6 pr-2 text-[11px] focus:border-sky-500 focus:outline-none"
              />
            </div>
            <div className="max-h-28 overflow-y-auto space-y-1">
              {Object.entries(cfg.custom_cidrs ?? {}).map(([country, cidrs]) =>
                cidrs
                  .filter((cidr) => {
                    const q = cidrSearch.trim().toLowerCase();
                    return !q || `${country} ${cidr}`.toLowerCase().includes(q);
                  })
                  .map((cidr) => (
                  <div
                    key={`${country}-${cidr}`}
                    className="flex items-center justify-between rounded border border-zinc-800 bg-zinc-950/70 px-2.5 py-1"
                  >
                    <span className="font-mono">
                      <strong className="text-sky-400">{country}</strong> · {cidr}
                    </span>
                    <button
                      type="button"
                      onClick={() => removeCustomCidr(country, cidr)}
                      className="text-zinc-500 hover:text-rose-400"
                    >
                      <Trash2 className="h-3 w-3" />
                    </button>
                  </div>
                ))
              )}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
