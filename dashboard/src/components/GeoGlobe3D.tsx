import React, { useEffect, useMemo, useRef, useState } from "react";
import Globe, { type GlobeMethods } from "react-globe.gl";
import { feature } from "topojson-client";
import worldAtlas from "world-atlas/countries-110m.json";
import { lookupCountryGeo, resolveWorldAtlasAlpha2 } from "../data/countryCoords";
import type { CountryTrafficStat } from "./GeoWorldMap";

interface GeoGlobe3DProps {
  dark: boolean;
  statsByCode: Map<string, CountryTrafficStat>;
  focusedCountry: string | null;
  onSelectCountry: (code: string) => void;
  /** Protected origin the traffic arcs converge to. */
  target?: { lat: number; lng: number };
  labels: {
    allowed: string;
    blocked: string;
    policy: string;
    hint: string;
  };
}

const escapeHtml = (raw: unknown): string =>
  String(raw ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");

const DEFAULT_TARGET = { lat: 48.86, lng: 2.35 };

const COLORS = {
  allow: "#34d399",
  block: "#fb7185",
  traffic: "#38bdf8",
};

function hasWebGL(): boolean {
  try {
    const c = document.createElement("canvas");
    return !!(c.getContext("webgl2") || c.getContext("webgl"));
  } catch {
    return false;
  }
}

const GeoGlobe3D: React.FC<GeoGlobe3DProps> = ({
  dark,
  statsByCode,
  focusedCountry,
  onSelectCountry,
  target = DEFAULT_TARGET,
  labels,
}) => {
  const globeRef = useRef<GlobeMethods | undefined>(undefined);
  const wrapRef = useRef<HTMLDivElement | null>(null);
  const [width, setWidth] = useState(720);
  const [hoveredCountry, setHoveredCountry] = useState<string | null>(null);
  const [webgl] = useState(hasWebGL);

  // Solid-colour ocean texture generated locally (no external CDN / texture file).
  const oceanTexture = useMemo(() => {
    const c = document.createElement("canvas");
    c.width = 8;
    c.height = 8;
    const ctx = c.getContext("2d");
    if (ctx) {
      ctx.fillStyle = dark ? "#14213d" : "#cfe3fb";
      ctx.fillRect(0, 0, 8, 8);
    }
    return c.toDataURL("image/png");
  }, [dark]);

  const countries = useMemo(() => {
    const topo = worldAtlas as any;
    const fc = feature(topo, topo.objects.countries) as any;
    return (fc.features as any[])
      .filter((f) => String(f.id) !== "010")
      .map((f) => {
        const name = String(f.properties?.name ?? "Unknown");
        f.properties = { ...f.properties, name, alpha2: resolveWorldAtlasAlpha2(f.id, name) };
        return f;
      });
  }, []);

  useEffect(() => {
    const el = wrapRef.current;
    if (!el) return;
    const update = () => setWidth(Math.max(320, Math.floor(el.clientWidth)));
    update();
    const ro = new ResizeObserver(update);
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  // Slow auto-rotation + ocean colour that follows the theme.
  useEffect(() => {
    const g = globeRef.current;
    if (!g) return;
    const controls = g.controls() as any;
    controls.autoRotate = true;
    controls.autoRotateSpeed = 0.45;
    controls.enableZoom = true;
    controls.minDistance = 160;
    controls.maxDistance = 420;
    g.pointOfView({ lat: 25, lng: 10, altitude: 1.65 }, 0);
  }, [webgl]);

  // Fly to the country selected in the list / map.
  useEffect(() => {
    if (!focusedCountry) return;
    const geo = lookupCountryGeo(focusedCountry);
    const g = globeRef.current;
    if (!geo || !g) return;
    g.pointOfView({ lat: geo.lat, lng: geo.lon, altitude: 1.7 }, 900);
  }, [focusedCountry]);

  const statOf = (d: any): CountryTrafficStat | undefined => {
    const code = d?.properties?.alpha2;
    return code ? statsByCode.get(String(code).toUpperCase()) : undefined;
  };

  const capColor = (d: any) => {
    const code = d?.properties?.alpha2 ? String(d.properties.alpha2).toUpperCase() : null;
    const s = statOf(d);
    const highlighted =
      (focusedCountry && code === focusedCountry) || (hoveredCountry && code === hoveredCountry);
    if (s) {
      if (s.policy === "block" || s.blocked > 0) return highlighted ? "#fda4af" : "rgba(251,113,133,0.78)";
      if (s.policy === "allow") return highlighted ? "#6ee7b7" : "rgba(52,211,153,0.72)";
      if (s.total > 0) return highlighted ? "rgba(125,211,252,0.55)" : "rgba(56,189,248,0.32)";
    }
    if (highlighted) return dark ? "rgba(100,116,139,0.7)" : "rgba(100,116,139,0.6)";
    return dark ? "rgba(71,85,105,0.55)" : "rgba(100,116,139,0.45)";
  };

  const arcs = useMemo(() => {
    const out: Array<{
      sLat: number;
      sLng: number;
      color: string;
      stroke: number;
    }> = [];
    for (const [code, s] of statsByCode.entries()) {
      if (s.total <= 0) continue;
      const geo = lookupCountryGeo(code);
      if (!geo) continue;
      const color = s.policy === "block" || s.blocked > 0 ? COLORS.block : s.policy === "allow" ? COLORS.allow : COLORS.traffic;
      out.push({
        sLat: geo.lat,
        sLng: geo.lon,
        color,
        stroke: Math.min(0.9, 0.25 + Math.log10(s.total + 1) * 0.2),
      });
    }
    return out;
  }, [statsByCode]);

  const rings = useMemo(() => {
    const out: Array<{ lat: number; lng: number }> = [];
    for (const [code, s] of statsByCode.entries()) {
      if (s.blocked <= 0 && s.policy !== "block") continue;
      const geo = lookupCountryGeo(code);
      if (geo) out.push({ lat: geo.lat, lng: geo.lon });
    }
    return out;
  }, [statsByCode]);

  if (!webgl) {
    return (
      <div className="flex h-64 items-center justify-center rounded-lg border border-zinc-800 text-xs text-zinc-400">
        WebGL is not available in this browser — use the 2D map instead.
      </div>
    );
  }

  return (
    <div ref={wrapRef} className="relative w-full overflow-hidden rounded-lg">
      <Globe
        ref={globeRef as React.MutableRefObject<GlobeMethods | undefined>}
        width={width}
        height={500}
        backgroundColor="rgba(0,0,0,0)"
        globeImageUrl={oceanTexture}
        showAtmosphere
        atmosphereColor={dark ? "#38bdf8" : "#60a5fa"}
        atmosphereAltitude={0.18}
        polygonsData={countries}
        polygonCapColor={capColor}
        polygonSideColor={() => "rgba(15,23,42,0.35)"}
        polygonStrokeColor={() => (dark ? "rgba(148,163,184,0.35)" : "rgba(51,65,85,0.35)")}
        polygonAltitude={(d: any) => {
          const s = statOf(d);
          const focused = focusedCountry && d?.properties?.alpha2 === focusedCountry;
          if (focused) return 0.06;
          return s && (s.total > 0 || s.policy !== "default") ? 0.02 : 0.006;
        }}
        polygonsTransitionDuration={250}
        polygonLabel={(d: any) => {
          const code = d?.properties?.alpha2;
          const name = escapeHtml(d?.properties?.name ?? code ?? "");
          const safeCode = escapeHtml(code);
          const s = statOf(d);
          const policy = escapeHtml(s ? s.policy : "default");
          const stats = s
            ? `<div>${escapeHtml(labels.allowed)}: <b style="color:${COLORS.allow}">${Number(s.allowed) || 0}</b> · ${escapeHtml(labels.blocked)}: <b style="color:${COLORS.block}">${Number(s.blocked) || 0}</b></div>`
            : "";
          return `<div style="background:rgba(9,9,11,0.92);border:1px solid #3f3f46;border-radius:8px;padding:6px 10px;font:12px system-ui;color:#e4e4e7">
            <div style="font-weight:600">${name}${code ? ` <span style="color:#38bdf8;font-family:monospace">${safeCode}</span>` : ""}</div>
            ${stats}
            <div style="color:#a1a1aa">${escapeHtml(labels.policy)}: ${policy}</div>
          </div>`;
        }}
        onPolygonClick={(d: any) => {
          const code = d?.properties?.alpha2;
          if (code) onSelectCountry(String(code).toUpperCase());
        }}
        onPolygonHover={(d: any) => {
          const code = d?.properties?.alpha2 ? String(d.properties.alpha2).toUpperCase() : null;
          setHoveredCountry(code);
          const g = globeRef.current;
          if (g) (g.controls() as any).autoRotate = !d;
        }}
        arcsData={arcs}
        arcStartLat={(d: any) => d.sLat}
        arcStartLng={(d: any) => d.sLng}
        arcEndLat={target.lat}
        arcEndLng={target.lng}
        arcColor={(d: any) => [d.color, "rgba(255,255,255,0.15)"]}
        arcStroke={(d: any) => d.stroke}
        arcDashLength={0.45}
        arcDashGap={0.8}
        arcDashAnimateTime={2600}
        arcAltitudeAutoScale={0.4}
        ringsData={rings}
        ringLat={(d: any) => d.lat}
        ringLng={(d: any) => d.lng}
        ringColor={() => (t: number) => `rgba(251,113,133,${1 - t})`}
        ringMaxRadius={4}
        ringPropagationSpeed={2}
        ringRepeatPeriod={1400}
      />
      <div className="pointer-events-none absolute bottom-2 left-3 text-[10px] text-zinc-500">{labels.hint}</div>
    </div>
  );
};

export default GeoGlobe3D;
