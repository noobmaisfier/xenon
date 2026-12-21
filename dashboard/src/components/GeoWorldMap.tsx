import React, { useEffect, useMemo, useRef, useState } from "react";
import { geoGraticule10, geoNaturalEarth1, geoPath } from "d3-geo";
import { feature } from "topojson-client";
import { Minus, Plus, RotateCcw } from "lucide-react";
import worldAtlas from "world-atlas/countries-110m.json";
import { lookupCountryGeo, resolveWorldAtlasAlpha2 } from "../data/countryCoords";

export interface CountryTrafficStat {
  country: string;
  allowed: number;
  blocked: number;
  total: number;
  policy: "allow" | "block" | "default";
}

interface GeoWorldMapProps {
  dark: boolean;
  statsByCode: Map<string, CountryTrafficStat>;
  focusedCountry: string | null;
  onSelectCountry: (code: string) => void;
  labels: {
    allowed: string;
    blocked: string;
    policy: string;
    clickHint: string;
    resetView: string;
  };
}

interface ParsedCountryFeature {
  key: string;
  alpha2: string | null;
  name: string;
  d: string;
}

interface HoverState {
  code: string;
  name: string;
  allowed: number;
  blocked: number;
  policy: "allow" | "block" | "default";
  x: number;
  y: number;
}

const SVG_W = 960;
const SVG_H = 470;

export const GeoWorldMap: React.FC<GeoWorldMapProps> = ({
  dark,
  statsByCode,
  focusedCountry,
  onSelectCountry,
  labels,
}) => {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const svgRef = useRef<SVGSVGElement | null>(null);
  const [zoom, setZoom] = useState(1);
  const [pan, setPan] = useState({ x: 0, y: 0 });
  const zoomRef = useRef(zoom);
  zoomRef.current = zoom;
  const [hover, setHover] = useState<HoverState | null>(null);
  const dragRef = useRef<{
    startX: number;
    startY: number;
    origPanX: number;
    origPanY: number;
    moved: boolean;
  } | null>(null);

  const { features, graticulePath, projection } = useMemo(() => {
    const topo = worldAtlas as any;
    const fc = feature(topo, topo.objects.countries) as any;
    const filtered = (fc.features as any[]).filter((f) => String(f.id) !== "010");
    const landFc = { type: "FeatureCollection", features: filtered } as any;

    const proj = geoNaturalEarth1().fitExtent(
      [
        [14, 14],
        [SVG_W - 14, SVG_H - 14],
      ],
      landFc
    );
    const pathGen = geoPath(proj);

    const parsed: ParsedCountryFeature[] = filtered.map((f, idx) => {
      const name = String(f.properties?.name ?? "Unknown");
      const alpha2 = resolveWorldAtlasAlpha2(f.id, name);
      return {
        key: `${f.id ?? name}-${idx}`,
        alpha2,
        name,
        d: pathGen(f) || "",
      };
    });

    return {
      features: parsed,
      graticulePath: pathGen(geoGraticule10()) || "",
      projection: proj,
    };
  }, []);

  const markers = useMemo(() => {
    const out: Array<{
      code: string;
      name: string;
      x: number;
      y: number;
      stat: CountryTrafficStat;
    }> = [];
    for (const [code, stat] of statsByCode.entries()) {
      if (stat.total <= 0 && stat.policy === "default") continue;
      const geo = lookupCountryGeo(code);
      if (!geo) continue;
      const pt = projection([geo.lon, geo.lat]);
      if (!pt) continue;
      out.push({ code, name: geo.name, x: pt[0], y: pt[1], stat });
    }
    return out;
  }, [statsByCode, projection]);

  const getFill = (alpha2: string | null, isHovered: boolean) => {
    const stat = alpha2 ? statsByCode.get(alpha2) : undefined;
    if (stat) {
      if (stat.policy === "block" || stat.blocked > 0) {
        return isHovered ? "#fb7185" : dark ? "#e11d48" : "#f43f5e";
      }
      if (stat.policy === "allow") {
        return isHovered ? "#34d399" : dark ? "#059669" : "#10b981";
      }
      if (stat.total > 0) {
        return isHovered ? "#7dd3fc" : dark ? "#0284c7" : "#38bdf8";
      }
    }
    if (isHovered) return dark ? "#334155" : "#cbd5e1";
    return dark ? "#182132" : "#e2e8f0";
  };

  const clampPan = (nx: number, ny: number, z: number) => {
    const maxX = ((z - 1) * SVG_W) / 2;
    const maxY = ((z - 1) * SVG_H) / 2;
    return {
      x: Math.max(-maxX, Math.min(maxX, nx)),
      y: Math.max(-maxY, Math.min(maxY, ny)),
    };
  };

  const applyZoom = (nextZoom: number) => {
    const clamped = Math.max(1, Math.min(6, Number(nextZoom.toFixed(2))));
    setZoom(clamped);
    setPan((prev) => clampPan(prev.x, prev.y, clamped));
  };

  const updateHoverPos = (
    e: React.MouseEvent<SVGElement>,
    code: string,
    name: string,
    stat?: CountryTrafficStat
  ) => {
    const rect = containerRef.current?.getBoundingClientRect();
    if (!rect) return;
    setHover({
      code,
      name,
      allowed: stat?.allowed ?? 0,
      blocked: stat?.blocked ?? 0,
      policy: stat?.policy ?? "default",
      x: e.clientX - rect.left,
      y: e.clientY - rect.top,
    });
  };

  // Transform around SVG center
  const transform = `translate(${SVG_W / 2 + pan.x}, ${SVG_H / 2 + pan.y}) scale(${zoom}) translate(${
    -SVG_W / 2
  }, ${-SVG_H / 2})`;

  useEffect(() => {
    const svg = svgRef.current;
    if (!svg) return;
    const onWheel = (e: WheelEvent) => {
      if (e.ctrlKey || zoomRef.current > 1 || e.deltaY < 0) {
        e.preventDefault();
        applyZoom(zoomRef.current * (e.deltaY < 0 ? 1.18 : 0.85));
      }
    };
    svg.addEventListener("wheel", onWheel, { passive: false });
    return () => svg.removeEventListener("wheel", onWheel);
  }, []);

  return (
    <div
      ref={containerRef}
      className={`relative w-full overflow-hidden rounded-xl border ${
        dark
          ? "border-zinc-800/90 bg-gradient-to-b from-slate-950 via-slate-950 to-slate-900"
          : "border-zinc-200 bg-gradient-to-b from-sky-50/70 via-slate-50 to-sky-50/40"
      }`}
    >
      {/* Zoom Controls */}
      <div
        className={`absolute right-3 top-3 z-10 flex items-center gap-1 rounded-lg border p-1 backdrop-blur ${
          dark
            ? "border-zinc-800 bg-zinc-950/85 text-zinc-300"
            : "border-zinc-200 bg-white/90 text-slate-700 shadow-sm"
        }`}
      >
        <button
          type="button"
          onClick={() => applyZoom(zoom * 1.35)}
          title="Zoom +"
          className={`rounded p-1 ${dark ? "hover:bg-zinc-800" : "hover:bg-slate-100"}`}
        >
          <Plus className="h-3.5 w-3.5" />
        </button>
        <button
          type="button"
          onClick={() => applyZoom(zoom / 1.35)}
          title="Zoom -"
          className={`rounded p-1 ${dark ? "hover:bg-zinc-800" : "hover:bg-slate-100"}`}
        >
          <Minus className="h-3.5 w-3.5" />
        </button>
        <button
          type="button"
          onClick={() => {
            setZoom(1);
            setPan({ x: 0, y: 0 });
          }}
          title={labels.resetView}
          className={`rounded p-1 ${dark ? "hover:bg-zinc-800" : "hover:bg-slate-100"}`}
        >
          <RotateCcw className="h-3.5 w-3.5" />
        </button>
      </div>

      <svg
        ref={svgRef}
        viewBox={`0 0 ${SVG_W} ${SVG_H}`}
        className={`block h-[420px] sm:h-[480px] lg:h-[520px] w-full select-none ${
          zoom > 1 ? "cursor-grab active:cursor-grabbing" : ""
        }`}
        onPointerDown={(e) => {
          dragRef.current = {
            startX: e.clientX,
            startY: e.clientY,
            origPanX: pan.x,
            origPanY: pan.y,
            moved: false,
          };
        }}
        onPointerMove={(e) => {
          if (!dragRef.current) return;
          const dx = e.clientX - dragRef.current.startX;
          const dy = e.clientY - dragRef.current.startY;
          if (Math.abs(dx) > 4 || Math.abs(dy) > 4) {
            dragRef.current.moved = true;
          }
          if (zoom > 1 && dragRef.current.moved) {
            const rect = containerRef.current?.getBoundingClientRect();
            const scaleX = rect ? SVG_W / rect.width : 1;
            const scaleY = rect ? SVG_H / rect.height : 1;
            setPan(clampPan(dragRef.current.origPanX + dx * scaleX, dragRef.current.origPanY + dy * scaleY, zoom));
          }
        }}
        onPointerUp={() => {
          dragRef.current = null;
        }}
        onPointerLeave={() => {
          dragRef.current = null;
          setHover(null);
        }}
      >
        <g transform={transform}>
          {/* Graticule grid */}
          <path
            d={graticulePath}
            fill="none"
            stroke={dark ? "rgba(148,163,184,0.09)" : "rgba(100,116,139,0.16)"}
            strokeWidth={0.6 / zoom}
          />

          {/* Countries */}
          {features.map((f) => {
            const isSelected = Boolean(f.alpha2 && focusedCountry === f.alpha2);
            const isHovered = Boolean(f.alpha2 && hover?.code === f.alpha2);
            const stat = f.alpha2 ? statsByCode.get(f.alpha2) : undefined;
            return (
              <path
                key={f.key}
                d={f.d}
                fill={getFill(f.alpha2, isHovered)}
                stroke={
                  isSelected
                    ? "#facc15"
                    : isHovered
                    ? "#38bdf8"
                    : dark
                    ? "#334155"
                    : "#cbd5e1"
                }
                strokeWidth={(isSelected ? 1.8 : isHovered ? 1.2 : 0.55) / zoom}
                className={f.alpha2 ? "cursor-pointer transition-colors duration-150" : undefined}
                onMouseMove={(e) => {
                  if (!f.alpha2) return;
                  updateHoverPos(e, f.alpha2, f.name, stat);
                }}
                onMouseLeave={() => setHover(null)}
                onClick={() => {
                  if (dragRef.current?.moved) return;
                  if (f.alpha2) onSelectCountry(f.alpha2);
                }}
              />
            );
          })}

          {/* Pulse markers for active GeoIP sources / custom labels (e.g. TESTGEO) */}
          {markers.map((m) => {
            const isBlocked = m.stat.policy === "block" || m.stat.blocked > 0;
            const isAllowed = m.stat.policy === "allow";
            const color = isBlocked ? "#fb7185" : isAllowed ? "#34d399" : "#38bdf8";
            const r = Math.min(8, 3.6 + Math.log10(m.stat.total + 1) * 1.8) / Math.sqrt(zoom);
            return (
              <g
                key={m.code}
                transform={`translate(${m.x}, ${m.y})`}
                className="cursor-pointer"
                onMouseMove={(e) => updateHoverPos(e, m.code, m.name, m.stat)}
                onMouseLeave={() => setHover(null)}
                onClick={(e) => {
                  e.stopPropagation();
                  if (!dragRef.current?.moved) onSelectCountry(m.code);
                }}
              >
                <circle r={r * 1.85} fill={color} fillOpacity={0.22} />
                <circle
                  r={r}
                  fill={color}
                  stroke={dark ? "#09090b" : "#ffffff"}
                  strokeWidth={1.1 / Math.sqrt(zoom)}
                />
              </g>
            );
          })}
        </g>
      </svg>

      {/* Floating Tooltip */}
      {hover && (
        <div
          className={`pointer-events-none absolute z-20 min-w-[175px] rounded-lg border px-3 py-2 text-xs shadow-xl backdrop-blur ${
            dark
              ? "border-zinc-700 bg-zinc-950/95 text-zinc-100"
              : "border-slate-200 bg-white/95 text-slate-900"
          }`}
          style={{
            left: Math.min(Math.max(12, hover.x + 14), (containerRef.current?.clientWidth ?? 600) - 200),
            top: Math.max(12, hover.y - 16),
          }}
        >
          <div className="flex items-center justify-between gap-2 font-semibold">
            <span>
              <span className="font-mono text-sky-400">{hover.code}</span> · {hover.name}
            </span>
          </div>
          <div className="mt-1.5 space-y-0.5 text-[11px] text-zinc-300">
            <div className="flex justify-between gap-4">
              <span>{labels.policy}</span>
              <span className="font-mono uppercase">{hover.policy}</span>
            </div>
            <div className="flex justify-between gap-4">
              <span className="text-emerald-400">{labels.allowed}</span>
              <span className="font-mono font-semibold text-emerald-400">{hover.allowed}</span>
            </div>
            <div className="flex justify-between gap-4">
              <span className="text-rose-400">{labels.blocked}</span>
              <span className="font-mono font-semibold text-rose-400">{hover.blocked}</span>
            </div>
          </div>
          <div className="mt-1 border-t border-zinc-800 pt-1 text-[10px] text-zinc-400">
            {labels.clickHint}
          </div>
        </div>
      )}
    </div>
  );
};
