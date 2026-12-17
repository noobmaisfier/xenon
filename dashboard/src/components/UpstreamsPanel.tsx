import React, { useEffect, useState } from "react";
import { Server, Route } from "lucide-react";
import { api } from "../api";
import { useI18n } from "../i18n";
import type { UpstreamPoolStatus } from "../types";

export const UpstreamsPanel: React.FC<{ notify: (msg: string, err?: boolean) => void }> = ({ notify }) => {
  const { t } = useI18n();
  const [pools, setPools] = useState<UpstreamPoolStatus[]>([]);
  const [routesData, setRoutesData] = useState<{ routes: any[]; rate_limit: any } | null>(null);

  const load = async () => {
    try {
      const [u, r] = await Promise.all([api.upstreamsHealth(), api.routes()]);
      setPools(u);
      setRoutesData(r);
    } catch (e: any) {
      notify(e.message, true);
    }
  };

  useEffect(() => {
    load();
    const id = setInterval(load, 4000);
    return () => clearInterval(id);
  }, []);

  return (
    <div className="space-y-6">
      <div className="grid gap-4 md:grid-cols-2">
        {pools.map((pool) => (
          <div key={pool.name} className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
            <div className="mb-3 flex items-center justify-between">
              <div className="flex items-center gap-2">
                <Server className="h-4 w-4 text-sky-400" />
                <span className="font-semibold">{pool.name}</span>
              </div>
              <span className="rounded bg-zinc-800 px-2 py-0.5 font-mono text-[11px] text-zinc-300">
                {pool.strategy}
              </span>
            </div>
            <div className="space-y-2">
              {pool.servers.map((s) => (
                <div
                  key={`${s.addr}-${s.resolved}`}
                  className="flex items-center justify-between rounded-lg border border-zinc-800 bg-zinc-950/60 px-3 py-2 text-xs"
                >
                  <div>
                    <div className="font-mono text-zinc-200">{s.addr}</div>
                    <div className="font-mono text-[10px] text-zinc-500">
                      {t("resolvedLabel", { resolved: s.resolved, weight: s.weight })}
                    </div>
                  </div>
                  <span
                    className={`rounded-full px-2.5 py-0.5 text-[10px] font-semibold ${
                      s.healthy ? "bg-emerald-500/20 text-emerald-300" : "bg-rose-500/20 text-rose-300"
                    }`}
                  >
                    {s.healthy ? t("healthy") : t("unhealthy")}
                  </span>
                </div>
              ))}
            </div>
          </div>
        ))}
      </div>

      {routesData && (
        <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
          <div className="mb-3 flex items-center justify-between">
            <div className="flex items-center gap-2">
              <Route className="h-4 w-4 text-sky-400" />
              <h3 className="text-sm font-semibold">
                {t("configuredRoutes", { count: routesData.routes.length })}
              </h3>
            </div>
            <span className="text-xs text-zinc-400">
              {t("globalRateLimit")}{" "}
              {routesData.rate_limit.enabled
                ? `${routesData.rate_limit.default_rps} req/${routesData.rate_limit.window_secs}s (${routesData.rate_limit.backend})`
                : t("disabled")}
            </span>
          </div>
          <div className="overflow-x-auto rounded-lg border border-zinc-800">
            <table className="w-full text-left text-xs">
              <thead className="bg-zinc-950 text-zinc-400">
                <tr>
                  <th className="px-3 py-2">{t("colRouteId")}</th>
                  <th className="px-3 py-2">{t("colHosts")}</th>
                  <th className="px-3 py-2">{t("colPath")}</th>
                  <th className="px-3 py-2">Upstream</th>
                  <th className="px-3 py-2">{t("colOverrides")}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-800/70">
                {routesData.routes.map((r: any) => (
                  <tr key={r.id}>
                    <td className="px-3 py-2 font-semibold text-zinc-200">{r.id}</td>
                    <td className="px-3 py-2 font-mono text-zinc-400">{r.hosts?.join(", ") || "*"}</td>
                    <td className="px-3 py-2 font-mono text-sky-400">
                      {r.path_exact || r.path_prefix || r.path_regex || "/"}
                    </td>
                    <td className="px-3 py-2 font-mono text-zinc-300">{r.upstream}</td>
                    <td className="px-3 py-2 text-zinc-400">
                      {r.rate_limit_override ? `RL ${r.rate_limit_override.burst}/${r.rate_limit_override.window_secs}s` : "-"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
};
