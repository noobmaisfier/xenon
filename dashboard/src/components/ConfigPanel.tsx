import React, { useEffect, useState } from "react";
import { RefreshCw, Save, Lock, Activity } from "lucide-react";
import { api } from "../api";
import { useI18n } from "../i18n";

export const ConfigPanel: React.FC<{ notify: (msg: string, err?: boolean) => void }> = ({ notify }) => {
  const { t } = useI18n();
  const [yaml, setYaml] = useState("");
  const [meta, setMeta] = useState<{ path: string; generation: number; parsed: any } | null>(null);
  const [tls, setTls] = useState<any>(null);
  const [saving, setSaving] = useState(false);

  const load = async () => {
    try {
      const [c, t] = await Promise.all([api.getConfig(), api.tlsStatus()]);
      setYaml(c.yaml);
      setMeta({ path: c.path, generation: c.generation, parsed: c.parsed });
      setTls(t);
    } catch (e: any) {
      notify(e.message, true);
    }
  };

  useEffect(() => {
    load();
  }, []);

  const saveYaml = async () => {
    setSaving(true);
    try {
      const res = await api.putConfig(yaml);
      notify(t("configSaved", { gen: res.generation }));
      load();
    } catch (e: any) {
      notify(t("configValidationFailed", { err: e.message }), true);
    } finally {
      setSaving(false);
    }
  };

  const reloadDisk = async () => {
    try {
      const res = await api.reloadConfig();
      notify(t("configReloadedDisk", { gen: res.generation }));
      load();
    } catch (e: any) {
      notify(e.message, true);
    }
  };

  const otel = meta?.parsed?.telemetry?.otel;

  return (
    <div className="space-y-6">
      <div className="grid gap-4 md:grid-cols-2">
        <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
          <div className="mb-2 flex items-center gap-2 text-sm font-semibold">
            <Lock className="h-4 w-4 text-emerald-400" />
            {t("tlsAutoCerts")}
          </div>
          {tls && (
            <div className="space-y-2 text-xs">
              <div className="text-zinc-400">
                {t("tlsMode")} <span className="font-mono text-zinc-100">{tls.mode}</span> · {t("tlsChallenge")}{" "}
                <span className="font-mono text-zinc-100">{tls.acme_challenge}</span>
              </div>
              {tls.certificates?.map((c: any, idx: number) => (
                <div key={idx} className="rounded-lg border border-zinc-800 bg-zinc-950/60 p-2.5">
                  <div className="font-mono text-sky-400">{c.domains.join(", ")}</div>
                  <div className="text-[11px] text-zinc-400">
                    Source: {c.source} · {t("tlsExpires")} {c.expires_at ?? "N/A"}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
          <div className="mb-2 flex items-center gap-2 text-sm font-semibold">
            <Activity className="h-4 w-4 text-sky-400" />
            {t("otelSamplingTitle")}
          </div>
          {otel ? (
            <div className="space-y-1.5 text-xs text-zinc-300">
              <div>
                {t("otelEndpoint")} <span className="font-mono text-sky-400">{otel.endpoint}</span> (
                {otel.enabled ? t("otelActive") : t("otelInactive")})
              </div>
              <div>
                {t("otelErrors", { min: otel.conditional_sampling.error_status_min })}{" "}
                <strong className="text-emerald-400">100%</strong> · WAF/Bot:{" "}
                <strong className="text-emerald-400">100%</strong>
              </div>
              <div>
                {t("otelSlowReqs", { ms: otel.conditional_sampling.slow_request_threshold_ms })}{" "}
                <strong className="text-emerald-400">100%</strong>
              </div>
              <div>
                {t("otelHealthyReqs")}{" "}
                <strong className="text-sky-400">
                  {(otel.conditional_sampling.healthy_sample_rate * 100).toFixed(1)}%
                </strong>
              </div>
            </div>
          ) : (
            <div className="text-xs text-zinc-500">{t("loading")}</div>
          )}
        </div>
      </div>

      <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-sm font-semibold">{t("yamlEditorTitle")}</h3>
            <p className="font-mono text-[11px] text-zinc-500">
              {meta?.path} · {t("generationLabel", { gen: meta?.generation ?? 1 })}
            </p>
          </div>
          <div className="flex gap-2">
            <button
              onClick={reloadDisk}
              className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-700 bg-zinc-800 px-3 py-1.5 text-xs hover:bg-zinc-700"
            >
              <RefreshCw className="h-3.5 w-3.5" /> {t("reloadFromDisk")}
            </button>
            <button
              disabled={saving}
              onClick={saveYaml}
              className="inline-flex items-center gap-1.5 rounded-lg bg-sky-500 px-4 py-1.5 text-xs font-semibold text-zinc-950 hover:bg-sky-400 disabled:opacity-50"
            >
              <Save className="h-3.5 w-3.5" /> {saving ? t("validating") : t("validateAndApply")}
            </button>
          </div>
        </div>
        <textarea
          value={yaml}
          onChange={(e) => setYaml(e.target.value)}
          rows={22}
          spellCheck={false}
          className="w-full rounded-lg border border-zinc-800 bg-zinc-950 p-3 font-mono text-xs leading-relaxed text-zinc-200 focus:border-sky-500 focus:outline-none"
        />
      </div>
    </div>
  );
};
