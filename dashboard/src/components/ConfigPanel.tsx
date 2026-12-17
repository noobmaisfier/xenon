import React, { useEffect, useState } from "react";
import * as Switch from "@radix-ui/react-switch";
import { RefreshCw, Save, Lock, Activity, Globe, Sliders, Plus, Trash2 } from "lucide-react";
import { api } from "../api";
import { useI18n } from "../i18n";
import { YamlCodeEditor, parseServerYamlError, type YamlErrorInfo } from "./YamlCodeEditor";

export const ConfigPanel: React.FC<{ notify: (msg: string, err?: boolean) => void; dark: boolean }> = ({
  notify,
  dark,
}) => {
  const { t } = useI18n();
  const [yaml, setYaml] = useState("");
  const [originalYaml, setOriginalYaml] = useState("");
  const [serverYamlError, setServerYamlError] = useState<YamlErrorInfo | null>(null);
  const [hasYamlSyntaxError, setHasYamlSyntaxError] = useState(false);
  const [meta, setMeta] = useState<{ path: string; generation: number; parsed: any } | null>(null);
  const [draft, setDraft] = useState<any>(null);
  const [tls, setTls] = useState<any>(null);
  const [saving, setSaving] = useState(false);

  // Visual helper text states
  const [ipAllowText, setIpAllowText] = useState("");
  const [ipDenyText, setIpDenyText] = useState("");
  const [allowCountriesText, setAllowCountriesText] = useState("");
  const [blockCountriesText, setBlockCountriesText] = useState("");
  const [otelHeaders, setOtelHeaders] = useState<{ k: string; v: string }[]>([]);

  const syncVisualFromParsed = (parsed: any) => {
    const clone = JSON.parse(JSON.stringify(parsed));
    setDraft(clone);
    setIpAllowText((clone?.server?.ip_allow ?? []).join(", "));
    setIpDenyText((clone?.server?.ip_deny ?? []).join(", "));
    setAllowCountriesText((clone?.geoip?.allow_countries ?? []).join(", "));
    setBlockCountriesText((clone?.geoip?.block_countries ?? []).join(", "));
    const hdrEntries = Object.entries(clone?.telemetry?.otel?.headers ?? {}).map(([k, v]) => ({
      k,
      v: String(v),
    }));
    setOtelHeaders(hdrEntries);
  };

  const load = async () => {
    try {
      const [c, tStatus] = await Promise.all([api.getConfig(), api.tlsStatus()]);
      setYaml(c.yaml);
      setOriginalYaml(c.yaml);
      setServerYamlError(null);
      setMeta({ path: c.path, generation: c.generation, parsed: c.parsed });
      syncVisualFromParsed(c.parsed);
      setTls(tStatus);
    } catch (e: any) {
      notify(e.message, true);
    }
  };

  useEffect(() => {
    load();
  }, []);

  const saveYaml = async () => {
    if (hasYamlSyntaxError || saving) return;
    setSaving(true);
    setServerYamlError(null);
    try {
      const res = await api.putConfig(yaml);
      notify(t("configSaved", { gen: res.generation }));
      await load();
    } catch (e: any) {
      const errMsg = e?.message ? String(e.message) : "Validation failed";
      setServerYamlError(parseServerYamlError(errMsg));
      notify(t("configValidationFailed", { err: errMsg }), true);
    } finally {
      setSaving(false);
    }
  };

  const saveVisualSettings = async () => {
    if (!draft) return;
    setSaving(true);
    try {
      const splitCsv = (s: string) =>
        s
          .split(",")
          .map((x) => x.trim())
          .filter(Boolean);

      const headersMap: Record<string, string> = {};
      for (const h of otelHeaders) {
        if (h.k.trim()) headersMap[h.k.trim()] = h.v;
      }

      const nextCfg = {
        ...draft,
        server: {
          ...draft.server,
          ip_allow: splitCsv(ipAllowText),
          ip_deny: splitCsv(ipDenyText),
        },
        geoip: {
          ...draft.geoip,
          allow_countries: splitCsv(allowCountriesText).map((c) => c.toUpperCase()),
          block_countries: splitCsv(blockCountriesText).map((c) => c.toUpperCase()),
        },
        telemetry: {
          ...draft.telemetry,
          otel: {
            ...draft.telemetry.otel,
            headers: headersMap,
          },
        },
      };

      const res = await api.putStructuredConfig(nextCfg);
      notify(t("configSaved", { gen: res.generation }));
      await load();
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

      {/* Visual Settings Editor */}
      {draft && (
        <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4 space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-sm font-semibold">
              <Sliders className="h-4 w-4 text-sky-400" />
              {t("visualSettingsTitle")}
            </div>
            <button
              disabled={saving}
              onClick={saveVisualSettings}
              className="inline-flex items-center gap-1.5 rounded-lg bg-sky-500 px-4 py-1.5 text-xs font-semibold text-zinc-950 hover:bg-sky-400 disabled:opacity-50"
            >
              <Save className="h-3.5 w-3.5" /> {saving ? t("validating") : t("saveVisualSettings")}
            </button>
          </div>

          <div className="grid gap-4 md:grid-cols-2">
            {/* Compression & ETag */}
            <div className="rounded-lg border border-zinc-800 bg-zinc-950/60 p-3 space-y-2.5 text-xs">
              <div className="font-semibold text-zinc-200">{t("compressionEtagTitle")}</div>
              <label className="flex items-center justify-between">
                <span>{t("enableCompression")}</span>
                <Switch.Root
                  checked={Boolean(draft.server.compression?.enabled)}
                  onCheckedChange={(v) =>
                    setDraft({
                      ...draft,
                      server: {
                        ...draft.server,
                        compression: { ...draft.server.compression, enabled: v },
                      },
                    })
                  }
                  className="relative h-5 w-9 rounded-full bg-zinc-700 data-[state=checked]:bg-emerald-500"
                >
                  <Switch.Thumb className="block h-4 w-4 translate-x-0.5 rounded-full bg-white transition data-[state=checked]:translate-x-4" />
                </Switch.Root>
              </label>
              <label className="flex items-center justify-between">
                <span>{t("enableEtag")}</span>
                <Switch.Root
                  checked={Boolean(draft.server.etag_enabled)}
                  onCheckedChange={(v) =>
                    setDraft({ ...draft, server: { ...draft.server, etag_enabled: v } })
                  }
                  className="relative h-5 w-9 rounded-full bg-zinc-700 data-[state=checked]:bg-emerald-500"
                >
                  <Switch.Thumb className="block h-4 w-4 translate-x-0.5 rounded-full bg-white transition data-[state=checked]:translate-x-4" />
                </Switch.Root>
              </label>
              <label className="flex items-center justify-between">
                <span>{t("preserveEtag")}</span>
                <Switch.Root
                  checked={Boolean(draft.server.compression?.preserve_etag)}
                  onCheckedChange={(v) =>
                    setDraft({
                      ...draft,
                      server: {
                        ...draft.server,
                        compression: { ...draft.server.compression, preserve_etag: v },
                      },
                    })
                  }
                  className="relative h-5 w-9 rounded-full bg-zinc-700 data-[state=checked]:bg-emerald-500"
                >
                  <Switch.Thumb className="block h-4 w-4 translate-x-0.5 rounded-full bg-white transition data-[state=checked]:translate-x-4" />
                </Switch.Root>
              </label>
              <div className="grid grid-cols-3 gap-2 pt-1">
                <div>
                  <label className="mb-1 block text-[11px] text-zinc-400">Gzip (0-9)</label>
                  <input
                    type="number"
                    min={0}
                    max={9}
                    value={draft.server.compression?.gzip_level ?? 4}
                    onChange={(e) =>
                      setDraft({
                        ...draft,
                        server: {
                          ...draft.server,
                          compression: {
                            ...draft.server.compression,
                            gzip_level: Number(e.target.value),
                          },
                        },
                      })
                    }
                    className="w-full rounded border border-zinc-700 bg-zinc-900 px-2 py-1 font-mono"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-[11px] text-zinc-400">Brotli (0-11)</label>
                  <input
                    type="number"
                    min={0}
                    max={11}
                    value={draft.server.compression?.brotli_level ?? 4}
                    onChange={(e) =>
                      setDraft({
                        ...draft,
                        server: {
                          ...draft.server,
                          compression: {
                            ...draft.server.compression,
                            brotli_level: Number(e.target.value),
                          },
                        },
                      })
                    }
                    className="w-full rounded border border-zinc-700 bg-zinc-900 px-2 py-1 font-mono"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-[11px] text-zinc-400">Zstd (0-22)</label>
                  <input
                    type="number"
                    min={0}
                    max={22}
                    value={draft.server.compression?.zstd_level ?? 3}
                    onChange={(e) =>
                      setDraft({
                        ...draft,
                        server: {
                          ...draft.server,
                          compression: {
                            ...draft.server.compression,
                            zstd_level: Number(e.target.value),
                          },
                        },
                      })
                    }
                    className="w-full rounded border border-zinc-700 bg-zinc-900 px-2 py-1 font-mono"
                  />
                </div>
              </div>
            </div>

            {/* WAF Perf & Global IP Access */}
            <div className="rounded-lg border border-zinc-800 bg-zinc-950/60 p-3 space-y-3 text-xs">
              <div className="font-semibold text-zinc-200">{t("wafPerfTitle")}</div>
              <label className="flex items-center justify-between">
                <span>{t("skipWafOnCacheHit")}</span>
                <Switch.Root
                  checked={Boolean(draft.waf?.skip_waf_on_cache_hit)}
                  onCheckedChange={(v) =>
                    setDraft({ ...draft, waf: { ...draft.waf, skip_waf_on_cache_hit: v } })
                  }
                  className="relative h-5 w-9 rounded-full bg-zinc-700 data-[state=checked]:bg-emerald-500"
                >
                  <Switch.Thumb className="block h-4 w-4 translate-x-0.5 rounded-full bg-white transition data-[state=checked]:translate-x-4" />
                </Switch.Root>
              </label>

              <div className="border-t border-zinc-800 pt-2.5 font-semibold text-zinc-200">
                {t("globalIpAccessTitle")}
              </div>
              <div>
                <label className="mb-1 block text-[11px] text-zinc-400">{t("ipAllowLabel")}</label>
                <input
                  value={ipAllowText}
                  onChange={(e) => setIpAllowText(e.target.value)}
                  placeholder="10.0.0.0/8, 192.168.0.0/16"
                  className="w-full rounded border border-zinc-700 bg-zinc-900 px-2.5 py-1.5 font-mono"
                />
              </div>
              <div>
                <label className="mb-1 block text-[11px] text-zinc-400">{t("ipDenyLabel")}</label>
                <input
                  value={ipDenyText}
                  onChange={(e) => setIpDenyText(e.target.value)}
                  placeholder="203.0.113.0/24"
                  className="w-full rounded border border-zinc-700 bg-zinc-900 px-2.5 py-1.5 font-mono"
                />
              </div>
            </div>

            {/* GeoIP */}
            <div className="rounded-lg border border-zinc-800 bg-zinc-950/60 p-3 space-y-2.5 text-xs">
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-1.5 font-semibold text-zinc-200">
                  <Globe className="h-3.5 w-3.5 text-emerald-400" />
                  {t("geoipTitle")}
                </div>
                <Switch.Root
                  checked={Boolean(draft.geoip?.enabled)}
                  onCheckedChange={(v) =>
                    setDraft({ ...draft, geoip: { ...draft.geoip, enabled: v } })
                  }
                  className="relative h-5 w-9 rounded-full bg-zinc-700 data-[state=checked]:bg-emerald-500"
                >
                  <Switch.Thumb className="block h-4 w-4 translate-x-0.5 rounded-full bg-white transition data-[state=checked]:translate-x-4" />
                </Switch.Root>
              </div>
              <div className="grid grid-cols-2 gap-2">
                <div>
                  <label className="mb-1 block text-[11px] text-zinc-400">{t("geoipDbPath")}</label>
                  <input
                    value={draft.geoip?.db_path ?? ""}
                    onChange={(e) =>
                      setDraft({
                        ...draft,
                        geoip: { ...draft.geoip, db_path: e.target.value || null },
                      })
                    }
                    placeholder="/etc/xenon/GeoLite2-Country.mmdb"
                    className="w-full rounded border border-zinc-700 bg-zinc-900 px-2 py-1 font-mono"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-[11px] text-zinc-400">{t("geoipHeaderName")}</label>
                  <input
                    value={draft.geoip?.header_name ?? "X-Geo-Country"}
                    onChange={(e) =>
                      setDraft({
                        ...draft,
                        geoip: { ...draft.geoip, header_name: e.target.value },
                      })
                    }
                    className="w-full rounded border border-zinc-700 bg-zinc-900 px-2 py-1 font-mono"
                  />
                </div>
              </div>
              <div className="grid grid-cols-2 gap-2">
                <div>
                  <label className="mb-1 block text-[11px] text-zinc-400">{t("allowCountriesLabel")}</label>
                  <input
                    value={allowCountriesText}
                    onChange={(e) => setAllowCountriesText(e.target.value)}
                    placeholder="FR, DE, US"
                    className="w-full rounded border border-zinc-700 bg-zinc-900 px-2 py-1 font-mono"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-[11px] text-zinc-400">{t("blockCountriesLabel")}</label>
                  <input
                    value={blockCountriesText}
                    onChange={(e) => setBlockCountriesText(e.target.value)}
                    placeholder="KP"
                    className="w-full rounded border border-zinc-700 bg-zinc-900 px-2 py-1 font-mono"
                  />
                </div>
              </div>
            </div>

            {/* OpenTelemetry + Custom Headers */}
            <div className="rounded-lg border border-zinc-800 bg-zinc-950/60 p-3 space-y-2.5 text-xs">
              <div className="flex items-center justify-between">
                <span className="font-semibold text-zinc-200">{t("enableOtelLabel")}</span>
                <Switch.Root
                  checked={Boolean(draft.telemetry?.otel?.enabled)}
                  onCheckedChange={(v) =>
                    setDraft({
                      ...draft,
                      telemetry: {
                        ...draft.telemetry,
                        otel: { ...draft.telemetry.otel, enabled: v },
                      },
                    })
                  }
                  className="relative h-5 w-9 rounded-full bg-zinc-700 data-[state=checked]:bg-emerald-500"
                >
                  <Switch.Thumb className="block h-4 w-4 translate-x-0.5 rounded-full bg-white transition data-[state=checked]:translate-x-4" />
                </Switch.Root>
              </div>
              <div className="grid grid-cols-3 gap-2">
                <div className="col-span-2">
                  <label className="mb-1 block text-[11px] text-zinc-400">OTLP Endpoint</label>
                  <input
                    value={draft.telemetry?.otel?.endpoint ?? ""}
                    onChange={(e) =>
                      setDraft({
                        ...draft,
                        telemetry: {
                          ...draft.telemetry,
                          otel: { ...draft.telemetry.otel, endpoint: e.target.value },
                        },
                      })
                    }
                    className="w-full rounded border border-zinc-700 bg-zinc-900 px-2 py-1 font-mono"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-[11px] text-zinc-400">{t("serviceNameLabel")}</label>
                  <input
                    value={draft.telemetry?.otel?.service_name ?? "xenon"}
                    onChange={(e) =>
                      setDraft({
                        ...draft,
                        telemetry: {
                          ...draft.telemetry,
                          otel: { ...draft.telemetry.otel, service_name: e.target.value },
                        },
                      })
                    }
                    className="w-full rounded border border-zinc-700 bg-zinc-900 px-2 py-1 font-mono"
                  />
                </div>
              </div>
              <div className="grid grid-cols-3 gap-2">
                <div>
                  <label className="mb-1 block text-[11px] text-zinc-400">{t("errorMinStatusLabel")}</label>
                  <input
                    type="number"
                    value={draft.telemetry?.otel?.conditional_sampling?.error_status_min ?? 500}
                    onChange={(e) =>
                      setDraft({
                        ...draft,
                        telemetry: {
                          ...draft.telemetry,
                          otel: {
                            ...draft.telemetry.otel,
                            conditional_sampling: {
                              ...draft.telemetry.otel.conditional_sampling,
                              error_status_min: Number(e.target.value) || 500,
                            },
                          },
                        },
                      })
                    }
                    className="w-full rounded border border-zinc-700 bg-zinc-900 px-2 py-1 font-mono"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-[11px] text-zinc-400">{t("slowThresholdLabel")}</label>
                  <input
                    type="number"
                    value={draft.telemetry?.otel?.conditional_sampling?.slow_request_threshold_ms ?? 500}
                    onChange={(e) =>
                      setDraft({
                        ...draft,
                        telemetry: {
                          ...draft.telemetry,
                          otel: {
                            ...draft.telemetry.otel,
                            conditional_sampling: {
                              ...draft.telemetry.otel.conditional_sampling,
                              slow_request_threshold_ms: Number(e.target.value) || 500,
                            },
                          },
                        },
                      })
                    }
                    className="w-full rounded border border-zinc-700 bg-zinc-900 px-2 py-1 font-mono"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-[11px] text-zinc-400">{t("healthySampleRateLabel")}</label>
                  <input
                    type="number"
                    step="0.01"
                    min={0}
                    max={1}
                    value={draft.telemetry?.otel?.conditional_sampling?.healthy_sample_rate ?? 0.05}
                    onChange={(e) =>
                      setDraft({
                        ...draft,
                        telemetry: {
                          ...draft.telemetry,
                          otel: {
                            ...draft.telemetry.otel,
                            conditional_sampling: {
                              ...draft.telemetry.otel.conditional_sampling,
                              healthy_sample_rate: Number(e.target.value),
                            },
                          },
                        },
                      })
                    }
                    className="w-full rounded border border-zinc-700 bg-zinc-900 px-2 py-1 font-mono"
                  />
                </div>
              </div>

              <div className="pt-1">
                <div className="mb-1.5 flex items-center justify-between">
                  <span className="text-[11px] text-zinc-400">{t("otelCustomHeadersTitle")}</span>
                  <button
                    onClick={() => setOtelHeaders([...otelHeaders, { k: "", v: "" }])}
                    className="inline-flex items-center gap-1 rounded bg-zinc-800 px-2 py-0.5 text-[11px] hover:bg-zinc-700"
                  >
                    <Plus className="h-3 w-3" /> {t("addHeader")}
                  </button>
                </div>
                <div className="space-y-1.5">
                  {otelHeaders.map((h, idx) => (
                    <div key={idx} className="flex items-center gap-1.5">
                      <input
                        value={h.k}
                        onChange={(e) => {
                          const next = [...otelHeaders];
                          next[idx] = { ...h, k: e.target.value };
                          setOtelHeaders(next);
                        }}
                        placeholder={t("headerNamePlaceholder")}
                        className="w-40 rounded border border-zinc-700 bg-zinc-900 px-2 py-1 font-mono"
                      />
                      <input
                        value={h.v}
                        onChange={(e) => {
                          const next = [...otelHeaders];
                          next[idx] = { ...h, v: e.target.value };
                          setOtelHeaders(next);
                        }}
                        placeholder={t("headerValuePlaceholder")}
                        className="flex-1 rounded border border-zinc-700 bg-zinc-900 px-2 py-1 font-mono"
                      />
                      <button
                        onClick={() => setOtelHeaders(otelHeaders.filter((_, i) => i !== idx))}
                        className="text-zinc-500 hover:text-rose-400"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Raw YAML Editor */}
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
              disabled={saving || hasYamlSyntaxError}
              onClick={saveYaml}
              className="inline-flex items-center gap-1.5 rounded-lg bg-sky-500 px-4 py-1.5 text-xs font-semibold text-zinc-950 hover:bg-sky-400 disabled:opacity-50"
            >
              <Save className="h-3.5 w-3.5" /> {saving ? t("validating") : t("validateAndApply")}
            </button>
          </div>
        </div>
        <YamlCodeEditor
          value={yaml}
          originalValue={originalYaml}
          onChange={setYaml}
          dark={dark}
          serverError={serverYamlError}
          onClearServerError={() => setServerYamlError(null)}
          onSave={saveYaml}
          onReset={() => setYaml(originalYaml)}
          onValidityChange={setHasYamlSyntaxError}
        />
      </div>
    </div>
  );
};
