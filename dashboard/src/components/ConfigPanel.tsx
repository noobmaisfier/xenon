import React, { useEffect, useMemo, useState } from "react";
import * as Switch from "@radix-ui/react-switch";
import { RefreshCw, Save, Lock, Activity, Globe, Sliders, Plus, Trash2, HardDrive } from "lucide-react";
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
  const [originalDraftJson, setOriginalDraftJson] = useState("");
  const [originalExtraJson, setOriginalExtraJson] = useState("");
  const [loadError, setLoadError] = useState<string | null>(null);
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
    setOriginalDraftJson(JSON.stringify(clone));
    const nextIpAllow = (clone?.server?.ip_allow ?? []).join(", ");
    const nextIpDeny = (clone?.server?.ip_deny ?? []).join(", ");
    const nextAllowCountries = (clone?.geoip?.allow_countries ?? []).join(", ");
    const nextBlockCountries = (clone?.geoip?.block_countries ?? []).join(", ");
    const hdrEntries = Object.entries(clone?.telemetry?.otel?.headers ?? {}).map(([k, v]) => ({
      k,
      v: String(v),
    }));
    setIpAllowText(nextIpAllow);
    setIpDenyText(nextIpDeny);
    setAllowCountriesText(nextAllowCountries);
    setBlockCountriesText(nextBlockCountries);
    setOtelHeaders(hdrEntries);
    setOriginalExtraJson(
      JSON.stringify({
        ipAllowText: nextIpAllow,
        ipDenyText: nextIpDeny,
        allowCountriesText: nextAllowCountries,
        blockCountriesText: nextBlockCountries,
        otelHeaders: hdrEntries,
      })
    );
  };

  // Immutably sets a nested draft field (`setPath(["server", "access_log", "path"], v)`).
  const setPath = (path: string[], value: any): void => {
    const update = (node: any, keys: string[]): any => {
      if (keys.length === 0) return value;
      const [head, ...rest] = keys;
      return { ...node, [head]: update(node?.[head] ?? {}, rest) };
    };
    setDraft(update(draft ?? {}, path));
  };

  const load = async () => {
    setLoadError(null);
    try {
      const [c, tStatus] = await Promise.all([api.getConfig(), api.tlsStatus()]);
      setYaml(c.yaml);
      setOriginalYaml(c.yaml);
      setServerYamlError(null);
      setMeta({ path: c.path, generation: c.generation, parsed: c.parsed });
      syncVisualFromParsed(c.parsed);
      setTls(tStatus);
    } catch (e: any) {
      setLoadError(e?.message || "Failed to load configuration");
      notify(e.message, true);
    }
  };

  useEffect(() => {
    load();
  }, []);

  const yamlDirty = yaml !== originalYaml;
  const currentExtraJson = useMemo(
    () =>
      JSON.stringify({
        ipAllowText,
        ipDenyText,
        allowCountriesText,
        blockCountriesText,
        otelHeaders,
      }),
    [ipAllowText, ipDenyText, allowCountriesText, blockCountriesText, otelHeaders]
  );
  const visualDirty = useMemo(
    () =>
      Boolean(draft) &&
      (JSON.stringify(draft) !== originalDraftJson || currentExtraJson !== originalExtraJson),
    [draft, originalDraftJson, currentExtraJson, originalExtraJson]
  );

  const confirmGenerationFresh = async (): Promise<boolean> => {
    if (!meta) return true;
    try {
      const latest = await api.getConfig();
      if (latest.generation !== meta.generation) {
        return window.confirm(
          `Configuration changed externally (gen #${meta.generation} → #${latest.generation}). Overwrite anyway?`
        );
      }
      return true;
    } catch {
      return window.confirm(
        "Unable to verify whether the configuration changed externally. Save anyway?"
      );
    }
  };

  const saveYaml = async () => {
    if (hasYamlSyntaxError || saving) return;
    if (visualDirty && !window.confirm("Visual settings have unsaved changes that will be overwritten by saving YAML. Continue?")) {
      return;
    }
    if (!(await confirmGenerationFresh())) return;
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
    if (yamlDirty && !window.confirm("The raw YAML editor has unsaved changes that will be overwritten by saving visual settings. Continue?")) {
      return;
    }
    if (!(await confirmGenerationFresh())) return;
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
      {loadError && (
        <div className="flex items-center justify-between gap-3 rounded-xl border border-rose-500/40 bg-rose-950/60 px-4 py-3 text-xs text-rose-200">
          <span>{loadError}</span>
          <button
            type="button"
            onClick={load}
            className="rounded-lg border border-rose-400/50 px-2.5 py-1 font-semibold hover:bg-rose-900/60"
          >
            Retry
          </button>
        </div>
      )}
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
            {/* Access log, maintenance & error pages */}
            <div className="rounded-lg border border-zinc-800 bg-zinc-950/60 p-3 space-y-2.5 text-xs">
              <div className="font-semibold text-zinc-200">{t("accessLogTitle")}</div>
              <div>
                <label className="mb-1 block text-[11px] text-zinc-400">{t("accessLogPath")}</label>
                <input
                  value={draft.server?.access_log?.path ?? ""}
                  onChange={(e) => {
                    const value = e.target.value;
                    setPath(
                      ["server", "access_log"],
                      value ? { ...(draft.server?.access_log ?? {}), path: value } : null,
                    );
                  }}
                  placeholder="/var/log/xenon/access.log"
                  className="w-full rounded border border-zinc-700 bg-zinc-900 px-2 py-1 font-mono"
                />
              </div>
              <div className="grid grid-cols-3 gap-2">
                <div>
                  <label className="mb-1 block text-[11px] text-zinc-400">{t("accessLogMaxSize")}</label>
                  <input
                    type="number"
                    min={1}
                    disabled={!draft.server?.access_log?.path}
                    value={draft.server?.access_log?.max_size_mb ?? ""}
                    onChange={(e) => {
                      if (!draft.server?.access_log?.path) return;
                      const parsed = Number(e.target.value);
                      setPath(
                        ["server", "access_log", "max_size_mb"],
                        e.target.value === "" || !Number.isFinite(parsed) ? null : parsed,
                      );
                    }}
                    className="w-full rounded border border-zinc-700 bg-zinc-900 px-2 py-1 font-mono disabled:opacity-40"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-[11px] text-zinc-400">{t("accessLogKeepFiles")}</label>
                  <input
                    type="number"
                    min={0}
                    disabled={!draft.server?.access_log?.path}
                    value={draft.server?.access_log?.keep_files ?? 5}
                    onChange={(e) => {
                      if (!draft.server?.access_log?.path || e.target.value === "") return;
                      const parsed = Number(e.target.value);
                      if (Number.isFinite(parsed)) {
                        setPath(["server", "access_log", "keep_files"], parsed);
                      }
                    }}
                    className="w-full rounded border border-zinc-700 bg-zinc-900 px-2 py-1 font-mono disabled:opacity-40"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-[11px] text-zinc-400">{t("accessLogMinStatus")}</label>
                  <input
                    type="number"
                    min={100}
                    max={599}
                    disabled={!draft.server?.access_log?.path}
                    value={draft.server?.access_log?.min_status ?? ""}
                    onChange={(e) => {
                      if (!draft.server?.access_log?.path) return;
                      const parsed = Number(e.target.value);
                      setPath(
                        ["server", "access_log", "min_status"],
                        e.target.value === "" || !Number.isFinite(parsed) ? null : parsed,
                      );
                    }}
                    className="w-full rounded border border-zinc-700 bg-zinc-900 px-2 py-1 font-mono disabled:opacity-40"
                  />
                </div>
              </div>
              <div className="grid grid-cols-2 items-end gap-2">
                <div>
                  <label className="mb-1 block text-[11px] text-zinc-400">{t("hstsMaxAge")}</label>
                  <input
                    type="number"
                    min={0}
                    value={draft.server?.hsts_max_age_secs ?? ""}
                    onChange={(e) =>
                      setPath(
                        ["server", "hsts_max_age_secs"],
                        e.target.value === "" ? null : Number(e.target.value),
                      )
                    }
                    placeholder="15552000"
                    className="w-full rounded border border-zinc-700 bg-zinc-900 px-2 py-1 font-mono"
                  />
                </div>
                <label className="flex items-center justify-between pb-1">
                  <span>{t("hstsIncludeSubdomains")}</span>
                  <Switch.Root
                    checked={draft.server?.hsts_include_subdomains ?? true}
                    onCheckedChange={(v) => setPath(["server", "hsts_include_subdomains"], v)}
                    className="relative h-5 w-9 rounded-full bg-zinc-700 data-[state=checked]:bg-emerald-500"
                  >
                    <Switch.Thumb className="block h-4 w-4 translate-x-0.5 rounded-full bg-white transition data-[state=checked]:translate-x-4" />
                  </Switch.Root>
                </label>
              </div>

              <div>
                <label className="mb-1 block text-[11px] text-zinc-400">{t("maxConnsPerIp")}</label>
                <input
                  type="number"
                  min={1}
                  value={draft.server?.max_connections_per_ip ?? ""}
                  onChange={(e) =>
                    setPath(
                      ["server", "max_connections_per_ip"],
                      e.target.value === "" ? null : Number(e.target.value),
                    )
                  }
                  className="w-full rounded border border-zinc-700 bg-zinc-900 px-2 py-1 font-mono"
                />
              </div>

              <div>
                <label className="mb-1 block text-[11px] text-zinc-400">{t("maxConnRatePerIp")}</label>
                <input
                  type="number"
                  min={1}
                  value={draft.server?.max_conn_rate_per_ip ?? ""}
                  onChange={(e) =>
                    setPath(
                      ["server", "max_conn_rate_per_ip"],
                      e.target.value === "" ? null : Number(e.target.value),
                    )
                  }
                  className="w-full rounded border border-zinc-700 bg-zinc-900 px-2 py-1 font-mono"
                />
              </div>

              <div className="space-y-2 border-t border-zinc-800 pt-2">
                <label className="flex items-center justify-between">
                  <span>{t("maintenanceEnabled")}</span>
                  <Switch.Root
                    checked={Boolean(draft.maintenance?.enabled)}
                    onCheckedChange={(v) => setPath(["maintenance", "enabled"], v)}
                    className="relative h-5 w-9 rounded-full bg-zinc-700 data-[state=checked]:bg-emerald-500"
                  >
                    <Switch.Thumb className="block h-4 w-4 translate-x-0.5 rounded-full bg-white transition data-[state=checked]:translate-x-4" />
                  </Switch.Root>
                </label>
                <div className="grid grid-cols-2 gap-2">
                  <div>
                    <label className="mb-1 block text-[11px] text-zinc-400">{t("maintenanceStatus")}</label>
                    <input
                      type="number"
                      min={100}
                      max={599}
                      value={draft.maintenance?.status ?? 503}
                      onChange={(e) => {
                        if (e.target.value === "") return;
                        const parsed = Number(e.target.value);
                        if (Number.isFinite(parsed)) {
                          setPath(["maintenance", "status"], parsed);
                        }
                      }}
                      className="w-full rounded border border-zinc-700 bg-zinc-900 px-2 py-1 font-mono"
                    />
                  </div>
                  <div>
                    <label className="mb-1 block text-[11px] text-zinc-400">{t("maintenanceRetryAfter")}</label>
                    <input
                      type="number"
                      min={0}
                      value={draft.maintenance?.retry_after_secs ?? ""}
                      onChange={(e) =>
                        setPath(
                          ["maintenance", "retry_after_secs"],
                          e.target.value === "" ? null : Number(e.target.value),
                        )
                      }
                      className="w-full rounded border border-zinc-700 bg-zinc-900 px-2 py-1 font-mono"
                    />
                  </div>
                </div>
                <div>
                  <label className="mb-1 block text-[11px] text-zinc-400">{t("maintenancePage")}</label>
                  <input
                    value={draft.maintenance?.page ?? ""}
                    onChange={(e) => setPath(["maintenance", "page"], e.target.value || null)}
                    placeholder="/etc/xenon/maintenance.html"
                    className="w-full rounded border border-zinc-700 bg-zinc-900 px-2 py-1 font-mono"
                  />
                </div>
              </div>

              <div className="border-t border-zinc-800 pt-2">
                <div className="mb-1.5 flex items-center justify-between">
                  <span className="text-[11px] text-zinc-400">{t("errorPagesTitle")}</span>
                  <button
                    onClick={() =>
                      setPath(["error_pages"], [
                        ...(draft.error_pages ?? []),
                        { status: 404, path: "" },
                      ])
                    }
                    className="inline-flex items-center gap-1 rounded bg-zinc-800 px-2 py-0.5 text-[11px] hover:bg-zinc-700"
                  >
                    <Plus className="h-3 w-3" /> {t("addErrorPage")}
                  </button>
                </div>
                <div className="space-y-1.5">
                  {(draft.error_pages ?? []).map((ep: any, idx: number) => (
                    <div key={idx} className="flex items-center gap-1.5">
                      <input
                        type="number"
                        min={100}
                        max={599}
                        value={ep.status}
                        onChange={(e) => {
                          if (e.target.value === "") return;
                          const parsed = Number(e.target.value);
                          if (!Number.isFinite(parsed)) return;
                          const next = [...(draft.error_pages ?? [])];
                          next[idx] = { ...ep, status: parsed };
                          setPath(["error_pages"], next);
                        }}
                        className="w-16 rounded border border-zinc-700 bg-zinc-900 px-2 py-1 font-mono"
                      />
                      <input
                        value={ep.path}
                        onChange={(e) => {
                          const next = [...(draft.error_pages ?? [])];
                          next[idx] = { ...ep, path: e.target.value };
                          setPath(["error_pages"], next);
                        }}
                        placeholder="/etc/xenon/errors/404.html"
                        className="flex-1 rounded border border-zinc-700 bg-zinc-900 px-2 py-1 font-mono"
                      />
                      <button
                        onClick={() =>
                          setPath(
                            ["error_pages"],
                            (draft.error_pages ?? []).filter((_: any, i: number) => i !== idx),
                          )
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

            {/* ACME DNS-01 & rate-limit keys */}
            <div className="rounded-lg border border-zinc-800 bg-zinc-950/60 p-3 space-y-2.5 text-xs">
              <div className="font-semibold text-zinc-200">{t("acmeDnsTitle")}</div>
              <div className="grid grid-cols-2 gap-2">
                <div>
                  <label className="mb-1 block text-[11px] text-zinc-400">{t("dnsProviderKind")}</label>
                  <select
                    value={draft.tls?.acme?.dns_provider?.kind ?? ""}
                    onChange={(e) => {
                      const val = e.target.value;
                      if (!val) {
                        setPath(["tls", "acme", "dns_provider"], null);
                      } else {
                        setPath(["tls", "acme", "dns_provider"], {
                          propagation_timeout_secs: 120,
                          propagation_poll_secs: 5,
                          ...(draft.tls?.acme?.dns_provider ?? {}),
                          kind: val,
                        });
                      }
                    }}
                    className="w-full rounded border border-zinc-700 bg-zinc-900 px-2 py-1"
                  >
                    <option value="">{t("disabled")}</option>
                    <option value="manual">manual</option>
                    <option value="cloudflare">cloudflare</option>
                  </select>
                </div>
                <div>
                  <label className="mb-1 block text-[11px] text-zinc-400">{t("dnsZone")}</label>
                  <input
                    disabled={!draft.tls?.acme?.dns_provider}
                    value={draft.tls?.acme?.dns_provider?.zone ?? ""}
                    onChange={(e) => {
                      if (!draft.tls?.acme?.dns_provider) return;
                      setPath(["tls", "acme", "dns_provider", "zone"], e.target.value || null);
                    }}
                    className="w-full rounded border border-zinc-700 bg-zinc-900 px-2 py-1 font-mono disabled:opacity-40"
                  />
                </div>
              </div>
              <div>
                <label className="mb-1 block text-[11px] text-zinc-400">{t("acmeDirectoryUrl")}</label>
                <input
                  value={draft.tls?.acme?.directory_url ?? ""}
                  onChange={(e) =>
                    setPath(["tls", "acme", "directory_url"], e.target.value || null)
                  }
                  placeholder="https://acme-v02.api.letsencrypt.org/directory"
                  className="w-full rounded border border-zinc-700 bg-zinc-900 px-2 py-1 font-mono"
                />
              </div>
              <div>
                <label className="mb-1 block text-[11px] text-zinc-400">{t("postQuantumMode")}</label>
                <select
                  value={draft.tls?.post_quantum ?? "prefer"}
                  onChange={(e) => setPath(["tls", "post_quantum"], e.target.value)}
                  className="w-full rounded border border-zinc-700 bg-zinc-900 px-2 py-1"
                >
                  <option value="prefer">prefer</option>
                  <option value="require">require</option>
                  <option value="off">off</option>
                </select>
              </div>
              <div>
                <label className="mb-1 block text-[11px] text-zinc-400">{t("dnsApiToken")}</label>
                <input
                  type="password"
                  disabled={!draft.tls?.acme?.dns_provider}
                  value={draft.tls?.acme?.dns_provider?.api_token ?? ""}
                  onChange={(e) => {
                    if (!draft.tls?.acme?.dns_provider) return;
                    setPath(["tls", "acme", "dns_provider", "api_token"], e.target.value || null);
                  }}
                  placeholder="${CF_API_TOKEN}"
                  className="w-full rounded border border-zinc-700 bg-zinc-900 px-2 py-1 font-mono disabled:opacity-40"
                />
              </div>
              <div className="grid grid-cols-2 gap-2">
                <div>
                  <label className="mb-1 block text-[11px] text-zinc-400">{t("dnsPropagationTimeout")}</label>
                  <input
                    type="number"
                    min={1}
                    disabled={!draft.tls?.acme?.dns_provider}
                    value={draft.tls?.acme?.dns_provider?.propagation_timeout_secs ?? 120}
                    onChange={(e) => {
                      if (!draft.tls?.acme?.dns_provider || e.target.value === "") return;
                      const parsed = Number(e.target.value);
                      if (Number.isFinite(parsed)) {
                        setPath(["tls", "acme", "dns_provider", "propagation_timeout_secs"], parsed);
                      }
                    }}
                    className="w-full rounded border border-zinc-700 bg-zinc-900 px-2 py-1 font-mono disabled:opacity-40"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-[11px] text-zinc-400">{t("dnsPropagationPoll")}</label>
                  <input
                    type="number"
                    min={1}
                    disabled={!draft.tls?.acme?.dns_provider}
                    value={draft.tls?.acme?.dns_provider?.propagation_poll_secs ?? 5}
                    onChange={(e) => {
                      if (!draft.tls?.acme?.dns_provider || e.target.value === "") return;
                      const parsed = Number(e.target.value);
                      if (Number.isFinite(parsed)) {
                        setPath(["tls", "acme", "dns_provider", "propagation_poll_secs"], parsed);
                      }
                    }}
                    className="w-full rounded border border-zinc-700 bg-zinc-900 px-2 py-1 font-mono disabled:opacity-40"
                  />
                </div>
              </div>

              <div className="grid grid-cols-2 gap-2 border-t border-zinc-800 pt-2">
                <div>
                  <label className="mb-1 block text-[11px] text-zinc-400">{t("rateLimitKeyBy")}</label>
                  <select
                    value={draft.rate_limit?.key_by ?? "ip"}
                    onChange={(e) => setPath(["rate_limit", "key_by"], e.target.value)}
                    className="w-full rounded border border-zinc-700 bg-zinc-900 px-2 py-1"
                  >
                    {["ip", "route", "header", "ip_and_route", "cookie", "query", "country"].map(
                      (k) => (
                        <option key={k} value={k}>
                          {k}
                        </option>
                      ),
                    )}
                  </select>
                </div>
                <div>
                  <label className="mb-1 block text-[11px] text-zinc-400">{t("rateLimitCookieName")}</label>
                  <input
                    value={draft.rate_limit?.cookie_name ?? ""}
                    onChange={(e) => setPath(["rate_limit", "cookie_name"], e.target.value || null)}
                    className="w-full rounded border border-zinc-700 bg-zinc-900 px-2 py-1 font-mono"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-[11px] text-zinc-400">{t("rateLimitQueryParam")}</label>
                  <input
                    value={draft.rate_limit?.query_param ?? ""}
                    onChange={(e) => setPath(["rate_limit", "query_param"], e.target.value || null)}
                    className="w-full rounded border border-zinc-700 bg-zinc-900 px-2 py-1 font-mono"
                  />
                </div>
              </div>

              {/* Persistent Storage (SQLite) */}
              <div className="space-y-2 border-t border-zinc-800 pt-3">
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wide text-zinc-300">
                    <HardDrive className="h-3.5 w-3.5 text-sky-400" />
                    {t("storageSettingsTitle")}
                    <span className="font-normal normal-case text-[10px] text-zinc-500">
                      ({t("storageRestartRequired")})
                    </span>
                  </div>
                  <Switch.Root
                    checked={draft.storage?.enabled ?? true}
                    onCheckedChange={(v) => setPath(["storage", "enabled"], v)}
                    className="relative h-5 w-9 rounded-full bg-zinc-700 transition data-[state=checked]:bg-emerald-500"
                  >
                    <Switch.Thumb className="block h-3.5 w-3.5 translate-x-0.5 rounded-full bg-white transition data-[state=checked]:translate-x-[18px]" />
                  </Switch.Root>
                </div>
                <div>
                  <label className="mb-1 block text-[11px] text-zinc-400">{t("storageDataDir")}</label>
                  <input
                    value={draft.storage?.data_dir ?? "/var/lib/xenon"}
                    onChange={(e) => setPath(["storage", "data_dir"], e.target.value)}
                    className="w-full rounded border border-zinc-700 bg-zinc-900 px-2 py-1 font-mono"
                  />
                </div>
                <div className="grid grid-cols-2 gap-2">
                  <div>
                    <label className="mb-1 block text-[11px] text-zinc-400">{t("storageRetentionDays")}</label>
                    <input
                      type="number"
                      min={1}
                      value={draft.storage?.retention_days ?? 7}
                      onChange={(e) => {
                        const n = Number(e.target.value);
                        if (Number.isFinite(n) && n >= 1) setPath(["storage", "retention_days"], Math.floor(n));
                      }}
                      className="w-full rounded border border-zinc-700 bg-zinc-900 px-2 py-1 font-mono"
                    />
                  </div>
                  <div>
                    <label className="mb-1 block text-[11px] text-zinc-400">{t("storageStatsRetentionDays")}</label>
                    <input
                      type="number"
                      min={1}
                      value={draft.storage?.stats_retention_days ?? 30}
                      onChange={(e) => {
                        const n = Number(e.target.value);
                        if (Number.isFinite(n) && n >= 1) setPath(["storage", "stats_retention_days"], Math.floor(n));
                      }}
                      className="w-full rounded border border-zinc-700 bg-zinc-900 px-2 py-1 font-mono"
                    />
                  </div>
                  <div>
                    <label className="mb-1 block text-[11px] text-zinc-400">{t("storageMaxEvents")}</label>
                    <input
                      type="number"
                      min={1}
                      value={draft.storage?.max_security_events ?? 100000}
                      onChange={(e) => {
                        const n = Number(e.target.value);
                        if (Number.isFinite(n) && n >= 1) setPath(["storage", "max_security_events"], Math.floor(n));
                      }}
                      className="w-full rounded border border-zinc-700 bg-zinc-900 px-2 py-1 font-mono"
                    />
                  </div>
                  <div>
                    <label className="mb-1 block text-[11px] text-zinc-400">{t("storageHistoryLimit")}</label>
                    <input
                      type="number"
                      min={1}
                      value={draft.storage?.config_history_limit ?? 100}
                      onChange={(e) => {
                        const n = Number(e.target.value);
                        if (Number.isFinite(n) && n >= 1) setPath(["storage", "config_history_limit"], Math.floor(n));
                      }}
                      className="w-full rounded border border-zinc-700 bg-zinc-900 px-2 py-1 font-mono"
                    />
                  </div>
                  <div>
                    <label className="mb-1 block text-[11px] text-zinc-400">{t("storageQueueCapacity")}</label>
                    <input
                      type="number"
                      min={1}
                      value={draft.storage?.queue_capacity ?? 4096}
                      onChange={(e) => {
                        const n = Number(e.target.value);
                        if (Number.isFinite(n) && n >= 1) setPath(["storage", "queue_capacity"], Math.floor(n));
                      }}
                      className="w-full rounded border border-zinc-700 bg-zinc-900 px-2 py-1 font-mono"
                    />
                  </div>
                  <div>
                    <label className="mb-1 block text-[11px] text-zinc-400">{t("storagePurgeInterval")}</label>
                    <input
                      type="number"
                      min={1}
                      value={draft.storage?.purge_interval_secs ?? 3600}
                      onChange={(e) => {
                        const n = Number(e.target.value);
                        if (Number.isFinite(n) && n >= 1) setPath(["storage", "purge_interval_secs"], Math.floor(n));
                      }}
                      className="w-full rounded border border-zinc-700 bg-zinc-900 px-2 py-1 font-mono"
                    />
                  </div>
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
