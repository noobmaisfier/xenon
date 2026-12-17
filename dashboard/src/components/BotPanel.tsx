import React, { useEffect, useState } from "react";
import * as Switch from "@radix-ui/react-switch";
import { Bot } from "lucide-react";
import { api } from "../api";
import { useI18n } from "../i18n";
import type { BotDetectionConfig, BotEventRecord } from "../types";

export const BotPanel: React.FC<{ notify: (msg: string, err?: boolean) => void }> = ({ notify }) => {
  const { t } = useI18n();
  const [cfg, setCfg] = useState<BotDetectionConfig | null>(null);
  const [counts, setCounts] = useState({ blocked: 0, challenged: 0 });
  const [events, setEvents] = useState<BotEventRecord[]>([]);

  const load = async () => {
    try {
      const [st, ev] = await Promise.all([api.botStats(), api.botEvents(120)]);
      setCfg(st.config);
      setCounts({ blocked: st.blocked, challenged: st.challenged });
      setEvents(ev);
    } catch (e: any) {
      notify(e.message, true);
    }
  };

  useEffect(() => {
    load();
    const id = setInterval(load, 4000);
    return () => clearInterval(id);
  }, []);

  const save = async () => {
    if (!cfg) return;
    try {
      const res = await api.updateBotConfig(cfg);
      notify(t("botUpdated", { gen: res.generation }));
    } catch (e: any) {
      notify(e.message, true);
    }
  };

  if (!cfg) return <div className="text-sm text-zinc-400">{t("botLoading")}</div>;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
        <div className="flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-violet-500/15 text-violet-400">
            <Bot className="h-5 w-5" />
          </div>
          <div>
            <h2 className="text-base font-semibold">{t("botTitle")}</h2>
            <p className="text-xs text-zinc-400">{t("botSubtitle")}</p>
          </div>
        </div>
        <div className="flex items-center gap-3">
          <span className="text-xs text-zinc-400">
            {t("botBlockedCount")} <strong className="text-rose-400">{counts.blocked}</strong> · {t("botChallengedCount")}{" "}
            <strong className="text-amber-400">{counts.challenged}</strong>
          </span>
          <label className="flex items-center gap-2 text-xs">
            <span>{t("active")}</span>
            <Switch.Root
              checked={cfg.enabled}
              onCheckedChange={(v) => setCfg({ ...cfg, enabled: v })}
              className="relative h-6 w-11 rounded-full bg-zinc-700 data-[state=checked]:bg-emerald-500"
            >
              <Switch.Thumb className="block h-5 w-5 translate-x-0.5 rounded-full bg-white transition data-[state=checked]:translate-x-5" />
            </Switch.Root>
          </label>
          <button
            onClick={save}
            className="rounded-lg bg-sky-500 px-4 py-1.5 text-xs font-semibold text-zinc-950 hover:bg-sky-400"
          >
            {t("apply")}
          </button>
        </div>
      </div>

      <div className="grid gap-4 md:grid-cols-3">
        <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
          <label className="block text-xs text-zinc-400">{t("modeLabel")}</label>
          <div className="mt-2 flex gap-2 text-xs">
            {(["enforce", "monitor"] as const).map((m) => (
              <button
                key={m}
                onClick={() => setCfg({ ...cfg, mode: m })}
                className={`flex-1 rounded-lg py-2 font-semibold capitalize ${
                  cfg.mode === m ? "bg-sky-500/20 text-sky-300 border border-sky-500/40" : "bg-zinc-800 text-zinc-400"
                }`}
              >
                {m}
              </button>
            ))}
          </div>
        </div>
        <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
          <label className="block text-xs text-zinc-400">
            {t("powThreshold", { val: cfg.challenge_threshold })}
          </label>
          <input
            type="range"
            min={20}
            max={95}
            value={cfg.challenge_threshold}
            onChange={(e) => setCfg({ ...cfg, challenge_threshold: Number(e.target.value) })}
            className="mt-3 w-full"
          />
        </div>
        <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
          <label className="block text-xs text-zinc-400">
            {t("blockThreshold", { val: cfg.block_threshold })}
          </label>
          <input
            type="range"
            min={30}
            max={100}
            value={cfg.block_threshold}
            onChange={(e) => setCfg({ ...cfg, block_threshold: Number(e.target.value) })}
            className="mt-3 w-full"
          />
        </div>
      </div>

      <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
        <h3 className="mb-3 text-sm font-semibold">
          {t("recentBotEvents", { count: events.length })}
        </h3>
        <div className="max-h-80 overflow-auto rounded-lg border border-zinc-800">
          <table className="w-full text-left text-xs">
            <thead className="sticky top-0 bg-zinc-950 text-zinc-400">
              <tr>
                <th className="px-3 py-2">{t("colAction")}</th>
                <th className="px-3 py-2">{t("colScore")}</th>
                <th className="px-3 py-2">{t("colIp")}</th>
                <th className="px-3 py-2">{t("colPath")}</th>
                <th className="px-3 py-2">{t("colSignals")}</th>
                <th className="px-3 py-2">{t("colUserAgent")}</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-zinc-800/70">
              {events.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-3 py-6 text-center text-zinc-500">
                    {t("noBotEvents")}
                  </td>
                </tr>
              ) : (
                events.map((ev, i) => (
                  <tr key={`${ev.request_id}-${i}`} className="hover:bg-zinc-800/30">
                    <td className="px-3 py-2">
                      <span
                        className={`rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase ${
                          ev.action === "block"
                            ? "bg-rose-500/20 text-rose-300"
                            : ev.action === "challenge"
                            ? "bg-amber-500/20 text-amber-300"
                            : ev.action === "verified_bot"
                            ? "bg-emerald-500/20 text-emerald-300"
                            : "bg-zinc-800 text-zinc-300"
                        }`}
                      >
                        {ev.action}
                      </span>
                    </td>
                    <td className="px-3 py-2 font-mono font-bold">{ev.score}</td>
                    <td className="px-3 py-2 font-mono text-zinc-300">{ev.client_ip}</td>
                    <td className="px-3 py-2 font-mono text-zinc-300">{ev.path}</td>
                    <td className="px-3 py-2 text-zinc-300">{ev.signals.join(", ") || "-"}</td>
                    <td className="px-3 py-2 max-w-xs truncate text-zinc-400">{ev.user_agent}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
