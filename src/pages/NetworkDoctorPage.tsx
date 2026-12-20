import React, { useCallback, useEffect, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Globe,
  Network,
  RefreshCw,
  RotateCcw,
  Server,
  ShieldAlert,
  Wifi,
} from "lucide-react";
import {
  getNetworkDiagnostics,
  isTauriRuntime,
  resetNetworkComponent,
} from "../api/tauri";
import { formatDateTime, useI18n } from "../i18n";
import type {
  FixItemResult,
  NetworkDiagnosticReport,
  NetworkDoctorPageProps,
  NetworkResetComponent,
} from "../types/diagnostics";

export const NetworkDoctorPage: React.FC<NetworkDoctorPageProps> = ({
  isAdmin,
  isBusy,
  onElevate,
  onRefreshAfterAction,
  onNotify,
}) => {
  const { t, lang, pick } = useI18n();
  const [report, setReport] = useState<NetworkDiagnosticReport | null>(null);
  const [loading, setLoading] = useState(false);
  const [runningComponent, setRunningComponent] = useState<NetworkResetComponent | null>(
    null
  );
  const [lastResetResult, setLastResetResult] = useState<FixItemResult | null>(null);

  const loadDiagnostics = useCallback(async () => {
    if (!isTauriRuntime()) return;
    setLoading(true);
    try {
      const res = await getNetworkDiagnostics();
      setReport(res);
    } catch (err) {
      onNotify("error", String(err));
    } finally {
      setLoading(false);
    }
  }, [onNotify]);

  useEffect(() => {
    void loadDiagnostics();
  }, [loadDiagnostics]);

  const handleReset = async (component: NetworkResetComponent) => {
    if (!isTauriRuntime()) {
      onNotify(
        "info",
        pick(
          "Please run inside the WinMedic desktop window (Tauri) to run network resets.",
          "برای اجرای ریست شبکه، برنامه را در محیط دسکتاپ WinMedic اجرا کنید."
        )
      );
      return;
    }

    setRunningComponent(component);
    try {
      const res = await resetNetworkComponent(component);
      setLastResetResult(res);
      if (res.partial) {
        onNotify("info", pick(res.message_en, res.message_fa));
      } else {
        onNotify(
          res.success ? "success" : "error",
          pick(res.message_en, res.message_fa)
        );
      }
      await loadDiagnostics();
      await onRefreshAfterAction();
    } catch (err) {
      onNotify("error", String(err));
    } finally {
      setRunningComponent(null);
    }
  };

  const busy = isBusy || loading || runningComponent !== null;

  const resetActions: {
    id: NetworkResetComponent;
    title: string;
    desc: string;
    requiresAdmin: boolean;
    accent: string;
  }[] = [
    {
      id: "proxy",
      title: t.networkDoctor.resetProxyBtn,
      desc: t.networkDoctor.resetProxyDesc,
      requiresAdmin: false,
      accent: "border-emerald-500/35 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300",
    },
    {
      id: "dns",
      title: t.networkDoctor.flushDnsBtn,
      desc: t.networkDoctor.flushDnsDesc,
      requiresAdmin: false,
      accent: "border-sky-500/35 bg-sky-500/10 text-sky-700 dark:text-sky-300",
    },
    {
      id: "winsock",
      title: t.networkDoctor.resetWinsockBtn,
      desc: t.networkDoctor.resetWinsockDesc,
      requiresAdmin: true,
      accent: "border-amber-500/35 bg-amber-500/10 text-amber-700 dark:text-amber-300",
    },
    {
      id: "tcpip",
      title: t.networkDoctor.resetTcpipBtn,
      desc: t.networkDoctor.resetTcpipDesc,
      requiresAdmin: true,
      accent: "border-purple-500/35 bg-purple-500/10 text-purple-700 dark:text-purple-300",
    },
  ];

  const proxySuspected = report?.proxy.vpn_orphan_suspected ?? false;

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-2xl border border-slate-200/80 bg-white/90 p-5 dark:border-slate-800 dark:bg-slate-900/80">
        <div className="flex items-start gap-3">
          <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl border border-emerald-500/25 bg-gradient-to-br from-emerald-500/20 to-teal-500/10 text-emerald-500">
            <Wifi className="h-5 w-5" />
          </div>
          <div>
            <h3 className="text-base font-bold text-slate-900 dark:text-white">
              {t.networkDoctor.title}
            </h3>
            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              {t.networkDoctor.subtitle}
            </p>
            {report && (
              <p className="mt-1 text-[11px] text-slate-400">
                {t.networkDoctor.checkedAt}: {formatDateTime(report.checked_at, lang)}
              </p>
            )}
          </div>
        </div>

        <button
          disabled={busy}
          onClick={() => void loadDiagnostics()}
          className="inline-flex items-center gap-2 rounded-xl bg-gradient-to-r from-sky-500 to-blue-600 px-4 py-2.5 text-xs font-extrabold text-white shadow-md shadow-sky-500/25 transition hover:from-sky-400 hover:to-blue-500 disabled:opacity-55"
        >
          <RefreshCw className={`h-4 w-4 ${loading ? "animate-spin" : ""}`} />
          <span>{loading ? t.networkDoctor.checkingBtn : t.networkDoctor.checkBtn}</span>
        </button>
      </div>

      {/* VPN Orphan Proxy Alert or Clean Banner */}
      {report && (
        <div
          className={`flex flex-wrap items-center justify-between gap-3 rounded-2xl border px-4 py-3.5 text-xs ${
            proxySuspected
              ? "border-rose-500/40 bg-rose-500/12 text-rose-800 dark:text-rose-200"
              : "border-emerald-500/30 bg-emerald-500/10 text-emerald-800 dark:text-emerald-200"
          }`}
        >
          <div className="flex items-start gap-2.5">
            {proxySuspected ? (
              <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0 text-rose-500" />
            ) : (
              <CheckCircle2 className="mt-0.5 h-5 w-5 shrink-0 text-emerald-500" />
            )}
            <div>
              <p className="font-bold">
                {proxySuspected
                  ? t.networkDoctor.vpnOrphanAlert
                  : t.networkDoctor.proxyClean}
              </p>
              {proxySuspected &&
                (report.proxy.suspect_reason_en || report.proxy.suspect_reason_fa) && (
                  <p className="mt-1 opacity-90">
                    {pick(
                      report.proxy.suspect_reason_en ?? "",
                      report.proxy.suspect_reason_fa ?? ""
                    )}
                  </p>
                )}
            </div>
          </div>

          <div className="flex items-center gap-2">
            <span
              className={`rounded-full border px-2.5 py-1 text-[11px] font-bold ${
                report.vpn_process_active
                  ? "border-emerald-500/30 bg-emerald-500/15 text-emerald-600 dark:text-emerald-300"
                  : "border-slate-400/30 bg-slate-500/10 text-slate-600 dark:text-slate-300"
              }`}
            >
              {report.vpn_process_active
                ? t.networkDoctor.vpnActiveBadge
                : t.networkDoctor.vpnInactiveBadge}
            </span>
            {proxySuspected && (
              <button
                disabled={busy}
                onClick={() => void handleReset("proxy")}
                className="rounded-xl bg-rose-600 px-3.5 py-1.5 text-xs font-bold text-white shadow transition hover:bg-rose-500 disabled:opacity-50"
              >
                {t.networkDoctor.resetProxyBtn}
              </button>
            )}
          </div>
        </div>
      )}

      {/* Admin Notice */}
      {!isAdmin && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-amber-500/35 bg-amber-500/10 px-4 py-3 text-xs text-amber-800 dark:text-amber-200">
          <div className="flex items-center gap-2">
            <ShieldAlert className="h-4 w-4 shrink-0 text-amber-500" />
            <span>{t.networkDoctor.adminRequiredNote}</span>
          </div>
          <button
            onClick={onElevate}
            className="rounded-xl bg-amber-500 px-3.5 py-1.5 font-bold text-slate-950 transition hover:bg-amber-400"
          >
            {t.header.runAsAdmin}
          </button>
        </div>
      )}

      {/* Proxy & Network Details Grid */}
      {report && (
        <div className="grid gap-5 lg:grid-cols-2">
          {/* Proxy Status Card */}
          <div className="rounded-2xl border border-slate-200/80 bg-white/90 p-5 dark:border-slate-800 dark:bg-slate-900/80">
            <div className="mb-3.5 flex items-center gap-2">
              <Globe className="h-4.5 w-4.5 text-sky-500" />
              <h4 className="text-sm font-bold text-slate-900 dark:text-white">
                {t.networkDoctor.proxySection}
              </h4>
            </div>

            <div className="space-y-2.5 text-xs">
              <div className="flex items-center justify-between rounded-xl border border-slate-200/70 bg-slate-50/70 px-3.5 py-2.5 dark:border-slate-800 dark:bg-slate-950/60">
                <span className="font-semibold text-slate-600 dark:text-slate-300">
                  {t.networkDoctor.wininetLabel}
                </span>
                <span
                  className={`rounded-full px-2.5 py-0.5 text-[11px] font-bold ${
                    report.proxy.wininet_enabled
                      ? "bg-amber-500/15 text-amber-600 dark:text-amber-300"
                      : "bg-emerald-500/15 text-emerald-600 dark:text-emerald-300"
                  }`}
                >
                  {report.proxy.wininet_enabled
                    ? t.networkDoctor.wininetEnabled
                    : t.networkDoctor.wininetDisabled}
                </span>
              </div>

              <div className="rounded-xl border border-slate-200/70 bg-slate-50/70 p-3 dark:border-slate-800 dark:bg-slate-950/60">
                <p className="text-[11px] text-slate-500">{t.networkDoctor.serverLabel}</p>
                <p className="ltr-block mt-0.5 font-mono font-bold text-slate-800 dark:text-slate-100">
                  {report.proxy.wininet_server || "—"}
                </p>
              </div>

              <div className="rounded-xl border border-slate-200/70 bg-slate-50/70 p-3 dark:border-slate-800 dark:bg-slate-950/60">
                <p className="text-[11px] text-slate-500">{t.networkDoctor.pacLabel}</p>
                <p className="ltr-block mt-0.5 break-all font-mono text-slate-800 dark:text-slate-100">
                  {report.proxy.wininet_auto_config_url || "—"}
                </p>
              </div>

              <div className="rounded-xl border border-slate-200/70 bg-slate-50/70 p-3 dark:border-slate-800 dark:bg-slate-950/60">
                <p className="text-[11px] text-slate-500">{t.networkDoctor.overrideLabel}</p>
                <p className="ltr-block mt-0.5 break-all font-mono text-slate-700 dark:text-slate-300">
                  {report.proxy.wininet_override || "—"}
                </p>
              </div>

              <div className="rounded-xl border border-slate-200/70 bg-slate-50/70 p-3 dark:border-slate-800 dark:bg-slate-950/60">
                <p className="text-[11px] text-slate-500">{t.networkDoctor.winhttpLabel}</p>
                <p className="ltr-block mt-0.5 font-mono font-bold text-slate-800 dark:text-slate-100">
                  {report.proxy.winhttp_proxy || t.networkDoctor.directAccess}
                </p>
              </div>
            </div>
          </div>

          {/* DNS & Active Adapters Card */}
          <div className="space-y-4 rounded-2xl border border-slate-200/80 bg-white/90 p-5 dark:border-slate-800 dark:bg-slate-900/80">
            <div>
              <div className="mb-2.5 flex items-center gap-2">
                <Server className="h-4.5 w-4.5 text-violet-500" />
                <h4 className="text-sm font-bold text-slate-900 dark:text-white">
                  {t.networkDoctor.dnsSection}
                </h4>
              </div>
              {report.dns_servers.length === 0 ? (
                <p className="text-xs text-slate-400">—</p>
              ) : (
                <div className="flex flex-wrap gap-2">
                  {report.dns_servers.map((dns) => (
                    <span
                      key={dns}
                      className="ltr-block rounded-xl border border-slate-200/80 bg-slate-50 px-3 py-1.5 font-mono text-xs font-semibold text-slate-800 dark:border-slate-800 dark:bg-slate-950 dark:text-sky-300"
                    >
                      {dns}
                    </span>
                  ))}
                </div>
              )}
            </div>

            <div className="border-t border-slate-200/70 pt-4 dark:border-slate-800">
              <div className="mb-2.5 flex items-center gap-2">
                <Network className="h-4.5 w-4.5 text-emerald-500" />
                <h4 className="text-sm font-bold text-slate-900 dark:text-white">
                  {t.networkDoctor.adaptersSection}
                </h4>
              </div>
              {report.active_adapters.length === 0 ? (
                <p className="text-xs text-slate-400">—</p>
              ) : (
                <div className="space-y-1.5">
                  {report.active_adapters.map((adapter) => (
                    <div
                      key={adapter}
                      className="ltr-block rounded-xl border border-slate-200/70 bg-slate-50/70 px-3 py-2 font-mono text-xs text-slate-700 dark:border-slate-800 dark:bg-slate-950/60 dark:text-slate-200"
                    >
                      {adapter}
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* 1-Click Network Reset Tools */}
      <div className="rounded-2xl border border-slate-200/80 bg-white/90 p-5 dark:border-slate-800 dark:bg-slate-900/80">
        <h4 className="mb-3.5 text-sm font-bold text-slate-900 dark:text-white">
          {t.networkDoctor.resetToolsTitle}
        </h4>
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          {resetActions.map((act) => {
            const blockedByAdmin = act.requiresAdmin && !isAdmin;
            const isRunningThis = runningComponent === act.id;
            return (
              <div
                key={act.id}
                className="flex flex-col justify-between rounded-xl border border-slate-200/80 bg-slate-50/70 p-4 dark:border-slate-800 dark:bg-slate-950/60"
              >
                <div>
                  <div className="flex items-start justify-between gap-2">
                    <p className="text-xs font-bold text-slate-900 dark:text-white">
                      {act.title}
                    </p>
                    {act.requiresAdmin && (
                      <span className="shrink-0 rounded-full border border-purple-500/30 bg-purple-500/10 px-2 py-0.5 text-[10px] font-bold text-purple-600 dark:text-purple-300">
                        {t.common.adminBadge}
                      </span>
                    )}
                  </div>
                  <p className="mt-1.5 text-[11px] leading-relaxed text-slate-500 dark:text-slate-400">
                    {act.desc}
                  </p>
                </div>

                <div className="mt-4 space-y-2">
                  {blockedByAdmin ? (
                    <button
                      onClick={onElevate}
                      className="flex w-full items-center justify-center gap-1.5 rounded-xl bg-amber-500 px-3 py-2 text-xs font-bold text-slate-950 transition hover:bg-amber-400"
                    >
                      <ShieldAlert className="h-3.5 w-3.5" />
                      <span>{t.header.runAsAdmin}</span>
                    </button>
                  ) : (
                    <button
                      disabled={busy}
                      onClick={() => void handleReset(act.id)}
                      className={`flex w-full items-center justify-center gap-1.5 rounded-xl border px-3 py-2 text-xs font-bold transition hover:opacity-90 disabled:opacity-50 ${act.accent}`}
                    >
                      <RotateCcw
                        className={`h-3.5 w-3.5 ${isRunningThis ? "animate-spin" : ""}`}
                      />
                      <span>{act.title}</span>
                    </button>
                  )}
                </div>
              </div>
            );
          })}
        </div>

        {lastResetResult && (
          <div
            className={`mt-4 rounded-xl border p-3.5 text-xs ${
              lastResetResult.partial
                ? "border-amber-500/35 bg-amber-500/10 text-amber-800 dark:text-amber-200"
                : lastResetResult.success
                  ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-800 dark:text-emerald-200"
                  : "border-rose-500/35 bg-rose-500/10 text-rose-800 dark:text-rose-200"
            }`}
          >
            <p className="font-bold">
              {pick(lastResetResult.message_en, lastResetResult.message_fa)}
            </p>
            {lastResetResult.raw_output && (
              <pre className="ltr-block mt-2 max-h-40 overflow-y-auto rounded-lg bg-slate-950 p-2.5 font-mono text-[11px] text-slate-200">
                {lastResetResult.raw_output}
              </pre>
            )}
          </div>
        )}
      </div>
    </div>
  );
};
