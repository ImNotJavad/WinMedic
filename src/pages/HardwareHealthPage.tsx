import React, { useCallback, useEffect, useState } from "react";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Cpu,
  HardDrive,
  RefreshCw,
  ShieldAlert,
  Thermometer,
} from "lucide-react";
import { isTauriRuntime, scanHardwareHealth } from "../api/tauri";
import { formatBytes, formatDateTime, useI18n } from "../i18n";
import type {
  HardwareHealthPageProps,
  HardwareHealthReport,
} from "../types/diagnostics";

export const HardwareHealthPage: React.FC<HardwareHealthPageProps> = ({
  isAdmin,
  onElevate,
  onNotify,
}) => {
  const { t, lang, pick } = useI18n();
  const [report, setReport] = useState<HardwareHealthReport | null>(null);
  const [loading, setLoading] = useState(false);

  const runScan = useCallback(async () => {
    if (!isTauriRuntime()) return;
    setLoading(true);
    try {
      const res = await scanHardwareHealth();
      setReport(res);
    } catch (err) {
      onNotify("error", String(err));
    } finally {
      setLoading(false);
    }
  }, [onNotify]);

  useEffect(() => {
    void runScan();
  }, [runScan]);

  const healthBadge = (status: string) => {
    const low = status.toLowerCase();
    if (low === "healthy" || low === "ok") {
      return {
        label: t.hardwareHealth.healthHealthy,
        cls: "border-emerald-500/30 bg-emerald-500/15 text-emerald-600 dark:text-emerald-300",
      };
    }
    if (low === "warning") {
      return {
        label: t.hardwareHealth.healthWarning,
        cls: "border-amber-500/30 bg-amber-500/15 text-amber-600 dark:text-amber-300",
      };
    }
    if (low === "unhealthy" || low === "critical" || low === "error") {
      return {
        label: t.hardwareHealth.healthUnhealthy,
        cls: "border-rose-500/30 bg-rose-500/15 text-rose-600 dark:text-rose-300",
      };
    }
    return {
      label: status || t.hardwareHealth.healthUnknown,
      cls: "border-slate-400/30 bg-slate-500/15 text-slate-600 dark:text-slate-300",
    };
  };

  const anyTelemetryNeedsAdmin =
    !isAdmin && Boolean(report?.disks.some((d) => d.telemetry_requires_admin));

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-2xl border border-slate-200/80 bg-white/90 p-5 dark:border-slate-800 dark:bg-slate-900/80">
        <div className="flex items-start gap-3">
          <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl border border-amber-500/25 bg-gradient-to-br from-amber-500/20 to-orange-500/10 text-amber-500">
            <Cpu className="h-5 w-5" />
          </div>
          <div>
            <h3 className="text-base font-bold text-slate-900 dark:text-white">
              {t.hardwareHealth.title}
            </h3>
            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              {t.hardwareHealth.subtitle}
            </p>
            {report && (
              <p className="mt-1 text-[11px] text-slate-400">
                {t.hardwareHealth.checkedAt}: {formatDateTime(report.checked_at, lang)}
              </p>
            )}
          </div>
        </div>

        <button
          disabled={loading}
          onClick={() => void runScan()}
          className="inline-flex items-center gap-2 rounded-xl bg-gradient-to-r from-sky-500 to-blue-600 px-4 py-2.5 text-xs font-extrabold text-white shadow-md shadow-sky-500/25 transition hover:from-sky-400 hover:to-blue-500 disabled:opacity-55"
        >
          <RefreshCw className={`h-4 w-4 ${loading ? "animate-spin" : ""}`} />
          <span>{loading ? t.hardwareHealth.scanningBtn : t.hardwareHealth.scanBtn}</span>
        </button>
      </div>

      {/* Inline Admin Elevation Hint for SMART Telemetry */}
      {anyTelemetryNeedsAdmin && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-amber-500/35 bg-amber-500/10 px-4 py-3 text-xs text-amber-800 dark:text-amber-200">
          <div className="flex items-center gap-2">
            <ShieldAlert className="h-4.5 w-4.5 shrink-0 text-amber-500" />
            <span>{t.hardwareHealth.telemetryAdminHint}</span>
          </div>
          <button
            onClick={onElevate}
            className="rounded-xl bg-amber-500 px-3.5 py-1.5 font-bold text-slate-950 transition hover:bg-amber-400"
          >
            {t.header.runAsAdmin}
          </button>
        </div>
      )}

      {/* Physical Disks & SMART Section */}
      <div className="rounded-2xl border border-slate-200/80 bg-white/90 p-5 dark:border-slate-800 dark:bg-slate-900/80">
        <div className="mb-4 flex items-center gap-2">
          <HardDrive className="h-4.5 w-4.5 text-sky-500" />
          <h4 className="text-sm font-bold text-slate-900 dark:text-white">
            {t.hardwareHealth.disksTitle}
          </h4>
        </div>

        {!report || report.disks.length === 0 ? (
          <div className="rounded-xl border border-dashed border-slate-300 p-6 text-center text-xs text-slate-500 dark:border-slate-800 dark:text-slate-400">
            {loading ? t.hardwareHealth.scanningBtn : t.hardwareHealth.noDisks}
          </div>
        ) : (
          <div className="grid gap-4 lg:grid-cols-2">
            {report.disks.map((disk) => {
              const badge = healthBadge(disk.health_status);
              const tempCls =
                disk.temperature_c == null
                  ? "text-slate-400"
                  : disk.temperature_c >= 60
                    ? "text-rose-500"
                    : disk.temperature_c >= 50
                      ? "text-amber-500"
                      : "text-emerald-500";
              return (
                <div
                  key={disk.device_id}
                  className="rounded-2xl border border-slate-200/80 bg-slate-50/70 p-4 text-xs dark:border-slate-800 dark:bg-slate-950/60"
                >
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div className="min-w-0 flex-1">
                      <h5 className="ltr-block truncate text-sm font-bold text-slate-900 dark:text-white">
                        {disk.model || disk.device_id}
                      </h5>
                      <p className="ltr-block mt-0.5 truncate font-mono text-[11px] text-slate-500">
                        {disk.device_id}
                      </p>
                    </div>
                    <span
                      className={`rounded-full border px-2.5 py-0.5 text-[11px] font-bold ${badge.cls}`}
                    >
                      {badge.label}
                    </span>
                  </div>

                  {/* Specs */}
                  <div className="mt-3 grid grid-cols-2 gap-2 sm:grid-cols-4">
                    <div className="rounded-lg bg-white px-2.5 py-2 dark:bg-slate-900">
                      <p className="text-[10px] text-slate-400">
                        {t.hardwareHealth.mediaLabel}
                      </p>
                      <p className="ltr-block mt-0.5 font-mono font-bold text-slate-800 dark:text-slate-100">
                        {disk.media_type}
                      </p>
                    </div>
                    <div className="rounded-lg bg-white px-2.5 py-2 dark:bg-slate-900">
                      <p className="text-[10px] text-slate-400">
                        {t.hardwareHealth.busLabel}
                      </p>
                      <p className="ltr-block mt-0.5 font-mono font-bold text-slate-800 dark:text-slate-100">
                        {disk.bus_type}
                      </p>
                    </div>
                    <div className="rounded-lg bg-white px-2.5 py-2 dark:bg-slate-900">
                      <p className="text-[10px] text-slate-400">
                        {t.hardwareHealth.capacityLabel}
                      </p>
                      <p className="mt-0.5 font-bold text-slate-800 dark:text-slate-100">
                        {formatBytes(disk.size_bytes, lang)}
                      </p>
                    </div>
                    <div className="rounded-lg bg-white px-2.5 py-2 dark:bg-slate-900">
                      <p className="text-[10px] text-slate-400">
                        {t.hardwareHealth.statusLabel}
                      </p>
                      <p className="ltr-block mt-0.5 truncate font-mono font-bold text-slate-800 dark:text-slate-100">
                        {disk.operational_status || "—"}
                      </p>
                    </div>
                  </div>

                  {/* SMART Telemetry */}
                  <div className="mt-3 grid grid-cols-2 gap-2 border-t border-slate-200/70 pt-3 sm:grid-cols-5 dark:border-slate-800">
                    <div>
                      <p className="flex items-center gap-1 text-[10px] text-slate-400">
                        <Thermometer className="h-3 w-3" />
                        {t.hardwareHealth.tempLabel}
                      </p>
                      <p className={`ltr-block mt-0.5 font-mono text-sm font-extrabold ${tempCls}`}>
                        {disk.temperature_c != null ? `${disk.temperature_c} °C` : "—"}
                      </p>
                    </div>
                    <div>
                      <p className="text-[10px] text-slate-400">
                        {t.hardwareHealth.wearLabel}
                      </p>
                      <p className="ltr-block mt-0.5 font-mono text-sm font-bold text-slate-800 dark:text-slate-100">
                        {disk.wear_percent != null ? `${disk.wear_percent}%` : "—"}
                      </p>
                    </div>
                    <div>
                      <p className="text-[10px] text-slate-400">
                        {t.hardwareHealth.powerOnHours}
                      </p>
                      <p className="ltr-block mt-0.5 font-mono text-sm font-bold text-slate-800 dark:text-slate-100">
                        {disk.power_on_hours != null
                          ? disk.power_on_hours.toLocaleString()
                          : "—"}
                      </p>
                    </div>
                    <div>
                      <p className="text-[10px] text-slate-400">
                        {t.hardwareHealth.readErrors}
                      </p>
                      <p className="ltr-block mt-0.5 font-mono text-sm font-bold text-slate-800 dark:text-slate-100">
                        {disk.read_errors != null ? disk.read_errors.toLocaleString() : "—"}
                      </p>
                    </div>
                    <div>
                      <p className="text-[10px] text-slate-400">
                        {t.hardwareHealth.writeErrors}
                      </p>
                      <p className="ltr-block mt-0.5 font-mono text-sm font-bold text-slate-800 dark:text-slate-100">
                        {disk.write_errors != null ? disk.write_errors.toLocaleString() : "—"}
                      </p>
                    </div>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* Device Manager Errors Section */}
      <div className="rounded-2xl border border-slate-200/80 bg-white/90 p-5 dark:border-slate-800 dark:bg-slate-900/80">
        <div className="mb-4 flex items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Activity className="h-4.5 w-4.5 text-rose-500" />
            <h4 className="text-sm font-bold text-slate-900 dark:text-white">
              {t.hardwareHealth.deviceErrorsTitle}
            </h4>
          </div>
          {report && (
            <span
              className={`rounded-full px-2.5 py-0.5 text-[11px] font-bold ${
                report.device_errors.length > 0
                  ? "bg-rose-500/15 text-rose-600 dark:text-rose-300"
                  : "bg-emerald-500/15 text-emerald-600 dark:text-emerald-300"
              }`}
            >
              {report.device_errors.length}
            </span>
          )}
        </div>

        {!report || report.device_errors.length === 0 ? (
          <div className="flex flex-col items-center justify-center rounded-xl border border-dashed border-slate-300 p-8 text-center dark:border-slate-800">
            <CheckCircle2 className="h-8 w-8 text-emerald-500" />
            <p className="mt-2 text-xs font-bold text-slate-700 dark:text-slate-200">
              {t.hardwareHealth.noDeviceErrors}
            </p>
          </div>
        ) : (
          <div className="overflow-x-auto rounded-xl border border-slate-200/80 dark:border-slate-800">
            <table className="w-full text-start text-xs">
              <thead className="bg-slate-100/80 text-[11px] font-bold text-slate-600 dark:bg-slate-950 dark:text-slate-300">
                <tr>
                  <th className="px-3.5 py-2.5 text-start">{t.hardware.colDevice}</th>
                  <th className="px-3.5 py-2.5 text-start">{t.hardware.colClass}</th>
                  <th className="px-3.5 py-2.5 text-start">
                    {t.hardwareHealth.errorCodeLabel}
                  </th>
                  <th className="px-3.5 py-2.5 text-start">{t.hardware.colDescription}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200/70 dark:divide-slate-800">
                {report.device_errors.map((err) => (
                  <tr
                    key={`${err.device_id}_${err.error_code}`}
                    className="bg-white/60 dark:bg-slate-900/50"
                  >
                    <td className="px-3.5 py-3">
                      <p className="font-bold text-slate-900 dark:text-white">
                        {err.name}
                      </p>
                      <p className="ltr-block mt-0.5 max-w-xs truncate font-mono text-[10px] text-slate-500">
                        {err.device_id}
                      </p>
                    </td>
                    <td className="px-3.5 py-3">
                      <span className="ltr-block rounded-lg bg-slate-100 px-2 py-0.5 font-mono text-[11px] text-slate-700 dark:bg-slate-800 dark:text-slate-300">
                        {err.class_name || "—"}
                      </span>
                    </td>
                    <td className="px-3.5 py-3">
                      <span className="ltr-block inline-flex items-center gap-1 rounded-full border border-rose-500/30 bg-rose-500/15 px-2.5 py-0.5 font-mono text-[11px] font-bold text-rose-600 dark:text-rose-300">
                        <AlertTriangle className="h-3 w-3" />
                        Code {err.error_code}
                      </span>
                    </td>
                    <td className="px-3.5 py-3 text-slate-600 dark:text-slate-300">
                      {pick(err.description_en, err.description_fa)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};
