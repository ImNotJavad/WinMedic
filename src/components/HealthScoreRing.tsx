import React from "react";
import { useI18n } from "../i18n";

interface HealthScoreRingProps {
  score: number | null;
  isScanning: boolean;
}

export const HealthScoreRing: React.FC<HealthScoreRingProps> = ({ score, isScanning }) => {
  const { t } = useI18n();
  const displayScore = score ?? 0;
  const radius = 58;
  const circumference = 2 * Math.PI * radius;
  const dashOffset =
    score === null ? circumference : circumference * (1 - Math.max(0, Math.min(100, displayScore)) / 100);

  const color =
    score === null
      ? { stroke: "#64748b", text: "text-slate-400", label: t.dashboard.notScannedYet }
      : score >= 88
        ? { stroke: "#10b981", text: "text-emerald-400", label: t.dashboard.healthExcellent }
        : score >= 70
          ? { stroke: "#0ea5e9", text: "text-sky-400", label: t.dashboard.healthGood }
          : score >= 50
            ? { stroke: "#f59e0b", text: "text-amber-400", label: t.dashboard.healthFair }
            : { stroke: "#f43f5e", text: "text-rose-400", label: t.dashboard.healthPoor };

  return (
    <div className="flex flex-col items-center justify-center gap-3">
      <div className="relative flex h-40 w-40 items-center justify-center">
        <svg className="h-40 w-40 -rotate-90 transform" viewBox="0 0 140 140">
          <circle
            cx="70"
            cy="70"
            r={radius}
            stroke="currentColor"
            strokeWidth="10"
            fill="transparent"
            className="text-slate-200 dark:text-slate-800"
          />
          <circle
            cx="70"
            cy="70"
            r={radius}
            stroke={color.stroke}
            strokeWidth="10"
            strokeLinecap="round"
            fill="transparent"
            strokeDasharray={circumference}
            strokeDashoffset={isScanning ? circumference * 0.65 : dashOffset}
            className={
              isScanning
                ? "origin-center animate-spin transition-all duration-700"
                : "transition-all duration-700 ease-out"
            }
          />
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center">
          {score === null ? (
            <span className="text-2xl font-bold text-slate-400">—</span>
          ) : (
            <>
              <span className={`text-4xl font-extrabold tracking-tight ${color.text}`}>
                {displayScore}
              </span>
              <span className="text-xs font-medium text-slate-400">/ 100</span>
            </>
          )}
        </div>
      </div>
      <div className="text-center">
        <p className="text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
          {t.dashboard.healthScore}
        </p>
        <p className={`mt-0.5 text-sm font-semibold ${color.text}`}>{color.label}</p>
      </div>
    </div>
  );
};
