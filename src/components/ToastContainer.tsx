import React from "react";
import { CheckCircle2, Info, XCircle } from "lucide-react";

export interface ToastMessage {
  id: string;
  kind: "success" | "error" | "info";
  text: string;
}

export const ToastContainer: React.FC<{
  toasts: ToastMessage[];
  onRemove: (id: string) => void;
}> = ({ toasts, onRemove }) => {
  if (toasts.length === 0) return null;

  return (
    <div className="fixed bottom-5 end-5 z-50 flex max-w-sm flex-col gap-2">
      {toasts.map((toast) => (
        <div
          key={toast.id}
          onClick={() => onRemove(toast.id)}
          className={`flex cursor-pointer items-center gap-2.5 rounded-xl border px-4 py-3 text-xs font-semibold shadow-xl backdrop-blur-md ${
            toast.kind === "success"
              ? "border-emerald-500/40 bg-emerald-950/90 text-emerald-200"
              : toast.kind === "error"
                ? "border-rose-500/40 bg-rose-950/90 text-rose-200"
                : "border-sky-500/40 bg-slate-900/95 text-sky-200"
          }`}
        >
          {toast.kind === "success" ? (
            <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400" />
          ) : toast.kind === "error" ? (
            <XCircle className="h-4 w-4 shrink-0 text-rose-400" />
          ) : (
            <Info className="h-4 w-4 shrink-0 text-sky-400" />
          )}
          <span>{toast.text}</span>
        </div>
      ))}
    </div>
  );
};
