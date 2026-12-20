import React, { createContext, useContext, useEffect, useState } from "react";
import { en } from "./en";
import { fa, type TranslationDict } from "./fa";

export type Lang = "fa" | "en";

interface I18nContextValue {
  lang: Lang;
  isRtl: boolean;
  t: TranslationDict;
  setLang: (lang: Lang) => void;
  toggleLang: () => void;
  pick: (enText: string, faText: string) => string;
}

const I18nContext = createContext<I18nContextValue | null>(null);

export const I18nProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [lang, setLangState] = useState<Lang>(() => {
    const param = new URLSearchParams(window.location.search).get("lang");
    if (param === "en" || param === "fa") return param;
    const saved = localStorage.getItem("winmedic_lang");
    return saved === "en" ? "en" : "fa";
  });

  const isRtl = lang === "fa";

  useEffect(() => {
    document.documentElement.lang = lang;
    document.documentElement.dir = isRtl ? "rtl" : "ltr";
    document.title =
      lang === "fa"
        ? "WinMedic — عیب‌یاب، ترمیم و پاکسازی هوشمند ویندوز"
        : "WinMedic — Windows Diagnostics, Repair & Cleanup";
    localStorage.setItem("winmedic_lang", lang);
  }, [lang, isRtl]);

  const setLang = (next: Lang) => setLangState(next);
  const toggleLang = () => setLangState((prev) => (prev === "fa" ? "en" : "fa"));
  const pick = (enText: string, faText: string) => (lang === "fa" ? faText : enText);

  return (
    <I18nContext.Provider
      value={{ lang, isRtl, t: lang === "fa" ? fa : en, setLang, toggleLang, pick }}
    >
      {children}
    </I18nContext.Provider>
  );
};

export function useI18n(): I18nContextValue {
  const ctx = useContext(I18nContext);
  if (!ctx) throw new Error("useI18n must be used within I18nProvider");
  return ctx;
}

export function formatBytes(bytes: number, lang: Lang): string {
  if (!bytes || bytes <= 0) return lang === "fa" ? "0 بایت" : "0 B";
  const unitsEn = ["B", "KB", "MB", "GB", "TB"];
  const unitsFa = ["بایت", "کیلوبایت", "مگابایت", "گیگابایت", "ترابایت"];
  const k = 1024;
  const i = Math.min(Math.floor(Math.log(bytes) / Math.log(k)), unitsEn.length - 1);
  const val = bytes / Math.pow(k, i);
  const formatted = val >= 100 ? val.toFixed(0) : val >= 10 ? val.toFixed(1) : val.toFixed(2);
  return `${formatted} ${lang === "fa" ? unitsFa[i] : unitsEn[i]}`;
}

export function formatUptime(seconds: number, lang: Lang): string {
  const days = Math.floor(seconds / 86400);
  const hours = Math.floor((seconds % 86400) / 3600);
  const mins = Math.floor((seconds % 3600) / 60);
  if (lang === "fa") {
    if (days > 0) return `${days} روز و ${hours} ساعت`;
    if (hours > 0) return `${hours} ساعت و ${mins} دقیقه`;
    return `${mins} دقیقه`;
  }
  if (days > 0) return `${days}d ${hours}h ${mins}m`;
  if (hours > 0) return `${hours}h ${mins}m`;
  return `${mins}m`;
}

export function formatDateTime(iso: string | null | undefined, lang: Lang): string {
  if (!iso) return "—";
  try {
    const d = new Date(iso);
    return new Intl.DateTimeFormat(lang === "fa" ? "fa-IR" : "en-US", {
      dateStyle: "medium",
      timeStyle: "short",
    }).format(d);
  } catch {
    return iso;
  }
}
