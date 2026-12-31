import { createContext, useContext } from "react";
import { en } from "./en";
import { type Key, th } from "./th";

export type { Key };

export type Language = "th" | "en";
export type Params = Record<string, string | number>;
export type Translate = (key: Key, params?: Params) => string;

const tables: Record<Language, Record<Key, string>> = { th, en };

export function translator(language: Language): Translate {
  const table = tables[language];
  return (key, params) =>
    table[key].replace(/\{(\w+)\}/g, (whole, name: string) => String(params?.[name] ?? whole));
}

export function isKey(value: string): value is Key {
  return Object.hasOwn(th, value);
}

/** Look up a key built from server data, with a fallback for codes this client predates. */
export function lookup(t: Translate, key: string, fallback: Key, params?: Params): string {
  return isKey(key) ? t(key, params) : t(fallback, params);
}

interface LanguageState {
  language: Language;
  t: Translate;
  setLanguage: (language: Language) => void;
}

export const LanguageContext = createContext<LanguageState>({
  language: "th",
  t: translator("th"),
  setLanguage: () => undefined,
});

export const useLanguage = () => useContext(LanguageContext);
export const useT = () => useContext(LanguageContext).t;

export function formatDate(value: string | number, language: Language, withTime = true): string {
  const date = new Date(typeof value === "number" ? value * 1000 : value);
  return new Intl.DateTimeFormat(language === "th" ? "th-TH-u-ca-buddhist" : "en-GB", {
    dateStyle: "medium",
    ...(withTime ? { timeStyle: "short" as const } : {}),
  }).format(date);
}
