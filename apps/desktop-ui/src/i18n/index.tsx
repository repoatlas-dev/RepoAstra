import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from "react";
import { MESSAGES, type Locale, type MessageKey } from "./messages";

export type { Locale, MessageKey };

export const LOCALE_STORAGE_KEY = "repoastra-locale";

function parseLocaleToken(raw: string | null | undefined): Locale | null {
  if (!raw) return null;
  const norm = raw.trim().toLowerCase();
  if (norm === "zh" || norm === "zh-cn" || norm.startsWith("zh-")) {
    return "zh-CN";
  }
  if (norm === "en" || norm === "en-us" || norm.startsWith("en-")) {
    return "en-US";
  }
  return null;
}

export function detectInitialLocale(): Locale {
  if (typeof window !== "undefined") {
    try {
      const urlParam = new URLSearchParams(window.location.search).get("lang");
      const fromUrl = parseLocaleToken(urlParam);
      if (fromUrl) return fromUrl;
    } catch {
      /* ignore */
    }
    try {
      const stored = parseLocaleToken(localStorage.getItem(LOCALE_STORAGE_KEY));
      if (stored) return stored;
    } catch {
      /* ignore */
    }
    try {
      const nav = (navigator.language || "").toLowerCase();
      return nav.startsWith("zh") ? "zh-CN" : "en-US";
    } catch {
      /* ignore */
    }
  }
  return "en-US";
}

let activeLocaleGlobal: Locale = detectInitialLocale();

export function getCurrentLocale(): Locale {
  return activeLocaleGlobal;
}

export function translate(
  locale: Locale,
  key: MessageKey,
  vars?: Record<string, string | number>,
): string {
  const dict = MESSAGES[locale] ?? MESSAGES["en-US"];
  const template = dict[key] ?? MESSAGES["en-US"][key] ?? key;
  if (!vars) return template;
  return template.replace(/\{(\w+)\}/g, (match, k: string) =>
    Object.prototype.hasOwnProperty.call(vars, k) ? String(vars[k]) : match,
  );
}

interface I18nContextValue {
  locale: Locale;
  isZh: boolean;
  setLocale: (next: Locale) => void;
  toggleLocale: () => void;
  t: (key: MessageKey, vars?: Record<string, string | number>) => string;
}

const I18nContext = createContext<I18nContextValue>({
  locale: "en-US",
  isZh: false,
  setLocale: () => {},
  toggleLocale: () => {},
  t: (key, vars) => translate("en-US", key, vars),
});

export function I18nProvider({ children }: { children: ReactNode }) {
  const [locale, setLocaleState] = useState<Locale>(() => {
    const init = detectInitialLocale();
    activeLocaleGlobal = init;
    return init;
  });

  useEffect(() => {
    activeLocaleGlobal = locale;
    if (typeof document !== "undefined") {
      document.documentElement.lang = locale;
    }
  }, [locale]);

  useEffect(() => {
    const onStorage = (e: StorageEvent) => {
      if (e.key === LOCALE_STORAGE_KEY) {
        const parsed = parseLocaleToken(e.newValue);
        if (parsed) {
          activeLocaleGlobal = parsed;
          setLocaleState(parsed);
        }
      }
    };
    window.addEventListener("storage", onStorage);
    return () => window.removeEventListener("storage", onStorage);
  }, []);

  const setLocale = useCallback((next: Locale) => {
    activeLocaleGlobal = next;
    setLocaleState(next);
    try {
      localStorage.setItem(LOCALE_STORAGE_KEY, next);
    } catch {
      /* ignore */
    }
    if (typeof document !== "undefined") {
      document.documentElement.lang = next;
    }
  }, []);

  const toggleLocale = useCallback(() => {
    setLocale(locale === "zh-CN" ? "en-US" : "zh-CN");
  }, [locale, setLocale]);

  const t = useCallback(
    (key: MessageKey, vars?: Record<string, string | number>) =>
      translate(locale, key, vars),
    [locale],
  );

  const value = useMemo<I18nContextValue>(
    () => ({
      locale,
      isZh: locale === "zh-CN",
      setLocale,
      toggleLocale,
      t,
    }),
    [locale, setLocale, toggleLocale, t],
  );

  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>;
}

export function useI18n(): I18nContextValue {
  return useContext(I18nContext);
}
