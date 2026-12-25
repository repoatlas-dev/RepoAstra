import { useCallback, useEffect, useState } from "react";

export type ColorSchemePref = "system" | "light" | "dark";

const STORAGE_KEY = "color-scheme";

function getSystemScheme(): "light" | "dark" {
  if (typeof window === "undefined" || !window.matchMedia) return "dark";
  return window.matchMedia("(prefers-color-scheme: dark)").matches
    ? "dark"
    : "light";
}

function readStoredPref(): ColorSchemePref {
  try {
    const v = localStorage.getItem(STORAGE_KEY);
    if (v === "light" || v === "dark") return v;
  } catch {
    /* ignore */
  }
  return "system";
}

function applyMetaColorScheme(pref: ColorSchemePref) {
  const meta = document.querySelector<HTMLMetaElement>(
    'meta[name="color-scheme"]',
  );
  if (meta) {
    meta.content = pref === "system" ? "light dark" : pref;
  }
}

/**
 * Implements `modern-web-guidance` `dark-mode-toggle`:
 * - Reflects state via `<meta name="color-scheme">` (`light dark` | `light` | `dark`)
 * - Never retroactively strips a pinned override when OS changes
 * - Syncs cross-tab `storage` events and OS `matchMedia` `change` events
 * - Exposes both deliberate 3-state setter (for Settings) and 2-state opposite-of-rendered quick toggle
 */
export function useColorScheme() {
  const [pref, setPrefState] = useState<ColorSchemePref>(readStoredPref);
  const [systemScheme, setSystemScheme] = useState<"light" | "dark">(
    getSystemScheme,
  );

  const renderedScheme: "light" | "dark" =
    pref === "system" ? systemScheme : pref;

  useEffect(() => {
    applyMetaColorScheme(pref);
  }, [pref]);

  useEffect(() => {
    const mq = window.matchMedia("(prefers-color-scheme: dark)");
    const onMqChange = (e: MediaQueryListEvent) => {
      setSystemScheme(e.matches ? "dark" : "light");
    };
    mq.addEventListener("change", onMqChange);

    const onStorage = (e: StorageEvent) => {
      if (e.key === STORAGE_KEY) {
        setPrefState(readStoredPref());
      }
    };
    window.addEventListener("storage", onStorage);

    return () => {
      mq.removeEventListener("change", onMqChange);
      window.removeEventListener("storage", onStorage);
    };
  }, []);

  const setPref = useCallback((next: ColorSchemePref) => {
    setPrefState(next);
    applyMetaColorScheme(next);
    try {
      if (next === "system") localStorage.removeItem(STORAGE_KEY);
      else localStorage.setItem(STORAGE_KEY, next);
    } catch {
      /* ignore */
    }
  }, []);

  // Two-state quick comfort toggle per `dark-mode-toggle`:
  // Flips opposite of currently rendered scheme; reverts to system when target matches OS
  const toggleComfortScheme = useCallback(() => {
    const target: "light" | "dark" =
      renderedScheme === "dark" ? "light" : "dark";
    if (target === systemScheme) {
      setPref("system");
    } else {
      setPref(target);
    }
  }, [renderedScheme, systemScheme, setPref]);

  return {
    pref,
    systemScheme,
    renderedScheme,
    setPref,
    toggleComfortScheme,
  };
}
