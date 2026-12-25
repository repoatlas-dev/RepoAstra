import { useEffect, useState } from "react";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { isTauriRuntime } from "../api/client";
import { useI18n } from "../i18n";

export function WindowControls() {
  const { t } = useI18n();
  const [maximized, setMaximized] = useState(false);

  useEffect(() => {
    if (!isTauriRuntime()) return;
    const win = getCurrentWindow();
    let active = true;
    win
      .isMaximized()
      .then((v) => {
        if (active) setMaximized(v);
      })
      .catch(() => {});

    let unlisten: (() => void) | undefined;
    win
      .onResized(() => {
        win
          .isMaximized()
          .then((v) => {
            if (active) setMaximized(v);
          })
          .catch(() => {});
      })
      .then((fn) => {
        if (!active) {
          fn();
        } else {
          unlisten = fn;
        }
      })
      .catch(() => {});

    return () => {
      active = false;
      unlisten?.();
    };
  }, []);

  const handleMinimize = () => {
    if (!isTauriRuntime()) return;
    void getCurrentWindow().minimize();
  };

  const handleToggleMaximize = () => {
    if (!isTauriRuntime()) return;
    void getCurrentWindow().toggleMaximize();
  };

  const handleClose = () => {
    if (!isTauriRuntime()) return;
    void getCurrentWindow().close();
  };

  return (
    <div
      className="flex h-full shrink-0 items-stretch select-none"
      role="group"
      aria-label={t("win.controls")}
    >
      <button
        type="button"
        onClick={handleMinimize}
        title={t("win.minimize")}
        aria-label={t("win.minimize")}
        className="flex h-full w-11 items-center justify-center transition-colors hover:bg-[var(--hover)]"
        style={{ color: "var(--muted)" }}
      >
        <svg viewBox="0 0 12 12" className="h-3 w-3" fill="none" aria-hidden="true">
          <path d="M2 6h8" stroke="currentColor" strokeWidth="1.2" />
        </svg>
      </button>

      <button
        type="button"
        onClick={handleToggleMaximize}
        title={maximized ? t("win.restore") : t("win.maximize")}
        aria-label={maximized ? t("win.restore") : t("win.maximize")}
        className="flex h-full w-11 items-center justify-center transition-colors hover:bg-[var(--hover)]"
        style={{ color: "var(--muted)" }}
      >
        {maximized ? (
          <svg viewBox="0 0 12 12" className="h-3 w-3" fill="none" aria-hidden="true">
            <path
              d="M3.5 3.5V1.5h7v7h-2M1.5 3.5h7v7h-7z"
              stroke="currentColor"
              strokeWidth="1.15"
            />
          </svg>
        ) : (
          <svg viewBox="0 0 12 12" className="h-3 w-3" fill="none" aria-hidden="true">
            <rect
              x="2"
              y="2"
              width="8"
              height="8"
              stroke="currentColor"
              strokeWidth="1.15"
            />
          </svg>
        )}
      </button>

      <button
        type="button"
        onClick={handleClose}
        title={t("win.close")}
        aria-label={t("win.close")}
        className="atlas-win-close flex h-full w-11 items-center justify-center transition-colors"
        style={{ color: "var(--muted)" }}
      >
        <svg viewBox="0 0 12 12" className="h-3 w-3" fill="none" aria-hidden="true">
          <path
            d="M2.5 2.5l7 7M9.5 2.5l-7 7"
            stroke="currentColor"
            strokeWidth="1.2"
          />
        </svg>
      </button>
    </div>
  );
}
