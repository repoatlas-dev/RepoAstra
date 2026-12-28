import { forwardRef, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Loader2,
  MessageCircleQuestion,
  Play,
  RefreshCw,
  ShieldCheck,
} from "lucide-react";
import { useI18n } from "../i18n";
import type {
  OptimizeOverview,
  OptimizeRunResult,
  StartupItemInfo,
} from "../types/atlas";
import { formatBytes } from "../utils/format";
import type { UiChatTurn } from "./ChatPane";
import { RightAdvisorSection } from "./RightAdvisorSection";
import { WindowControls } from "./WindowControls";

interface OptimizeCenterPaneProps {
  overview: OptimizeOverview | null;
  loading: boolean;
  runningTaskId: string | null;
  togglingStartupId: string | null;
  onRefresh: () => void;
  onRunTask: (taskId: string) => void;
  onToggleStartup: (item: StartupItemInfo, nextEnabled: boolean) => void;
  onAskAiStartup: (item: StartupItemInfo) => void;
}

export function OptimizeCenterPane({
  overview,
  loading,
  runningTaskId,
  togglingStartupId,
  onRefresh,
  onRunTask,
  onToggleStartup,
  onAskAiStartup,
}: OptimizeCenterPaneProps) {
  const { t } = useI18n();
  const [confirmTaskId, setConfirmTaskId] = useState<string | null>(null);

  return (
    <section
      aria-label={t("opt.aria")}
      className="atlas-pane flex min-w-0 flex-1 flex-col overflow-hidden"
      style={{ backgroundColor: "var(--surface)" }}
    >
      <header
        data-tauri-drag-region
        className="scan-line-host flex h-12 shrink-0 items-center justify-between gap-3 px-4 select-none"
        data-scanning={loading || runningTaskId !== null ? "true" : "false"}
        style={{ borderBottom: "1px solid var(--hairline)" }}
      >
        <div data-tauri-drag-region className="flex items-baseline gap-2.5">
          <h1
            data-tauri-drag-region
            className="text-[14px] font-semibold tracking-tight"
          >
            {t("opt.title")}
          </h1>
          <span
            data-tauri-drag-region
            className="pane-hide-narrow text-[11.5px]"
            style={{ color: "var(--muted)" }}
          >
            {t("opt.subtitle")}
          </span>
        </div>

        <div data-tauri-drag-region className="flex-1 self-stretch" />

        <button
          type="button"
          disabled={loading}
          onClick={onRefresh}
          className="flex h-7 items-center gap-1.5 px-2.5 text-[12px] hover:bg-[var(--hover)] disabled:opacity-45"
          style={{
            border: "1px solid var(--hairline-strong)",
            color: "var(--ink)",
          }}
        >
          <RefreshCw
            className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`}
            aria-hidden="true"
          />
          <span>{t("common.refresh")}</span>
        </button>
      </header>

      <div className="atlas-scroll flex-1 overflow-y-auto px-5 py-4">
        {!overview ? (
          <div
            className="flex h-48 items-center justify-center gap-2 text-[12.5px]"
            style={{ color: "var(--muted)" }}
          >
            <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
            <span>{t("opt.loading")}</span>
          </div>
        ) : (
          <div className="mx-auto max-w-[760px] space-y-6">
            {/* Section 1: Safe Windows Maintenance Tasks */}
            <div className="space-y-1">
              <div
                className="flex items-center justify-between pb-1.5"
                style={{ borderBottom: "1px solid var(--hairline)" }}
              >
                <span className="text-[12px] font-semibold">
                  {t("opt.tasksTitle")}
                </span>
                <span
                  className="inline-flex items-center gap-1 text-[11px]"
                  style={{ color: "var(--safe-text)" }}
                >
                  <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>{t("opt.zeroRisk")}</span>
                </span>
              </div>

              {overview.tasks.map((task) => {
                const isRunning = runningTaskId === task.id;
                const needsConfirm = task.id === "empty_recycle_bin";
                return (
                  <div
                    key={task.id}
                    className="flex items-start justify-between gap-4 px-2 py-3 transition-colors hover:bg-[var(--hover)]"
                    style={{ borderBottom: "1px solid var(--hairline)" }}
                  >
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-[12.5px] font-medium">
                          {task.title}
                        </span>
                        {needsConfirm ? (
                          <span
                            className="px-1.5 py-0.5 text-[10.5px] font-medium"
                            style={{
                              backgroundColor: "var(--danger-bg)",
                              color: "var(--danger-text)",
                            }}
                          >
                            {t("opt.irreversibleBadge")}
                          </span>
                        ) : null}
                        <span
                          className="text-[11px] tabular-nums"
                          style={{ color: "var(--accent-text)" }}
                        >
                          {task.metric_label}
                          {task.bytes > 0 ? ` · ${formatBytes(task.bytes)}` : ""}
                        </span>
                      </div>
                      <div
                        className="mt-0.5 text-[11.5px]"
                        style={{ color: "var(--muted)" }}
                      >
                        {task.description}
                      </div>
                      <div
                        className="mt-0.5 text-[11px]"
                        style={{
                          color: needsConfirm
                            ? "var(--danger-text)"
                            : "var(--muted)",
                          opacity: needsConfirm ? 1 : 0.8,
                        }}
                      >
                        {needsConfirm
                          ? t("opt.irreversibleNote")
                          : task.reversible_note}
                      </div>
                    </div>

                    <div className="shrink-0">
                      {needsConfirm && confirmTaskId === task.id ? (
                        <div className="flex items-center gap-1.5">
                          <button
                            type="button"
                            onClick={() => setConfirmTaskId(null)}
                            className="h-7 px-2 text-[11.5px] hover:bg-[var(--hover)]"
                            style={{
                              border: "1px solid var(--hairline)",
                              color: "var(--muted)",
                            }}
                          >
                            {t("common.cancel")}
                          </button>
                          <button
                            type="button"
                            disabled={isRunning}
                            onClick={() => {
                              setConfirmTaskId(null);
                              onRunTask(task.id);
                            }}
                            className="h-7 px-2.5 text-[11.5px] font-medium"
                            style={{
                              backgroundColor: "var(--danger-solid)",
                              color: "#fff",
                            }}
                          >
                            {t("opt.confirmEmpty")}
                          </button>
                        </div>
                      ) : (
                        <button
                          type="button"
                          disabled={runningTaskId !== null}
                          onClick={() => {
                            if (needsConfirm) setConfirmTaskId(task.id);
                            else onRunTask(task.id);
                          }}
                          className="flex h-7 items-center gap-1 px-2.5 text-[12px] font-medium hover:bg-[var(--selected)] disabled:opacity-45"
                          style={{
                            border: "1px solid var(--hairline-strong)",
                            color: "var(--ink)",
                          }}
                        >
                          {isRunning ? (
                            <Loader2
                              className="h-3 w-3 animate-spin"
                              aria-hidden="true"
                            />
                          ) : (
                            <Play className="h-3 w-3" aria-hidden="true" />
                          )}
                          <span>
                            {isRunning ? t("opt.running") : t("opt.run")}
                          </span>
                        </button>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>

            {/* Section 2: Windows Startup Manager */}
            <div className="space-y-1">
              <div
                className="flex items-center justify-between pb-1.5"
                style={{ borderBottom: "1px solid var(--hairline)" }}
              >
                <span className="text-[12px] font-semibold">
                  {t("opt.startupTitle", {
                    count: overview.startup_items.length,
                  })}
                </span>
                <span className="text-[11px]" style={{ color: "var(--muted)" }}>
                  {t("opt.startupSyncNote")}
                </span>
              </div>

              {overview.startup_items.length === 0 ? (
                <div
                  className="py-6 text-center text-[12px]"
                  style={{ color: "var(--muted)" }}
                >
                  {t("opt.noStartup")}
                </div>
              ) : (
                overview.startup_items.map((item) => {
                  const busy = togglingStartupId === item.id;
                  return (
                    <div
                      key={item.id}
                      className="group flex items-center justify-between gap-3 px-2 py-2 transition-colors hover:bg-[var(--hover)]"
                      style={{
                        borderBottom: "1px solid var(--hairline)",
                        opacity: item.enabled ? 1 : 0.6,
                      }}
                    >
                      <div className="min-w-0 flex-1">
                        <div className="flex items-center gap-1.5">
                          <span className="truncate-cell text-[12.5px] font-medium">
                            {item.name}
                          </span>
                          <span
                            className="shrink-0 px-1.5 py-0.5 text-[10px]"
                            style={{
                              backgroundColor: "var(--selected)",
                              color: "var(--muted)",
                            }}
                          >
                            {item.scope === "hkcu_run"
                              ? t("opt.scopeUserReg")
                              : item.scope === "startup_folder"
                                ? t("opt.scopeStartupDir")
                                : t("opt.scopeSystemRo")}
                          </span>
                        </div>
                        <div
                          className="truncate-cell font-mono-code mt-0.5 text-[11px]"
                          style={{ color: "var(--muted)" }}
                          title={item.command}
                        >
                          {item.command}
                        </div>
                      </div>

                      <div className="flex shrink-0 items-center gap-1.5">
                        <button
                          type="button"
                          onClick={() => onAskAiStartup(item)}
                          title={t("common.askAi")}
                          aria-label={`${t("common.askAi")} ${item.name}`}
                          className="flex h-6 w-6 items-center justify-center opacity-0 group-hover:opacity-100 hover:bg-[var(--selected)]"
                          style={{ color: "var(--accent-text)" }}
                        >
                          <MessageCircleQuestion
                            className="h-3.5 w-3.5"
                            aria-hidden="true"
                          />
                        </button>

                        {item.editable ? (
                          <button
                            type="button"
                            disabled={busy}
                            aria-pressed={item.enabled}
                            onClick={() => onToggleStartup(item, !item.enabled)}
                            className="h-6 px-2.5 text-[11.5px] font-medium transition-colors"
                            style={{
                              backgroundColor: item.enabled
                                ? "var(--safe-bg)"
                                : "var(--selected)",
                              color: item.enabled
                                ? "var(--safe-text)"
                                : "var(--muted)",
                              border: "1px solid var(--hairline)",
                            }}
                          >
                            {busy
                              ? "…"
                              : item.enabled
                                ? t("opt.enabled")
                                : t("opt.disabled")}
                          </button>
                        ) : (
                          <span
                            className="px-2 text-[11px]"
                            style={{ color: "var(--muted)" }}
                          >
                            {item.enabled ? t("opt.enabled") : t("opt.disabled")}
                          </span>
                        )}
                      </div>
                    </div>
                  );
                })
              )}
            </div>
          </div>
        )}
      </div>
    </section>
  );
}

interface OptimizeRightPaneProps {
  width: number;
  overview: OptimizeOverview | null;
  runLog: OptimizeRunResult[];
  advisorOpen: boolean;
  onToggleAdvisor: () => void;
  advisorLabel: string | null;
  advisorTurns: UiChatTurn[];
  advisorBusy: boolean;
  onSendAdvisor: (q: string) => void;
  onStopAdvisor: () => void;
}

export const OptimizeRightPane = forwardRef<HTMLElement, OptimizeRightPaneProps>(
  function OptimizeRightPane(
    {
      width,
      overview,
      runLog,
      advisorOpen,
      onToggleAdvisor,
      advisorLabel,
      advisorTurns,
      advisorBusy,
      onSendAdvisor,
      onStopAdvisor,
    },
    ref,
  ) {
    const { t } = useI18n();

    return (
      <aside
        ref={ref}
        aria-label={t("opt.rightAria")}
        style={{ width: `${width}px`, backgroundColor: "var(--bg)" }}
        className="atlas-pane flex shrink-0 flex-col overflow-hidden"
      >
        <header
          data-tauri-drag-region
          className="flex h-12 shrink-0 items-center justify-between pl-4 select-none"
          style={{ borderBottom: "1px solid var(--hairline)" }}
        >
          <span
            data-tauri-drag-region
            className="truncate-cell text-[13px] font-semibold"
          >
            {t("opt.rightTitle")}
          </span>
          <div data-tauri-drag-region className="flex-1 self-stretch" />
          <WindowControls />
        </header>

        <div className="atlas-scroll flex-1 space-y-4 overflow-y-auto px-4 py-4 text-[12px]">
          {runLog.length === 0 ? (
            <div style={{ color: "var(--muted)" }}>{t("opt.rightEmpty")}</div>
          ) : (
            <div className="space-y-1.5">
              <div
                className="text-[11px] font-medium"
                style={{ color: "var(--muted)" }}
              >
                {t("opt.runLogTitle")}
              </div>
              {runLog.map((r, i) => (
                <div
                  key={`${r.task_id}-${i}`}
                  className="px-2.5 py-2 text-[11.5px]"
                  style={{
                    backgroundColor: r.ok
                      ? "var(--safe-bg)"
                      : "var(--danger-bg)",
                    color: r.ok ? "var(--safe-text)" : "var(--danger-text)",
                  }}
                >
                  <div className="flex items-start gap-1.5 font-medium">
                    {r.ok ? (
                      <CheckCircle2
                        className="mt-0.5 h-3.5 w-3.5 shrink-0"
                        aria-hidden="true"
                      />
                    ) : (
                      <AlertTriangle
                        className="mt-0.5 h-3.5 w-3.5 shrink-0"
                        aria-hidden="true"
                      />
                    )}
                    <span>{r.message}</span>
                  </div>
                </div>
              ))}
            </div>
          )}

          {overview && overview.broken_shortcuts.length > 0 ? (
            <div
              className="space-y-1.5 pt-3"
              style={{ borderTop: "1px solid var(--hairline)" }}
            >
              <div className="text-[11.5px] font-semibold">
                {t("opt.brokenShortcuts", {
                  count: overview.broken_shortcuts.length,
                })}
              </div>
              <ul className="space-y-1">
                {overview.broken_shortcuts.slice(0, 15).map((p) => (
                  <li
                    key={p}
                    className="truncate-cell font-mono-code text-[11px]"
                    style={{ color: "var(--muted)" }}
                    title={p}
                  >
                    {p}
                  </li>
                ))}
              </ul>
            </div>
          ) : null}
        </div>

        <RightAdvisorSection
          open={advisorOpen}
          onToggle={onToggleAdvisor}
          label={advisorLabel}
          placeholder={t("opt.advisorPlaceholder")}
          turns={advisorTurns}
          busy={advisorBusy}
          onSend={onSendAdvisor}
          onStop={onStopAdvisor}
        />
      </aside>
    );
  },
);
