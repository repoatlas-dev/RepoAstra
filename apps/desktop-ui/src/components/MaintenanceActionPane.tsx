import { forwardRef, useEffect, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Loader2,
  Share2,
  ShieldCheck,
  Trash2,
} from "lucide-react";
import { useI18n } from "../i18n";
import type { DeepCleanItem, DeepCleanOutcome } from "../types/atlas";
import { formatBytesCapped } from "../utils/format";
import type { UiChatTurn } from "./ChatPane";
import { RightAdvisorSection } from "./RightAdvisorSection";
import { WindowControls } from "./WindowControls";

interface MaintenanceActionPaneProps {
  width: number;
  selectedItems: DeepCleanItem[];
  executing: boolean;
  outcomes: DeepCleanOutcome[];
  onExecute: (items: DeepCleanItem[], forcePermanent: boolean) => void;
  onUnselectItem: (id: string) => void;
  onOpenReceipt: () => void;
  advisorOpen: boolean;
  onToggleAdvisor: () => void;
  advisorLabel: string | null;
  advisorTurns: UiChatTurn[];
  advisorBusy: boolean;
  onSendAdvisorQuestion: (question: string) => void;
  onStopAdvisor: () => void;
}

export const MaintenanceActionPane = forwardRef<
  HTMLElement,
  MaintenanceActionPaneProps
>(function MaintenanceActionPane(
  {
    width,
    selectedItems,
    executing,
    outcomes,
    onExecute,
    onUnselectItem,
    onOpenReceipt,
    advisorOpen,
    onToggleAdvisor,
    advisorLabel,
    advisorTurns,
    advisorBusy,
    onSendAdvisorQuestion,
    onStopAdvisor,
  },
  ref,
) {
  const { t } = useI18n();
  const [confirmPending, setConfirmPending] = useState(false);
  // Non-sticky one-time permanent delete — always resets to false!
  const [oneTimePermanent, setOneTimePermanent] = useState(false);

  const selectedSig = selectedItems
    .map((it) => `${it.id}:${it.path}:${it.action_kind}`)
    .join("|");
  const isEmptyRecycleBinOnly =
    selectedItems.length > 0 &&
    selectedItems.every((it) => it.action_kind === "empty_recycle_bin");

  useEffect(() => {
    setConfirmPending(false);
    setOneTimePermanent(false);
  }, [selectedSig]);

  const totalBytes = selectedItems.reduce((acc, it) => acc + it.bytes, 0);
  const hasCapped = selectedItems.some((it) => it.capped);

  const handlePrimaryClick = () => {
    if (selectedItems.length === 0 || executing) return;
    if (!confirmPending) {
      setConfirmPending(true);
      setOneTimePermanent(false);
      return;
    }
    const perm = oneTimePermanent;
    setConfirmPending(false);
    setOneTimePermanent(false);
    onExecute(selectedItems, perm);
  };

  const itemById = new Map(selectedItems.map((it) => [it.id, it]));
  const hasOkOutcome = outcomes.some((o) => o.ok);

  return (
    <aside
      ref={ref}
      aria-label={t("queue.aria")}
      style={{ width: `${width}px`, backgroundColor: "var(--bg)" }}
      className="atlas-pane flex shrink-0 flex-col overflow-hidden"
    >
      {/* Top 48px Draggable Header + Flush Window Controls */}
      <header
        data-tauri-drag-region
        className="flex h-12 shrink-0 items-center justify-between pl-4 select-none"
        style={{ borderBottom: "1px solid var(--hairline)" }}
      >
        <div data-tauri-drag-region className="flex min-w-0 items-center gap-2">
          <span
            data-tauri-drag-region
            className="truncate-cell text-[13px] font-semibold"
          >
            {t("queue.title")}
          </span>
          {selectedItems.length > 0 ? (
            <span
              data-tauri-drag-region
              className="text-[11.5px] tabular-nums"
              style={{ color: "var(--safe-text)" }}
            >
              {t("queue.itemsCount", { count: selectedItems.length })}
            </span>
          ) : null}
        </div>
        <div data-tauri-drag-region className="flex-1 self-stretch" />
        <WindowControls />
      </header>

      {/* Main Queue + Outcomes Scroller */}
      <div className="atlas-scroll flex-1 space-y-4 overflow-y-auto px-4 py-4">
        {/* Selected Summary */}
        <div
          className="space-y-1 pb-3"
          style={{ borderBottom: "1px solid var(--hairline)" }}
        >
          <div className="flex items-baseline justify-between">
            <span className="text-[11.5px]" style={{ color: "var(--muted)" }}>
              {t("queue.estimated")}
            </span>
            <span
              className="text-[18px] font-semibold tabular-nums tracking-tight"
              style={{
                color: totalBytes > 0 ? "var(--safe-text)" : "var(--muted)",
              }}
            >
              {formatBytesCapped(totalBytes, hasCapped)}
            </span>
          </div>
          <div
            className="flex items-center gap-1.5 text-[11.5px]"
            style={{ color: "var(--muted)" }}
          >
            <ShieldCheck className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            <span>{t("common.recycleNote")}</span>
          </div>
        </div>

        {/* Execution Outcomes + Share Receipt Trigger */}
        {outcomes.length > 0 ? (
          <div className="space-y-1.5">
            <div className="flex items-center justify-between">
              <span
                className="text-[11px] font-medium"
                style={{ color: "var(--muted)" }}
              >
                {t("queue.outcomesTitle")}
              </span>
              {hasOkOutcome ? (
                <button
                  type="button"
                  onClick={onOpenReceipt}
                  className="inline-flex items-center gap-1 text-[11px] font-medium hover:underline"
                  style={{ color: "var(--accent-text)" }}
                >
                  <Share2 className="h-3 w-3" aria-hidden="true" />
                  <span>{t("common.shareReceipt")}</span>
                </button>
              ) : null}
            </div>
            {outcomes.map((o) => {
              const retryItem = itemById.get(o.id);
              return (
                <div
                  key={`${o.id}-${o.ok}`}
                  className="px-2.5 py-2 text-[11.5px]"
                  style={{
                    backgroundColor: o.ok
                      ? "var(--safe-bg)"
                      : "var(--danger-bg)",
                    color: o.ok ? "var(--safe-text)" : "var(--danger-text)",
                  }}
                >
                  <div className="flex items-start gap-1.5 font-medium">
                    {o.ok ? (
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
                    <span className="min-w-0 flex-1">{o.title}</span>
                  </div>
                  <div className="mt-0.5 pl-5 opacity-90">{o.message}</div>
                  {!o.ok && o.retry_permanent_eligible && retryItem ? (
                    <div className="mt-1.5 pl-5">
                      <button
                        type="button"
                        disabled={executing}
                        onClick={() => onExecute([retryItem], true)}
                        className="px-2 py-0.5 text-[11px] font-medium underline"
                        style={{ color: "var(--danger-text)" }}
                      >
                        {t("common.retryPermanent")}
                      </button>
                    </div>
                  ) : null}
                </div>
              );
            })}
          </div>
        ) : null}

        {/* Selected Items List */}
        {selectedItems.length === 0 ? (
          <div className="py-6 text-[12px]" style={{ color: "var(--muted)" }}>
            {t("queue.emptyHint")}
          </div>
        ) : (
          <div className="space-y-1">
            <div
              className="text-[11px] font-medium"
              style={{ color: "var(--muted)" }}
            >
              {t("queue.selectedTitle", { count: selectedItems.length })}
            </div>
            <ul className="divide-y" style={{ borderColor: "var(--hairline)" }}>
              {selectedItems.map((it) => (
                <li
                  key={it.id}
                  className="group flex items-center justify-between gap-2 py-1.5 text-[12px]"
                  style={{ borderColor: "var(--hairline)" }}
                >
                  <span
                    className="truncate-cell flex-1"
                    title={it.path || it.title}
                  >
                    {it.title}
                  </span>
                  <span
                    className="shrink-0 text-[11px] tabular-nums"
                    style={{ color: "var(--muted)" }}
                  >
                    {formatBytesCapped(it.bytes, it.capped)}
                  </span>
                  <button
                    type="button"
                    onClick={() => onUnselectItem(it.id)}
                    aria-label={t("queue.unselect", { title: it.title })}
                    title={t("queue.unselect", { title: it.title })}
                    className="flex h-5 w-5 shrink-0 items-center justify-center opacity-0 transition-opacity group-hover:opacity-100 hover:bg-[var(--hover)]"
                    style={{ color: "var(--muted)" }}
                  >
                    <Trash2 className="h-3 w-3" aria-hidden="true" />
                  </button>
                </li>
              ))}
            </ul>
          </div>
        )}
      </div>

      {/* Collapsible Embedded AI Advisor Drawer */}
      <RightAdvisorSection
        open={advisorOpen}
        onToggle={onToggleAdvisor}
        label={advisorLabel}
        turns={advisorTurns}
        busy={advisorBusy}
        onSend={onSendAdvisorQuestion}
        onStop={onStopAdvisor}
      />

      {/* Primary Action Footer with Non-Sticky One-Time Permanent Option */}
      <footer
        className="shrink-0 space-y-2 px-4 py-3"
        style={{ borderTop: "1px solid var(--hairline)" }}
      >
        {confirmPending ? (
          <div className="space-y-2">
            <div
              className="px-2.5 py-2 text-[11.5px]"
              style={{
                backgroundColor: oneTimePermanent
                  ? "var(--danger-bg)"
                  : "var(--review-bg)",
                color: oneTimePermanent
                  ? "var(--danger-text)"
                  : "var(--review-text)",
              }}
            >
              {t("queue.confirmPrompt", {
                count: selectedItems.length,
                size: formatBytesCapped(totalBytes, hasCapped),
              })}
            </div>
            {!isEmptyRecycleBinOnly ? (
              <label
                className="flex cursor-pointer items-start gap-2 text-[11.5px]"
                style={{
                  color: oneTimePermanent ? "var(--danger-text)" : "var(--muted)",
                }}
              >
                <input
                  type="checkbox"
                  checked={oneTimePermanent}
                  onChange={(e) => setOneTimePermanent(e.target.checked)}
                  className="mt-0.5 shrink-0"
                />
                <span>{t("common.permanentOneTime")}</span>
              </label>
            ) : (
              <div
                className="text-[11px]"
                style={{ color: "var(--danger-text)" }}
              >
                {t("clean.emptyRecycleBinExclusive")}
              </div>
            )}
            <div className="flex gap-2">
              <button
                type="button"
                onClick={() => {
                  setConfirmPending(false);
                  setOneTimePermanent(false);
                }}
                className="h-8 flex-1 text-[12px] hover:bg-[var(--hover)]"
                style={{
                  border: "1px solid var(--hairline-strong)",
                  color: "var(--ink)",
                }}
              >
                {t("common.cancel")}
              </button>
              <button
                type="button"
                disabled={executing}
                onClick={handlePrimaryClick}
                className="h-8 flex-1 text-[12px] font-medium"
                style={
                  oneTimePermanent
                    ? { backgroundColor: "var(--danger-solid)", color: "#fff" }
                    : {
                        backgroundColor: "var(--cta-bg)",
                        color: "var(--cta-ink)",
                      }
                }
              >
                {executing ? t("queue.cleaning") : t("queue.confirmBtn")}
              </button>
            </div>
          </div>
        ) : (
          <button
            type="button"
            disabled={selectedItems.length === 0 || executing}
            onClick={handlePrimaryClick}
            className="atlas-btn-primary flex h-9 w-full items-center justify-center gap-2 text-[12.5px] font-medium"
          >
            {executing ? (
              <>
                <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                <span>{t("queue.cleaning")}</span>
              </>
            ) : selectedItems.length === 0 ? (
              <span>{t("queue.selectFirst")}</span>
            ) : (
              <span>
                {t("queue.cleanAction", {
                  count: selectedItems.length,
                  size: formatBytesCapped(totalBytes, hasCapped),
                })}
              </span>
            )}
          </button>
        )}
      </footer>
    </aside>
  );
});
