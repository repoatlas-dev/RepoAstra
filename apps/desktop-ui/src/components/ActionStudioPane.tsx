import { forwardRef, useEffect, useMemo, useRef, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  GitBranch,
  Github,
  Loader2,
  MessageCircleQuestion,
  Share2,
  ShieldCheck,
  ShieldOff,
  Sparkles,
  Trash2,
} from "lucide-react";
import { useI18n } from "../i18n";
import type {
  ActionItem,
  ActionItemOutcome,
  AttachedCloneInfo,
  BranchDiagnostic,
  ConversationSummary,
  DroppedContext,
  ProjectWorkspaceDetail,
  WorkspaceProjectSummary,
} from "../types/atlas";
import { formatBytesCapped } from "../utils/format";
import { WindowControls } from "./WindowControls";

interface ActionStudioPaneProps {
  width: number;
  mode:
    | "global_cleanup"
    | "project"
    | "standalone_conversations"
    | "orphan_clones";
  selectedSummary: WorkspaceProjectSummary | null;
  detail: ProjectWorkspaceDetail | null;
  standaloneConversations: ConversationSummary[];
  orphanClones: AttachedCloneInfo[];
  globalSafeActions: ActionItem[];
  actions: ActionItem[];
  executing: boolean;
  lastOutcomes: ActionItemOutcome[];
  onExecuteItems: (items: ActionItem[], permanent: boolean) => void;
  onRetryItemPermanent: (item: ActionItem) => void;
  onOpenReceipt: () => void;
  onDirectGhUpload: (visibility: "private" | "public") => void;
  ghUploading: boolean;
  onAskAi: (ctx: DroppedContext, autoSend: boolean) => void;
  onRequestDeleteProject: (project: WorkspaceProjectSummary) => void;
  onAddWhitelistPath?: (path: string, label: string) => void;
}

export const ActionStudioPane = forwardRef<HTMLElement, ActionStudioPaneProps>(
  function ActionStudioPane(
    {
      width,
      mode,
      selectedSummary,
      detail,
      standaloneConversations,
      orphanClones,
      globalSafeActions,
      actions,
      executing,
      lastOutcomes,
      onExecuteItems,
      onRetryItemPermanent,
      onOpenReceipt,
      onDirectGhUpload,
      ghUploading,
      onAskAi,
      onRequestDeleteProject,
      onAddWhitelistPath,
    },
    ref,
  ) {
    const { isZh, t } = useI18n();
    const attemptedItemsRef = useRef<Map<string, ActionItem>>(new Map());
    const [checkedSafeIds, setCheckedSafeIds] = useState<Set<string>>(
      () => new Set(),
    );
    const [safeTouched, setSafeTouched] = useState(false);
    const [checkedReviewIds, setCheckedReviewIds] = useState<Set<string>>(
      () => new Set(),
    );
    const [ghVisibility, setGhVisibility] = useState<"private" | "public">(
      "private",
    );
    const [safeExpanded, setSafeExpanded] = useState(false);
    const [reviewExpanded, setReviewExpanded] = useState(false);
    const [confirmPending, setConfirmPending] = useState<{
      label: string;
      items: ActionItem[];
    } | null>(null);
    // Non-sticky one-time permanent delete — always resets to false!
    const [oneTimePermanent, setOneTimePermanent] = useState(false);

    const effectiveActions: ActionItem[] = useMemo(() => {
      if (mode === "global_cleanup") {
        return globalSafeActions;
      }
      if (mode === "project") {
        return actions.filter((a) => a.action_type !== "push_github");
      }
      if (mode === "standalone_conversations") {
        const coveredConvIds = new Set<string>();
        for (const a of actions) {
          for (const cid of a.conversation_ids) coveredConvIds.add(cid.id);
        }
        const fallback = standaloneConversations
          .filter((c) => !c.is_active_recent && !coveredConvIds.has(c.id))
          .map((c) => ({
            id: `conv:${c.source}:${c.id}`,
            tier: "review" as const,
            action_type: "delete_conversations" as const,
            title: `[${c.source}] ${c.title}`,
            reason:
              c.step_count > 0 && c.step_count <= 3
                ? t("studio.convStepsReason", {
                    steps: c.step_count,
                    days: c.stale_days,
                  })
                : t("studio.convDaysReason", { days: c.stale_days }),
            bytes: null,
            risk_note:
              c.subagent_count > 0
                ? t("studio.convSubagentsRisk", { count: c.subagent_count })
                : null,
            target_path: c.workspace_path,
            branch_ref: null,
            branch_oid: null,
            conversation_ids: [
              {
                source: c.source,
                id: c.id,
                title: c.title,
                workspace_path: c.workspace_path,
              },
            ],
            source: "rule" as const,
            default_checked: false,
          }));
        return [...actions, ...fallback];
      }
      return orphanClones.map((cl, idx) => {
        const isSafe = cl.safe_to_auto_select === true;
        return {
          id: `orphan:${idx}:${cl.project_row_id}`,
          tier: (isSafe ? "safe" : "review") as "safe" | "review",
          action_type: "clean_ephemeral_clone" as const,
          title: `${cl.name} (${cl.clone_kind})`,
          reason: isSafe
            ? t("studio.orphanSafeReason")
            : cl.is_clean_git === false
              ? t("studio.orphanDirtyReason", {
                  dirty: cl.dirty_count ?? 0,
                  untracked: cl.untracked_count ?? 0,
                  path: cl.display_path,
                })
              : cl.display_path,
          bytes: cl.bytes ?? null,
          capped: cl.capped ?? false,
          risk_note: isSafe
            ? null
            : cl.is_clean_git === false
              ? t("studio.orphanDirtyRisk")
              : t("studio.orphanUnverifiedRisk"),
          target_path: cl.display_path,
          branch_ref: null,
          branch_oid: null,
          conversation_ids: [],
          source: "rule" as const,
          default_checked: isSafe,
        };
      });
    }, [
      mode,
      actions,
      globalSafeActions,
      standaloneConversations,
      orphanClones,
      t,
    ]);

    const safeItems = useMemo(
      () => effectiveActions.filter((a) => a.tier === "safe"),
      [effectiveActions],
    );
    const reviewItems = useMemo(
      () => effectiveActions.filter((a) => a.tier === "review"),
      [effectiveActions],
    );

    const activeSafeSet = useMemo(() => {
      if (!safeTouched) {
        return new Set(
          safeItems.filter((s) => s.default_checked).map((s) => s.id),
        );
      }
      return new Set(
        safeItems.filter((s) => checkedSafeIds.has(s.id)).map((s) => s.id),
      );
    }, [safeItems, checkedSafeIds, safeTouched]);

    const activeReviewSet = useMemo(
      () =>
        new Set(
          reviewItems
            .filter((r) => checkedReviewIds.has(r.id))
            .map((r) => r.id),
        ),
      [reviewItems, checkedReviewIds],
    );

    const toggleSafe = (id: string) => {
      const next = new Set(activeSafeSet);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      setSafeTouched(true);
      setCheckedSafeIds(next);
      setConfirmPending(null);
      setOneTimePermanent(false);
    };

    const toggleAllSafe = () => {
      setSafeTouched(true);
      setConfirmPending(null);
      setOneTimePermanent(false);
      if (activeSafeSet.size === safeItems.length) {
        setCheckedSafeIds(new Set());
      } else {
        setCheckedSafeIds(new Set(safeItems.map((s) => s.id)));
      }
    };

    const toggleReview = (id: string) => {
      setConfirmPending(null);
      setOneTimePermanent(false);
      setCheckedReviewIds((prev) => {
        const next = new Set(prev);
        if (next.has(id)) next.delete(id);
        else next.add(id);
        return next;
      });
    };

    const effectiveActionsSig = useMemo(
      () => effectiveActions.map((a) => `${a.id}:${a.target_path ?? ""}:${a.branch_ref ?? ""}`).join("|"),
      [effectiveActions],
    );

    useEffect(() => {
      setConfirmPending(null);
      setOneTimePermanent(false);
    }, [mode, effectiveActionsSig]);

    const safeSelectedItems = safeItems.filter((s) => activeSafeSet.has(s.id));
    const safeSelectedBytes = safeSelectedItems.reduce(
      (sum, s) => sum + (s.bytes ?? 0),
      0,
    );
    const safeSelectedCapped = safeSelectedItems.some((s) => s.capped);
    const reviewSelectedItems = reviewItems.filter((r) =>
      activeReviewSet.has(r.id),
    );

    const branches: BranchDiagnostic[] =
      detail?.health.repo_health?.branches ?? [];
    const activeProjectSummary = detail?.summary ?? selectedSummary;

    const triggerAskForItem = (it: ActionItem) => {
      onAskAi(
        {
          id: it.id,
          kind:
            it.action_type === "delete_branch"
              ? "branch"
              : it.action_type === "delete_conversations"
                ? "conversation"
                : it.action_type === "clean_cache_dir"
                  ? "cache"
                  : "clone",
          label: it.title,
          promptHint: isZh
            ? `请帮我判断「${it.title}」（${it.reason}）具体是干什么的，删了有没有影响？`
            : `Explain what "${it.title}" (${it.reason}) is and whether it is safe to delete.`,
        },
        true,
      );
    };

    const handleDragBranch = (e: React.DragEvent, br: BranchDiagnostic) => {
      const payload: DroppedContext = {
        id: `branch:${br.refname}`,
        kind: "branch",
        label: isZh ? `分支 ${br.short_name}` : `Branch ${br.short_name}`,
        promptHint: isZh
          ? `请告诉我分支「${br.short_name}」当时是干嘛的？合入或废弃了吗，安全删除吗？`
          : `Explain what branch "${br.short_name}" was for and whether it is merged or safe to delete.`,
      };
      e.dataTransfer.setData("application/x-atlas-ctx", JSON.stringify(payload));
      e.dataTransfer.effectAllowed = "copy";
    };

    const deleteVerb = oneTimePermanent
      ? t("studio.verbPermanent")
      : t("studio.verbRecycle");
    const hasOkOutcome = lastOutcomes.some((o) => o.ok);

    return (
      <aside
        ref={ref}
        aria-label={t("studio.aria")}
        style={{
          width: `${width}px`,
          backgroundColor: "var(--bg)",
        }}
        className="atlas-pane flex shrink-0 flex-col overflow-hidden"
      >
        {/* 48px Draggable Header + Flush Top-Right Frameless Window Controls */}
        <div
          data-tauri-drag-region
          className="flex h-12 shrink-0 items-center justify-between pl-4 select-none"
          style={{ borderBottom: "1px solid var(--hairline)" }}
        >
          <div
            data-tauri-drag-region
            className="flex min-w-0 items-center gap-2.5"
          >
            <span data-tauri-drag-region className="text-[13px] font-semibold">
              {t("studio.title")}
            </span>
            <span
              data-tauri-drag-region
              className="studio-hide-narrow text-[11.5px]"
              style={{ color: "var(--muted)" }}
            >
              {t("common.recycleDefault")}
            </span>
          </div>
          <div data-tauri-drag-region className="flex-1 self-stretch" />
          <WindowControls />
        </div>

        {/* De-Boxed Hairline-Separated Studio Sections */}
        <div className="atlas-scroll flex-1 overflow-y-auto px-4 py-4">
          {/* Inline confirmation banner with non-sticky one-time permanent delete */}
          {confirmPending ? (
            (() => {
              const hasNonRecyclable = confirmPending.items.some(
                (it) =>
                  it.action_type === "delete_branch" ||
                  it.action_type === "delete_conversations",
              );
              const hasRecyclableFs = confirmPending.items.some(
                (it) =>
                  it.action_type === "clean_cache_dir" ||
                  it.action_type === "clean_ephemeral_clone",
              );
              const effectiveVerb = hasRecyclableFs
                ? deleteVerb
                : t("studio.verbPermanent");
              return (
                <div
                  role="alert"
                  className="mb-5 space-y-2.5 p-3.5 text-[12px]"
                  style={{
                    backgroundColor: "var(--danger-bg)",
                    border: "1px solid var(--danger-text)",
                  }}
                >
                  <div
                    className="font-semibold"
                    style={{ color: "var(--danger-text)" }}
                  >
                    {t("studio.confirmTitle", {
                      verb: effectiveVerb,
                      count: confirmPending.items.length,
                    })}
                  </div>
                  <p className="text-[12px]" style={{ color: "var(--ink)" }}>
                    {confirmPending.label} {t("studio.noExtraBackup")}
                  </p>
                  {hasNonRecyclable ? (
                    <p
                      className="text-[11.5px]"
                      style={{ color: "var(--danger-text)" }}
                    >
                      {t("studio.confirmNonRecyclableNote")}
                    </p>
                  ) : null}
                  {hasRecyclableFs ? (
                    <label
                      className="flex cursor-pointer items-start gap-2 text-[11.5px]"
                      style={{
                        color: oneTimePermanent
                          ? "var(--danger-text)"
                          : "var(--ink)",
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
                  ) : null}
                  <div className="flex justify-end gap-2 pt-0.5">
                    <button
                      type="button"
                      onClick={() => {
                        setConfirmPending(null);
                        setOneTimePermanent(false);
                      }}
                      className="h-7 px-2.5 text-[12px]"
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
                      onClick={() => {
                        const todo = confirmPending.items;
                        const perm = hasRecyclableFs ? oneTimePermanent : false;
                        const map = new Map<string, ActionItem>();
                        for (const it of todo) map.set(it.id, it);
                        attemptedItemsRef.current = map;
                        setConfirmPending(null);
                        setOneTimePermanent(false);
                        setCheckedReviewIds(new Set());
                        onExecuteItems(todo, perm);
                      }}
                      className="h-7 px-3 text-[12px] font-medium text-white"
                      style={{ backgroundColor: "var(--danger-solid)" }}
                    >
                      {t("studio.confirmBtn", { verb: effectiveVerb })}
                    </button>
                  </div>
                </div>
              );
            })()
          ) : null}

          {/* Execution Receipts + Share Receipt Button */}
          {lastOutcomes.length > 0 ? (
            <div
              className="mb-5 space-y-2 p-3 text-[12px]"
              style={{
                backgroundColor: "var(--surface)",
                border: "1px solid var(--hairline)",
              }}
            >
              {hasOkOutcome ? (
                <div className="flex items-center justify-between pb-1">
                  <span
                    className="text-[11px] font-medium"
                    style={{ color: "var(--safe-text)" }}
                  >
                    {t("studio.receiptReady")}
                  </span>
                  <button
                    type="button"
                    onClick={onOpenReceipt}
                    className="inline-flex items-center gap-1 text-[11px] font-medium hover:underline"
                    style={{ color: "var(--accent-text)" }}
                  >
                    <Share2 className="h-3 w-3" aria-hidden="true" />
                    <span>{t("common.shareReceipt")}</span>
                  </button>
                </div>
              ) : null}
              {lastOutcomes.slice(0, 6).map((o) => {
                const retryItem = o.retry_permanent_eligible
                  ? attemptedItemsRef.current.get(o.id)
                  : undefined;
                return (
                  <div key={o.id} className="space-y-1.5">
                    <div className="flex items-start gap-2">
                      {o.ok ? (
                        <CheckCircle2
                          className="mt-0.5 h-3.5 w-3.5 shrink-0"
                          style={{ color: "var(--safe-text)" }}
                          aria-hidden="true"
                        />
                      ) : (
                        <AlertTriangle
                          className="mt-0.5 h-3.5 w-3.5 shrink-0"
                          style={{ color: "var(--danger-text)" }}
                          aria-hidden="true"
                        />
                      )}
                      <span className="break-words leading-snug">
                        <strong>{o.title}</strong>: {o.message}
                      </span>
                    </div>
                    {retryItem ? (
                      <div className="pl-5">
                        <button
                          type="button"
                          disabled={executing}
                          onClick={() => onRetryItemPermanent(retryItem)}
                          className="h-7 px-2.5 text-[11.5px] font-medium transition-colors hover:bg-[var(--danger-bg)] disabled:opacity-45"
                          style={{
                            border: "1px solid var(--danger-text)",
                            color: "var(--danger-text)",
                          }}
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

          {/* SECTION 1: Safe 1-Click Cleanup */}
          <section className="pb-5">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-1.5">
                <ShieldCheck
                  className="h-3.5 w-3.5 shrink-0"
                  style={{ color: "var(--safe-text)" }}
                  aria-hidden="true"
                />
                <h2 className="text-[12.5px] font-semibold">
                  {t("studio.safeTitle")}
                </h2>
                {safeItems.length > 0 ? (
                  <span
                    className="px-1.5 py-0.5 text-[10.5px] tabular-nums"
                    style={{
                      backgroundColor: "var(--safe-bg)",
                      color: "var(--safe-text)",
                    }}
                  >
                    {safeItems.length}
                  </span>
                ) : null}
              </div>
              {safeItems.length > 0 ? (
                <button
                  type="button"
                  onClick={toggleAllSafe}
                  className="text-[11.5px] hover:underline"
                  style={{ color: "var(--accent-text)" }}
                >
                  {activeSafeSet.size === safeItems.length
                    ? t("studio.deselectAll")
                    : t("studio.selectAll")}
                </button>
              ) : null}
            </div>

            {safeItems.length === 0 ? (
              <p className="mt-2 text-[12px]" style={{ color: "var(--muted)" }}>
                {t("studio.safeEmpty")}
              </p>
            ) : (
              <>
                <ul className="mt-2.5 space-y-1">
                  {(safeExpanded ? safeItems : safeItems.slice(0, 5)).map(
                    (it) => {
                      const checked = activeSafeSet.has(it.id);
                      return (
                        <li
                          key={it.id}
                          className="group flex items-start gap-2.5 px-2 py-1.5 transition-colors hover:bg-[var(--hover)]"
                        >
                          <input
                            type="checkbox"
                            checked={checked}
                            onChange={() => toggleSafe(it.id)}
                            className="mt-0.5 h-3.5 w-3.5 shrink-0 cursor-pointer"
                          />
                          <div className="min-w-0 flex-1">
                            <div className="flex items-baseline justify-between gap-2">
                              <span className="flex min-w-0 items-center gap-1.5">
                                <span className="truncate-cell text-[12.5px] font-medium">
                                  {mode === "global_cleanup" && it.project_name
                                    ? `${it.project_name} · ${it.title}`
                                    : it.title}
                                </span>
                                {it.active_protected ? (
                                  <span
                                    className="shrink-0 px-1 py-0.5 text-[10px]"
                                    style={{
                                      backgroundColor: "var(--review-bg)",
                                      color: "var(--review-text)",
                                    }}
                                  >
                                    {t("studio.active7d")}
                                  </span>
                                ) : null}
                              </span>
                              {it.bytes != null && it.bytes > 0 ? (
                                <span
                                  className="shrink-0 text-[11.5px] font-medium tabular-nums"
                                  style={{ color: "var(--safe-text)" }}
                                >
                                  {formatBytesCapped(it.bytes, it.capped)}
                                </span>
                              ) : null}
                            </div>
                            <div
                              className="mt-0.5 flex items-start gap-1 text-[11.5px] leading-snug"
                              style={{ color: "var(--muted)" }}
                            >
                              {it.source === "llm" ? (
                                <Sparkles
                                  className="mt-0.5 h-3 w-3 shrink-0"
                                  style={{ color: "var(--accent-text)" }}
                                  aria-hidden="true"
                                />
                              ) : null}
                              <span className="line-clamp-2">{it.reason}</span>
                            </div>
                          </div>
                          <div className="mt-0.5 flex shrink-0 items-center gap-0.5 opacity-0 transition-opacity group-hover:opacity-100 group-focus-within:opacity-100">
                            {it.target_path && onAddWhitelistPath ? (
                              <button
                                type="button"
                                onClick={() =>
                                  onAddWhitelistPath(
                                    it.target_path!,
                                    it.project_name
                                      ? `${it.project_name} · ${it.title}`
                                      : it.title,
                                  )
                                }
                                title={t("studio.addWhitelist")}
                                aria-label={`${t("common.whitelist")} ${it.title}`}
                                className="flex h-6 w-6 items-center justify-center hover:bg-[var(--hover)]"
                                style={{ color: "var(--muted)" }}
                              >
                                <ShieldOff
                                  className="h-3.5 w-3.5"
                                  aria-hidden="true"
                                />
                              </button>
                            ) : null}
                            <button
                              type="button"
                              onClick={() => triggerAskForItem(it)}
                              title={t("studio.askAiItem")}
                              aria-label={`${t("common.askAi")} ${it.title}`}
                              className="flex h-6 w-6 items-center justify-center hover:bg-[var(--hover)]"
                              style={{ color: "var(--muted)" }}
                            >
                              <MessageCircleQuestion
                                className="h-3.5 w-3.5"
                                aria-hidden="true"
                              />
                            </button>
                          </div>
                        </li>
                      );
                    },
                  )}
                </ul>

                {safeItems.length > 5 ? (
                  <button
                    type="button"
                    onClick={() => setSafeExpanded((v) => !v)}
                    className="mt-1.5 w-full py-1 text-center text-[11.5px] transition-colors hover:bg-[var(--hover)]"
                    style={{ color: "var(--muted)" }}
                  >
                    {safeExpanded
                      ? t("common.collapse")
                      : t("studio.showMore", { count: safeItems.length - 5 })}
                  </button>
                ) : null}

                <button
                  type="button"
                  disabled={executing || safeSelectedItems.length === 0}
                  onClick={() => {
                    setOneTimePermanent(false);
                    const sep = isZh ? "、" : ", ";
                    const suffix =
                      safeSelectedItems.length > 3
                        ? isZh
                          ? " 等"
                          : "…"
                        : "";
                    setConfirmPending({
                      label: `${safeSelectedItems
                        .map((s) => s.title)
                        .slice(0, 3)
                        .join(sep)}${suffix}${
                        safeSelectedBytes > 0
                          ? ` (${formatBytesCapped(safeSelectedBytes, safeSelectedCapped)})`
                          : ""
                      }`,
                      items: safeSelectedItems,
                    });
                  }}
                  className="atlas-btn-primary mt-3 flex h-8 w-full items-center justify-center gap-1.5 text-[12px] font-medium"
                >
                  {executing ? (
                    <Loader2
                      className="h-3.5 w-3.5 animate-spin"
                      aria-hidden="true"
                    />
                  ) : (
                    <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                  )}
                  <span className="tabular-nums">
                    {t("studio.cleanSelected", {
                      count: safeSelectedItems.length,
                      size:
                        safeSelectedBytes > 0
                          ? ` · ${formatBytesCapped(safeSelectedBytes, safeSelectedCapped)}`
                          : "",
                    })}
                  </span>
                </button>
              </>
            )}
          </section>

          {/* SECTION 2: Manual Per-Item Review */}
          <section
            className="py-5"
            style={{ borderTop: "1px solid var(--hairline)" }}
          >
            <div className="flex items-center gap-1.5">
              <AlertTriangle
                className="h-3.5 w-3.5 shrink-0"
                style={{ color: "var(--review-text)" }}
                aria-hidden="true"
              />
              <h2 className="text-[12.5px] font-semibold">
                {t("studio.reviewTitle")}
              </h2>
              {reviewItems.length > 0 ? (
                <span
                  className="px-1.5 py-0.5 text-[10.5px] tabular-nums"
                  style={{
                    backgroundColor: "var(--review-bg)",
                    color: "var(--review-text)",
                  }}
                >
                  {reviewItems.length}
                </span>
              ) : null}
            </div>

            {reviewItems.length === 0 ? (
              <p className="mt-2 text-[12px]" style={{ color: "var(--muted)" }}>
                {t("studio.reviewEmpty")}
              </p>
            ) : (
              <>
                <ul className="mt-2.5 space-y-1">
                  {(reviewExpanded ? reviewItems : reviewItems.slice(0, 5)).map(
                    (it) => {
                      const checked = activeReviewSet.has(it.id);
                      return (
                        <li
                          key={it.id}
                          className="group flex items-start gap-2.5 px-2 py-1.5 transition-colors hover:bg-[var(--hover)]"
                        >
                          <input
                            type="checkbox"
                            checked={checked}
                            onChange={() => toggleReview(it.id)}
                            className="mt-0.5 h-3.5 w-3.5 shrink-0 cursor-pointer"
                          />
                          <div className="min-w-0 flex-1">
                            <div className="flex items-baseline justify-between gap-2">
                              <span className="truncate-cell text-[12.5px] font-medium">
                                {it.title}
                              </span>
                              {it.bytes != null && it.bytes > 0 ? (
                                <span
                                  className="shrink-0 text-[11px] tabular-nums"
                                  style={{ color: "var(--muted)" }}
                                >
                                  {formatBytesCapped(it.bytes, it.capped)}
                                </span>
                              ) : null}
                            </div>
                            <div
                              className="mt-0.5 flex items-start gap-1 text-[11.5px] leading-snug"
                              style={{ color: "var(--muted)" }}
                            >
                              {it.source === "llm" ? (
                                <Sparkles
                                  className="mt-0.5 h-3 w-3 shrink-0"
                                  style={{ color: "var(--accent-text)" }}
                                  aria-hidden="true"
                                />
                              ) : null}
                              <span className="line-clamp-2">{it.reason}</span>
                            </div>
                            {it.risk_note ? (
                              <div
                                className="mt-0.5 text-[11px]"
                                style={{ color: "var(--review-text)" }}
                              >
                                {it.risk_note}
                              </div>
                            ) : null}
                          </div>
                          <button
                            type="button"
                            onClick={() => triggerAskForItem(it)}
                            title={t("studio.askAiItem")}
                            aria-label={`${t("common.askAi")} ${it.title}`}
                            className="mt-0.5 flex h-6 w-6 shrink-0 items-center justify-center opacity-0 transition-opacity group-hover:opacity-100 group-focus-within:opacity-100 hover:bg-[var(--hover)] focus-visible:opacity-100"
                            style={{ color: "var(--muted)" }}
                          >
                            <MessageCircleQuestion
                              className="h-3.5 w-3.5"
                              aria-hidden="true"
                            />
                          </button>
                        </li>
                      );
                    },
                  )}
                </ul>

                {reviewItems.length > 5 ? (
                  <button
                    type="button"
                    onClick={() => setReviewExpanded((v) => !v)}
                    className="mt-1.5 w-full py-1 text-center text-[11.5px] transition-colors hover:bg-[var(--hover)]"
                    style={{ color: "var(--muted)" }}
                  >
                    {reviewExpanded
                      ? t("common.collapse")
                      : t("studio.showMore", {
                          count: reviewItems.length - 5,
                        })}
                  </button>
                ) : null}

                {reviewSelectedItems.length > 0 ? (
                  <button
                    type="button"
                    disabled={executing}
                    onClick={() => {
                      setOneTimePermanent(false);
                      setConfirmPending({
                        label: reviewSelectedItems
                          .map((r) => r.title)
                          .join(isZh ? "、" : ", "),
                        items: reviewSelectedItems,
                      });
                    }}
                    className="mt-3 flex h-8 w-full items-center justify-center gap-1.5 text-[12px] font-medium"
                    style={{
                      backgroundColor: "var(--review-bg)",
                      color: "var(--review-text)",
                      border: "1px solid var(--review-text)",
                    }}
                  >
                    <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                    <span className="tabular-nums">
                      {t("studio.cleanChecked", {
                        count: reviewSelectedItems.length,
                      })}
                    </span>
                  </button>
                ) : null}
              </>
            )}
          </section>

          {/* SECTION 3: GitHub Upload via gh */}
          {mode === "project" && detail ? (
            <section
              className="py-5"
              style={{ borderTop: "1px solid var(--hairline)" }}
            >
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-1.5">
                  <Github className="h-3.5 w-3.5" aria-hidden="true" />
                  <h2 className="text-[12.5px] font-semibold">
                    {t("studio.ghTitle")}
                  </h2>
                </div>
                {detail.gh_status.gh_authenticated ? (
                  <span
                    className="text-[11px]"
                    style={{ color: "var(--safe-text)" }}
                  >
                    {detail.gh_status.gh_account ?? t("studio.ghSignedIn")}
                  </span>
                ) : (
                  <span
                    className="text-[11px]"
                    style={{ color: "var(--review-text)" }}
                  >
                    {detail.gh_status.gh_installed
                      ? t("studio.ghNotSignedIn")
                      : t("studio.ghMissing")}
                  </span>
                )}
              </div>

              <p
                className="mt-1.5 truncate-cell text-[11.5px]"
                style={{ color: "var(--muted)" }}
                title={detail.gh_status.origin_url ?? ""}
              >
                {detail.gh_status.has_origin
                  ? detail.gh_status.origin_url
                  : t("studio.ghNoOrigin")}
              </p>

              {detail.gh_status.sensitive_files.length > 0 ? (
                <p
                  className="mt-1 text-[11px]"
                  style={{ color: "var(--review-text)" }}
                >
                  {t("studio.ghSensitive", {
                    files: detail.gh_status.sensitive_files.join(", "),
                  })}
                </p>
              ) : null}

              <div className="mt-3 flex items-center gap-2">
                {!detail.gh_status.has_origin ? (
                  <div
                    className="flex shrink-0 overflow-hidden text-[11.5px]"
                    style={{ border: "1px solid var(--hairline-strong)" }}
                  >
                    <button
                      type="button"
                      aria-pressed={ghVisibility === "private"}
                      onClick={() => setGhVisibility("private")}
                      className="h-7 px-2.5"
                      style={{
                        backgroundColor:
                          ghVisibility === "private"
                            ? "var(--selected)"
                            : "transparent",
                        color:
                          ghVisibility === "private"
                            ? "var(--ink)"
                            : "var(--muted)",
                        fontWeight: ghVisibility === "private" ? 500 : 400,
                      }}
                    >
                      {t("studio.ghPrivate")}
                    </button>
                    <button
                      type="button"
                      aria-pressed={ghVisibility === "public"}
                      onClick={() => setGhVisibility("public")}
                      className="h-7 px-2.5"
                      style={{
                        backgroundColor:
                          ghVisibility === "public"
                            ? "var(--selected)"
                            : "transparent",
                        color:
                          ghVisibility === "public"
                            ? "var(--ink)"
                            : "var(--muted)",
                        fontWeight: ghVisibility === "public" ? 500 : 400,
                      }}
                    >
                      {t("studio.ghPublic")}
                    </button>
                  </div>
                ) : null}

                <button
                  type="button"
                  disabled={ghUploading || !detail.gh_status.gh_authenticated}
                  onClick={() => onDirectGhUpload(ghVisibility)}
                  className="flex h-7 flex-1 items-center justify-center gap-1.5 text-[12px] font-medium transition-colors hover:bg-[var(--hover)] disabled:opacity-40"
                  style={{
                    border: "1px solid var(--hairline-strong)",
                    color: "var(--ink)",
                  }}
                >
                  {ghUploading ? (
                    <Loader2
                      className="h-3.5 w-3.5 animate-spin"
                      aria-hidden="true"
                    />
                  ) : (
                    <Github className="h-3.5 w-3.5" aria-hidden="true" />
                  )}
                  <span>
                    {detail.gh_status.has_origin
                      ? t("studio.ghPushBranch")
                      : t("studio.ghCreatePush")}
                  </span>
                </button>
              </div>
            </section>
          ) : null}

          {/* SECTION 4: Git Branches */}
          {mode === "project" && detail && branches.length > 0 ? (
            <section
              className="py-4"
              style={{ borderTop: "1px solid var(--hairline)" }}
            >
              <details className="atlas-disclosure" open>
                <summary className="text-[12.5px] font-semibold">
                  <GitBranch
                    className="h-3.5 w-3.5 shrink-0"
                    style={{ color: "var(--muted)" }}
                    aria-hidden="true"
                  />
                  <span>{t("studio.branchesTitle")}</span>
                  <span
                    className="text-[11px] font-normal tabular-nums"
                    style={{ color: "var(--muted)" }}
                  >
                    {branches.length}
                  </span>
                </summary>

                <div className="mt-2 space-y-1">
                  {detail.health.checkout_health ? (
                    <div
                      className="mb-2 text-[11.5px] tabular-nums"
                      style={{ color: "var(--muted)" }}
                    >
                      {t("studio.worktreeDirty", {
                        dirty: detail.health.checkout_health.dirty_tracked_count,
                        untracked: detail.health.checkout_health.untracked_count,
                      })}
                    </div>
                  ) : null}

                  {branches.slice(0, 12).map((br) => (
                    <div
                      key={br.refname}
                      draggable
                      onDragStart={(e) => handleDragBranch(e, br)}
                      title={t("studio.dragBranchTitle")}
                      className="group flex items-center justify-between gap-2 px-2 py-1 text-[12px] transition-colors hover:bg-[var(--hover)]"
                    >
                      <span
                        className="truncate-cell font-mono-code"
                        style={{
                          color: br.is_head ? "var(--ink)" : "var(--muted)",
                          fontWeight: br.is_head ? 600 : 400,
                        }}
                      >
                        {br.is_head ? "* " : ""}
                        {br.short_name}
                      </span>
                      <div className="flex shrink-0 items-center gap-1.5">
                        <span
                          className="px-1.5 py-0.5 text-[10.5px]"
                          style={{
                            backgroundColor: br.is_head
                              ? "var(--accent-tint)"
                              : br.reachable_from_base === "yes"
                                ? "var(--safe-bg)"
                                : "var(--surface)",
                            color: br.is_head
                              ? "var(--accent-text)"
                              : br.reachable_from_base === "yes"
                                ? "var(--safe-text)"
                                : "var(--muted)",
                          }}
                        >
                          {br.is_head
                            ? t("studio.branchHead")
                            : br.reachable_from_base === "yes"
                              ? t("studio.branchMerged")
                              : br.upstream_missing === "yes"
                                ? t("studio.branchGone")
                                : t("studio.branchUnmerged")}
                        </span>
                        <button
                          type="button"
                          onClick={() =>
                            onAskAi(
                              {
                                id: `branch:${br.refname}`,
                                kind: "branch",
                                label: isZh
                                  ? `分支 ${br.short_name}`
                                  : `Branch ${br.short_name}`,
                                promptHint: isZh
                                  ? `请告诉我分支「${br.short_name}」当时是干嘛的？现在能不能删？`
                                  : `Explain what branch "${br.short_name}" was for and whether it is safe to delete.`,
                              },
                              true,
                            )
                          }
                          title={t("common.askAi")}
                          aria-label={`${t("common.askAi")} ${br.short_name}`}
                          className="flex h-5 w-5 items-center justify-center opacity-0 transition-opacity group-hover:opacity-100 group-focus-within:opacity-100 hover:bg-[var(--hover)] focus-visible:opacity-100"
                          style={{ color: "var(--muted)" }}
                        >
                          <MessageCircleQuestion
                            className="h-3.5 w-3.5"
                            aria-hidden="true"
                          />
                        </button>
                      </div>
                    </div>
                  ))}
                </div>
              </details>
            </section>
          ) : null}

          {/* SECTION 5: Progressive-Disclosure Project Deletion */}
          {mode === "project" && activeProjectSummary ? (
            <section
              className="py-4"
              style={{ borderTop: "1px solid var(--hairline)" }}
            >
              <details className="atlas-disclosure">
                <summary
                  className="text-[12.5px] font-medium"
                  style={{ color: "var(--muted)" }}
                >
                  <span>{t("studio.deleteProjectTitle")}</span>
                </summary>
                <div className="mt-2.5 space-y-2.5 pl-5">
                  <p
                    className="text-[11.5px] leading-relaxed"
                    style={{ color: "var(--muted)" }}
                  >
                    {t("studio.deleteProjectDesc", {
                      name: activeProjectSummary.project.name,
                    })}
                  </p>
                  <button
                    type="button"
                    onClick={() => onRequestDeleteProject(activeProjectSummary)}
                    className="flex h-8 w-full items-center justify-center gap-1.5 text-[12px] font-medium transition-colors hover:bg-[var(--danger-bg)]"
                    style={{
                      border: "1px solid var(--danger-text)",
                      color: "var(--danger-text)",
                    }}
                  >
                    <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>{t("studio.deleteProjectBtn")}</span>
                  </button>
                </div>
              </details>
            </section>
          ) : null}
        </div>
      </aside>
    );
  },
);
