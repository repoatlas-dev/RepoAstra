import { forwardRef, useMemo, useRef, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  GitBranch,
  Github,
  Loader2,
  MessageCircleQuestion,
  ShieldCheck,
  ShieldOff,
  Sparkles,
  Trash2,
} from "lucide-react";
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
  mode: "global_cleanup" | "project" | "standalone_conversations" | "orphan_clones";
  selectedSummary: WorkspaceProjectSummary | null;
  detail: ProjectWorkspaceDetail | null;
  standaloneConversations: ConversationSummary[];
  orphanClones: AttachedCloneInfo[];
  globalSafeActions: ActionItem[];
  actions: ActionItem[];
  permanentDelete: boolean;
  executing: boolean;
  lastOutcomes: ActionItemOutcome[];
  onExecuteItems: (items: ActionItem[]) => void;
  onRetryItemPermanent: (item: ActionItem) => void;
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
      permanentDelete,
      executing,
      lastOutcomes,
      onExecuteItems,
      onRetryItemPermanent,
      onDirectGhUpload,
      ghUploading,
      onAskAi,
      onRequestDeleteProject,
      onAddWhitelistPath,
    },
    ref,
  ) {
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
                ? `${c.step_count} 步 · ${c.stale_days} 天前`
                : `${c.stale_days} 天前`,
            bytes: null,
            risk_note:
              c.subagent_count > 0 ? `含 ${c.subagent_count} 个子会话` : null,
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
      // Orphan clones (Q5): Stage-2 verified clean ephemeral clones promote to `safe`!
      return orphanClones.map((cl, idx) => {
        const isSafe = cl.safe_to_auto_select === true;
        return {
          id: `orphan:${idx}:${cl.project_row_id}`,
          tier: (isSafe ? "safe" : "review") as "safe" | "review",
          action_type: "clean_ephemeral_clone" as const,
          title: `${cl.name} (${cl.clone_kind})`,
          reason: isSafe
            ? "后台已验证工作区干净（0 修改 / 0 未跟踪），可一键安全清理"
            : cl.is_clean_git === false
              ? `存在 ${cl.dirty_count ?? 0} 修改 / ${cl.untracked_count ?? 0} 未跟踪文件 · ${cl.display_path}`
              : cl.display_path,
          bytes: cl.bytes ?? null,
          capped: cl.capped ?? false,
          risk_note: isSafe
            ? null
            : cl.is_clean_git === false
              ? "存在未提交改动"
              : "待验证或非 Git 目录",
          target_path: cl.display_path,
          branch_ref: null,
          branch_oid: null,
          conversation_ids: [],
          source: "rule" as const,
          default_checked: isSafe,
        };
      });
    }, [mode, actions, globalSafeActions, standaloneConversations, orphanClones]);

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
    };

    const toggleAllSafe = () => {
      setSafeTouched(true);
      if (activeSafeSet.size === safeItems.length) {
        setCheckedSafeIds(new Set());
      } else {
        setCheckedSafeIds(new Set(safeItems.map((s) => s.id)));
      }
    };

    const toggleReview = (id: string) => {
      setCheckedReviewIds((prev) => {
        const next = new Set(prev);
        if (next.has(id)) next.delete(id);
        else next.add(id);
        return next;
      });
    };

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
          promptHint: `请帮我判断「${it.title}」（${it.reason}）具体是干什么的，删了有没有影响？`,
        },
        true,
      );
    };

    const handleDragBranch = (e: React.DragEvent, br: BranchDiagnostic) => {
      const payload: DroppedContext = {
        id: `branch:${br.refname}`,
        kind: "branch",
        label: `分支 ${br.short_name}`,
        promptHint: `请告诉我分支「${br.short_name}」当时是干嘛的？合入或废弃了吗，安全删除吗？`,
      };
      e.dataTransfer.setData("application/x-atlas-ctx", JSON.stringify(payload));
      e.dataTransfer.effectAllowed = "copy";
    };

    const deleteVerb = permanentDelete ? "永久删除" : "移入回收站";

    return (
      <aside
        ref={ref}
        aria-label="Action studio and Git branches"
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
          <div data-tauri-drag-region className="flex min-w-0 items-center gap-2.5">
            <span data-tauri-drag-region className="text-[13px] font-semibold">
              处理方案
            </span>
            <span
              data-tauri-drag-region
              className="studio-hide-narrow text-[11.5px]"
              style={{ color: "var(--muted)" }}
            >
              {permanentDelete ? "永久删除" : "进回收站"}
            </span>
          </div>
          <div data-tauri-drag-region className="flex-1 self-stretch" />
          <WindowControls />
        </div>

        {/* De-Boxed Hairline-Separated Studio Sections */}
        <div className="atlas-scroll flex-1 overflow-y-auto px-4 py-4">
          {/* Inline confirmation banner */}
          {confirmPending ? (
            <div
              role="alert"
              className="mb-5 p-3.5 text-[12px]"
              style={{
                backgroundColor: "var(--danger-bg)",
                border: "1px solid var(--danger-text)",
              }}
            >
              <div
                className="font-semibold"
                style={{ color: "var(--danger-text)" }}
              >
                确认{deleteVerb}以下 {confirmPending.items.length} 项？
              </div>
              <p className="mt-1 text-[12px]" style={{ color: "var(--ink)" }}>
                {confirmPending.label}（不留额外备份）
              </p>
              <div className="mt-3 flex justify-end gap-2">
                <button
                  type="button"
                  onClick={() => setConfirmPending(null)}
                  className="h-7 px-2.5 text-[12px]"
                  style={{
                    border: "1px solid var(--hairline-strong)",
                    color: "var(--ink)",
                  }}
                >
                  取消
                </button>
                <button
                  type="button"
                  disabled={executing}
                  onClick={() => {
                    const todo = confirmPending.items;
                    const map = new Map<string, ActionItem>();
                    for (const it of todo) map.set(it.id, it);
                    attemptedItemsRef.current = map;
                    setConfirmPending(null);
                    setCheckedReviewIds(new Set());
                    onExecuteItems(todo);
                  }}
                  className="h-7 px-3 text-[12px] font-medium text-white"
                  style={{ backgroundColor: "var(--danger-solid)" }}
                >
                  确认{deleteVerb}
                </button>
              </div>
            </div>
          ) : null}

          {/* Execution Receipts (with Q6 1-click inline permanent retry on Recycle Bin quota abort) */}
          {lastOutcomes.length > 0 ? (
            <div
              className="mb-5 space-y-2 p-3 text-[12px]"
              style={{
                backgroundColor: "var(--surface)",
                border: "1px solid var(--hairline)",
              }}
            >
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
                        <strong>{o.title}</strong>：{o.message}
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
                          改用永久删除重试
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
                <h2 className="text-[12.5px] font-semibold">可信一键清理</h2>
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
                    ? "取消全选"
                    : "全选"}
                </button>
              ) : null}
            </div>

            {safeItems.length === 0 ? (
              <p
                className="mt-2 text-[12px]"
                style={{ color: "var(--muted)" }}
              >
                未发现可安全自动清理的缓存、干净副本或已合入分支。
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
                                    近7天活跃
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
                                title="加入白名单（以后永远跳过）"
                                aria-label={`将 ${it.title} 加入白名单`}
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
                              title="问 AI 这是什么"
                              aria-label={`问 AI ${it.title}`}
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
                      ? "收起"
                      : `展开全部（+${safeItems.length - 5}）`}
                  </button>
                ) : null}

                <button
                  type="button"
                  disabled={executing || safeSelectedItems.length === 0}
                  onClick={() =>
                    setConfirmPending({
                      label: `${safeSelectedItems.map((s) => s.title).slice(0, 3).join("、")}${safeSelectedItems.length > 3 ? " 等" : ""}${safeSelectedBytes > 0 ? `（约 ${formatBytesCapped(safeSelectedBytes, safeSelectedCapped)}）` : ""}`,
                      items: safeSelectedItems,
                    })
                  }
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
                    清理已选（{safeSelectedItems.length} 项
                    {safeSelectedBytes > 0
                      ? ` · ${formatBytesCapped(safeSelectedBytes, safeSelectedCapped)}`
                      : ""}
                    ）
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
              <h2 className="text-[12.5px] font-semibold">需逐项勾选</h2>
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
              <p
                className="mt-2 text-[12px]"
                style={{ color: "var(--muted)" }}
              >
                无待人工确认项。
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
                            title="问 AI 这是什么"
                            aria-label={`问 AI ${it.title}`}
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
                      ? "收起"
                      : `展开全部（+${reviewItems.length - 5}）`}
                  </button>
                ) : null}

                {reviewSelectedItems.length > 0 ? (
                  <button
                    type="button"
                    disabled={executing}
                    onClick={() =>
                      setConfirmPending({
                        label: reviewSelectedItems
                          .map((r) => r.title)
                          .join("、"),
                        items: reviewSelectedItems,
                      })
                    }
                    className="mt-3 flex h-8 w-full items-center justify-center gap-1.5 text-[12px] font-medium"
                    style={{
                      backgroundColor: "var(--review-bg)",
                      color: "var(--review-text)",
                      border: "1px solid var(--review-text)",
                    }}
                  >
                    <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                    <span className="tabular-nums">
                      清理已勾选（{reviewSelectedItems.length} 项）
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
                  <h2 className="text-[12.5px] font-semibold">GitHub</h2>
                </div>
                {detail.gh_status.gh_authenticated ? (
                  <span
                    className="text-[11px]"
                    style={{ color: "var(--safe-text)" }}
                  >
                    {detail.gh_status.gh_account ?? "gh 已登录"}
                  </span>
                ) : (
                  <span
                    className="text-[11px]"
                    style={{ color: "var(--review-text)" }}
                  >
                    {detail.gh_status.gh_installed ? "gh 未登录" : "未安装 gh"}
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
                  : "未绑定远端仓库"}
              </p>

              {detail.gh_status.sensitive_files.length > 0 ? (
                <p
                  className="mt-1 text-[11px]"
                  style={{ color: "var(--review-text)" }}
                >
                  敏感文件：{detail.gh_status.sensitive_files.join(", ")}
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
                      私有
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
                      公开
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
                    {detail.gh_status.has_origin ? "推送当前分支" : "建仓并推送"}
                  </span>
                </button>
              </div>
            </section>
          ) : null}

          {/* SECTION 4: Native <details> Accordion for Git Branches (no headings inside summary!) */}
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
                  <span>Git 分支</span>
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
                      工作区 {detail.health.checkout_health.dirty_tracked_count}{" "}
                      修改 / {detail.health.checkout_health.untracked_count} 未跟踪
                    </div>
                  ) : null}

                  {branches.slice(0, 12).map((br) => (
                    <div
                      key={br.refname}
                      draggable
                      onDragStart={(e) => handleDragBranch(e, br)}
                      title="拖入中栏可向 AI 询问此分支"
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
                            ? "HEAD"
                            : br.reachable_from_base === "yes"
                              ? "已合入"
                              : br.upstream_missing === "yes"
                                ? "远端已删"
                                : "未合入"}
                        </span>
                        <button
                          type="button"
                          onClick={() =>
                            onAskAi(
                              {
                                id: `branch:${br.refname}`,
                                kind: "branch",
                                label: `分支 ${br.short_name}`,
                                promptHint: `请告诉我分支「${br.short_name}」当时是干嘛的？现在能不能删？`,
                              },
                              true,
                            )
                          }
                          title="问 AI 此分支用途"
                          aria-label={`问 AI 分支 ${br.short_name}`}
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

          {/* SECTION 5: Progressive-Disclosure Project Deletion (native <details>, closed by default) */}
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
                  <span>删除项目</span>
                </summary>
                <div className="mt-2.5 space-y-2.5 pl-5">
                  <p
                    className="text-[11.5px] leading-relaxed"
                    style={{ color: "var(--muted)" }}
                  >
                    将「{activeProjectSummary.project.name}」
                    {permanentDelete ? "永久删除" : "移入 Windows 回收站"}
                    ，可选一并清理附属副本与关联对话。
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
                    <span>删除此项目…</span>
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
