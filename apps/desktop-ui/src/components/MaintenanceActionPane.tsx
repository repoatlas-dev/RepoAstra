import { forwardRef, useEffect, useRef, useState } from "react";
import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";
import {
  AlertTriangle,
  CheckCircle2,
  Loader2,
  MessageCircleQuestion,
  Send,
  ShieldCheck,
  Square,
  Trash2,
} from "lucide-react";
import type {
  DeepCleanItem,
  DeepCleanOutcome,
} from "../types/atlas";
import { formatBytesCapped } from "../utils/format";
import type { UiChatTurn } from "./ChatPane";
import { WindowControls } from "./WindowControls";

interface MaintenanceActionPaneProps {
  width: number;
  selectedItems: DeepCleanItem[];
  permanentDelete: boolean;
  executing: boolean;
  outcomes: DeepCleanOutcome[];
  onExecute: (items: DeepCleanItem[], forcePermanent: boolean) => void;
  onUnselectItem: (id: string) => void;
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
    permanentDelete,
    executing,
    outcomes,
    onExecute,
    onUnselectItem,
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
  const [confirmPending, setConfirmPending] = useState(false);
  const [question, setQuestion] = useState("");
  const advisorScrollRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    setConfirmPending(false);
  }, [selectedItems.length]);

  useEffect(() => {
    const el = advisorScrollRef.current;
    if (el) el.scrollTop = el.scrollHeight;
  }, [advisorTurns, advisorBusy]);

  const totalBytes = selectedItems.reduce((acc, it) => acc + it.bytes, 0);
  const hasCapped = selectedItems.some((it) => it.capped);
  const hasReviewOrIrreversible =
    permanentDelete ||
    selectedItems.some(
      (it) => it.tier === "review" || it.action_kind === "empty_recycle_bin",
    );

  const handlePrimaryClick = () => {
    if (selectedItems.length === 0 || executing) return;
    if (hasReviewOrIrreversible && !confirmPending) {
      setConfirmPending(true);
      return;
    }
    setConfirmPending(false);
    onExecute(selectedItems, false);
  };

  const handleAskSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (advisorBusy) return;
    const trimmed = question.trim();
    if (!trimmed) return;
    setQuestion("");
    onSendAdvisorQuestion(trimmed);
  };

  const itemById = new Map(selectedItems.map((it) => [it.id, it]));

  return (
    <aside
      ref={ref}
      aria-label="清理队列与 AI 参谋"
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
            清理队列
          </span>
          {selectedItems.length > 0 ? (
            <span
              data-tauri-drag-region
              className="text-[11.5px] tabular-nums"
              style={{ color: "var(--safe-text)" }}
            >
              {selectedItems.length} 项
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
              预计释放空间
            </span>
            <span
              className="text-[18px] font-semibold tabular-nums tracking-tight"
              style={{
                color:
                  totalBytes > 0 ? "var(--safe-text)" : "var(--muted)",
              }}
            >
              {formatBytesCapped(totalBytes, hasCapped)}
            </span>
          </div>
          <div className="flex items-center gap-1.5 text-[11.5px]" style={{ color: "var(--muted)" }}>
            <ShieldCheck className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            <span>
              {permanentDelete
                ? "当前设置：直接永久删除（不经过回收站）"
                : "默认移入 Windows 回收站，受保护配置自动跳过"}
            </span>
          </div>
        </div>

        {/* Execution Outcomes (with 1-click Retry Permanent Delete fallback) */}
        {outcomes.length > 0 ? (
          <div className="space-y-1.5">
            <div
              className="text-[11px] font-medium"
              style={{ color: "var(--muted)" }}
            >
              本次执行回执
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
                        改用永久删除重试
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
          <div
            className="py-6 text-[12px]"
            style={{ color: "var(--muted)" }}
          >
            在中间列表勾选需要清理的缓存、残留或安装包；不确定某一项用途时，点行内问号直接让 AI 帮你判断。
          </div>
        ) : (
          <div className="space-y-1">
            <div
              className="text-[11px] font-medium"
              style={{ color: "var(--muted)" }}
            >
              已选项目（{selectedItems.length}）
            </div>
            <ul className="divide-y" style={{ borderColor: "var(--hairline)" }}>
              {selectedItems.map((it) => (
                <li
                  key={it.id}
                  className="group flex items-center justify-between gap-2 py-1.5 text-[12px]"
                  style={{ borderColor: "var(--hairline)" }}
                >
                  <span className="truncate-cell flex-1" title={it.path || it.title}>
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
                    aria-label={`从队列移除 ${it.title}`}
                    title="取消勾选"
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

      {/* Collapsible Embedded AI Advisor Drawer (Q2: Ask AI if unfamiliar cache/item is safe) */}
      <div
        className="flex shrink-0 flex-col"
        style={{
          borderTop: "1px solid var(--hairline)",
          backgroundColor: "var(--surface)",
        }}
      >
        <button
          type="button"
          aria-expanded={advisorOpen}
          onClick={onToggleAdvisor}
          className="flex h-9 w-full items-center justify-between px-4 text-[12px] font-medium transition-colors hover:bg-[var(--hover)]"
          style={{ color: "var(--ink)" }}
        >
          <span className="flex min-w-0 items-center gap-1.5">
            <MessageCircleQuestion
              className="h-3.5 w-3.5 shrink-0"
              style={{ color: "var(--accent-text)" }}
              aria-hidden="true"
            />
            <span className="truncate-cell">
              {advisorLabel ? `AI 参谋 · ${advisorLabel}` : "问 AI 这项能不能删"}
            </span>
          </span>
          <span className="text-[11px]" style={{ color: "var(--muted)" }}>
            {advisorOpen ? "收起" : "展开"}
          </span>
        </button>

        {advisorOpen ? (
          <div
            className="flex flex-col"
            style={{
              borderTop: "1px solid var(--hairline)",
              maxHeight: "260px",
            }}
          >
            <div
              ref={advisorScrollRef}
              className="atlas-scroll flex-1 space-y-2.5 overflow-y-auto px-4 py-2.5 text-[12px]"
            >
              {advisorTurns.length === 0 ? (
                <div style={{ color: "var(--muted)" }}>
                  点击列表项上的「?」按钮，或直接在下方输入问题，让 AI 结合路径帮你判断能不能删。
                </div>
              ) : (
                advisorTurns.map((t) => (
                  <div
                    key={t.id}
                    className={t.role === "user" ? "pl-4 text-right" : ""}
                  >
                    {t.role === "user" ? (
                      <div
                        className="inline-block px-2.5 py-1.5 text-left text-[12px]"
                        style={{
                          backgroundColor: "var(--selected)",
                          color: "var(--ink)",
                        }}
                      >
                        {t.content}
                      </div>
                    ) : t.error ? (
                      <div
                        className="px-2.5 py-1.5 text-[11.5px]"
                        style={{
                          backgroundColor: "var(--danger-bg)",
                          color: "var(--danger-text)",
                        }}
                      >
                        {t.error}
                      </div>
                    ) : (
                      <div className="atlas-md text-[12px]">
                        {t.content ? (
                          <ReactMarkdown remarkPlugins={[remarkGfm]}>
                            {t.content}
                          </ReactMarkdown>
                        ) : t.streaming ? (
                          <span style={{ color: "var(--muted)" }}>正在分析…</span>
                        ) : null}
                      </div>
                    )}
                  </div>
                ))
              )}
            </div>

            <form
              onSubmit={handleAskSubmit}
              className="flex items-center gap-1.5 px-3 py-2"
              style={{ borderTop: "1px solid var(--hairline)" }}
            >
              <input
                type="text"
                value={question}
                onChange={(e) => setQuestion(e.target.value)}
                onKeyDown={(e) => {
                  if (
                    e.key === "Enter" &&
                    !e.nativeEvent.isComposing &&
                    e.keyCode !== 229
                  ) {
                    handleAskSubmit(e);
                  }
                }}
                placeholder="追问 AI 这项删了有什么影响…"
                className="h-7 flex-1 px-2 text-[12px]"
                style={{
                  backgroundColor: "var(--bg)",
                  border: "1px solid var(--hairline)",
                  color: "var(--ink)",
                }}
              />
              {advisorBusy ? (
                <button
                  type="button"
                  onClick={onStopAdvisor}
                  aria-label="停止生成"
                  className="flex h-7 w-7 shrink-0 items-center justify-center hover:bg-[var(--hover)]"
                  style={{ color: "var(--danger-text)" }}
                >
                  <Square className="h-3 w-3 fill-current" aria-hidden="true" />
                </button>
              ) : (
                <button
                  type="submit"
                  disabled={!question.trim()}
                  aria-label="发送给 AI 参谋"
                  className="atlas-btn-primary flex h-7 w-7 shrink-0 items-center justify-center"
                >
                  <Send className="h-3 w-3" aria-hidden="true" />
                </button>
              )}
            </form>
          </div>
        ) : null}
      </div>

      {/* Primary Action Footer */}
      <footer
        className="shrink-0 space-y-2 px-4 py-3"
        style={{ borderTop: "1px solid var(--hairline)" }}
      >
        {confirmPending ? (
          <div className="space-y-2">
            <div
              className="px-2.5 py-2 text-[11.5px]"
              style={{
                backgroundColor: "var(--review-bg)",
                color: "var(--review-text)",
              }}
            >
              本次包含需确认项或永久删除操作，确认继续清理这 {selectedItems.length} 项（
              {formatBytesCapped(totalBytes, hasCapped)}）？
            </div>
            <div className="flex gap-2">
              <button
                type="button"
                onClick={() => setConfirmPending(false)}
                className="h-8 flex-1 text-[12px] hover:bg-[var(--hover)]"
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
                onClick={handlePrimaryClick}
                className="atlas-btn-primary h-8 flex-1 text-[12px] font-medium"
              >
                {executing ? "清理中…" : "确认清理"}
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
                <span>正在清理…</span>
              </>
            ) : selectedItems.length === 0 ? (
              <span>请先勾选要清理的项目</span>
            ) : (
              <span>
                清理已选（{selectedItems.length} 项 ·{" "}
                {formatBytesCapped(totalBytes, hasCapped)}）
              </span>
            )}
          </button>
        )}
      </footer>
    </aside>
  );
});
