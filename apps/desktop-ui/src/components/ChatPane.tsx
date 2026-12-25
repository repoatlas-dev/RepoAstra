import { useEffect, useId, useRef, useState } from "react";
import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";
import {
  Check,
  Code2,
  Copy,
  ExternalLink,
  FolderOpen,
  GitBranch,
  Github,
  Loader2,
  Send,
  Sparkles,
  Square,
  Terminal,
  X,
} from "lucide-react";
import type {
  AiTagProposal,
  DroppedContext,
  GhUploadResult,
  LlmSettings,
  OpenTarget,
  ProjectWorkspaceDetail,
  WorkspaceProjectSummary,
} from "../types/atlas";
import { formatBytesCapped } from "../utils/format";

export interface UiChatTurn {
  id: string;
  role: "user" | "assistant";
  content: string;
  streaming?: boolean;
  tagsAppliedCount?: number;
  ghUploading?: boolean;
  ghResult?: GhUploadResult | null;
  error?: string | null;
}

interface ChatPaneProps {
  mode: "global_cleanup" | "project" | "standalone_conversations" | "orphan_clones";
  allProjects: WorkspaceProjectSummary[];
  globalReclaimableBytes: number;
  globalReclaimableCapped: boolean;
  selectedSummary: WorkspaceProjectSummary | null;
  detail: ProjectWorkspaceDetail | null;
  detailLoading: boolean;
  standaloneCount: number;
  orphanCount: number;
  deepClean: boolean;
  onToggleDeepClean: () => void;
  turns: UiChatTurn[];
  chatBusy: boolean;
  pendingDrops: DroppedContext[];
  onAddDrop: (ctx: DroppedContext) => void;
  onRemoveDrop: (id: string) => void;
  onSendMessage: (text: string) => void;
  onStopChat: () => void;
  onOpenTarget: (target: OpenTarget) => void;
  onSelectProject: (projectId: string) => void;
  settings: LlmSettings | null;
  onOpenSettings: () => void;
}

/** Hide machine-readable ```atlas-tags``` and ```atlas-gh-upload``` blocks from rendered prose */
function stripActionFences(raw: string): string {
  return raw
    .replace(/```atlas-tags[\s\S]*?(?:```|$)/g, "")
    .replace(/```atlas-gh-upload[\s\S]*?(?:```|$)/g, "")
    .trim();
}

/** Strip raw HTML banners, image badges, and markdown symbols from README preview */
function cleanReadmeSnippet(raw: string): string {
  return raw
    .replace(/<!--[\s\S]*?-->/g, " ")
    .replace(/<[^>]+>/g, " ")
    .replace(/!\[[^\]]*\]\([^)]*\)/g, " ")
    .replace(/\[([^\]]+)\]\([^)]*\)/g, "$1")
    .replace(/https?:\/\/\S+/g, " ")
    .replace(/[#>*`_~|]/g, " ")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, 220);
}

export function ChatPane({
  mode,
  allProjects,
  globalReclaimableBytes,
  globalReclaimableCapped,
  selectedSummary,
  detail,
  detailLoading,
  standaloneCount,
  orphanCount,
  deepClean,
  onToggleDeepClean,
  turns,
  chatBusy,
  pendingDrops,
  onAddDrop,
  onRemoveDrop,
  onSendMessage,
  onStopChat,
  onOpenTarget,
  onSelectProject,
  settings,
  onOpenSettings,
}: ChatPaneProps) {
  const inputId = useId();
  const [input, setInput] = useState("");
  const [dragOver, setDragOver] = useState(false);
  const [copied, setCopied] = useState(false);
  const [showLoadSpinner, setShowLoadSpinner] = useState(false);
  const scrollerRef = useRef<HTMLDivElement>(null);
  const formRef = useRef<HTMLFormElement>(null);
  const textareaRef = useRef<HTMLTextAreaElement>(null);

  useEffect(() => {
    const el = scrollerRef.current;
    if (el) {
      el.scrollTop = el.scrollHeight;
    }
  }, [turns, chatBusy]);

  // 200ms anti-flash delay before showing inspection spinner
  useEffect(() => {
    if (!detailLoading || detail) {
      setShowLoadSpinner(false);
      return;
    }
    const t = window.setTimeout(() => setShowLoadSpinner(true), 200);
    return () => window.clearTimeout(t);
  }, [detailLoading, detail]);

  const proj = detail?.summary.project ?? selectedSummary?.project ?? null;

  const handleCopyPath = async () => {
    const path = proj?.display_path;
    if (!path) return;
    try {
      await navigator.clipboard.writeText(path);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1400);
    } catch {
      /* ignore */
    }
  };

  const handleFormSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (chatBusy) return;
    const trimmed = input.trim();
    if (!trimmed && pendingDrops.length === 0) return;
    const dropPrefix =
      pendingDrops.length > 0
        ? pendingDrops.map((d) => d.promptHint).join("\n") +
          (trimmed ? `\n\n补充问题：${trimmed}` : "")
        : trimmed;
    setInput("");
    onSendMessage(dropPrefix);
  };

  const handleDragOver = (e: React.DragEvent) => {
    if (e.dataTransfer.types.includes("application/x-atlas-ctx")) {
      e.preventDefault();
      e.dataTransfer.dropEffect = "copy";
      setDragOver(true);
    }
  };

  const handleDrop = (e: React.DragEvent) => {
    e.preventDefault();
    setDragOver(false);
    const raw = e.dataTransfer.getData("application/x-atlas-ctx");
    if (!raw) return;
    try {
      const ctx = JSON.parse(raw) as DroppedContext;
      onAddDrop(ctx);
      textareaRef.current?.focus();
    } catch {
      /* ignore */
    }
  };

  const totalSafeBytes = (detail?.actions ?? [])
    .filter((a) => a.tier === "safe")
    .reduce((acc, a) => acc + (a.bytes ?? 0), 0);
  const totalSafeCapped = (detail?.actions ?? []).some(
    (a) => a.tier === "safe" && a.capped,
  );

  const topSpaceProjects = [...allProjects]
    .filter((p) => (p.reclaimable_bytes ?? 0) > 0)
    .sort((a, b) => (b.reclaimable_bytes ?? 0) - (a.reclaimable_bytes ?? 0))
    .slice(0, 5);

  const branchCount = detail?.health.repo_health?.branches.length ?? 0;
  const convCount =
    detail?.summary.top_conversation_count ??
    selectedSummary?.top_conversation_count ??
    0;

  const readmeText = detail?.readme_excerpt
    ? cleanReadmeSnippet(detail.readme_excerpt)
    : "";

  const modelLabel =
    settings?.provider === "codex_cli"
      ? "Codex CLI"
      : settings?.model || "未配置模型";

  const quickPrompts =
    mode === "global_cleanup"
      ? [
          {
            label: "分析最占空间的 5 个项目",
            prompt:
              "请结合全局扫描体积与距今活跃天数，分析最占空间的几个项目分别主要是缓存还是副本占的，给出清理优先级。",
          },
          {
            label: "哪些老项目可整项删掉",
            prompt:
              "请按久未活跃 + 占用空间大两个维度，列出最值得考虑整项删除或归档的老项目清单及判断依据。",
          },
          {
            label: "盘点全部临时副本",
            prompt:
              "请盘点当前各项目附属副本与孤立临时副本的分布情况，哪些能直接一键清理？",
          },
        ]
      : mode === "standalone_conversations"
      ? [
          {
            label: "梳理可清理对话",
            prompt:
              "请用 compact 思路对这些无归属独立对话做粗略分组和总结，把一次性查询、重复测试和过时对话打标到右栏让我逐条勾选清理。",
          },
          {
            label: "筛选极短试探对话",
            prompt:
              "先挑出所有步数很少或重复试探性的旧对话，按条打标到右栏等待清理。",
          },
        ]
      : mode === "orphan_clones"
        ? [
            {
              label: "分析孤立临时副本",
              prompt:
                "帮我看看这些找不到父项目的孤立临时目录分别是什么，哪些可以直接清理？",
            },
          ]
        : [
            {
              label: "总结项目",
              prompt:
                "请用 3~5 句话粗略总结这个项目是干嘛的、做到哪一步了，并结合缓存/分支/临时副本给右栏清理项打标。",
            },
            {
              label: "排查旧对话",
              prompt:
                "开启深度清理视角：请对这个项目下的历史对话做类似 compact 的摘要，结合最后使用时间和当前主线进度，把已被 cover 或基线已废弃的对话打标到右栏待清理列表。",
            },
            {
              label: "解释分支",
              prompt:
                "请结合分支名、合入状态和最近提交，简要说明每个非主分支大概是干嘛的，哪些已经可以清理。",
            },
            {
              label: "用 gh 上传",
              prompt:
                "请检查这个项目的敏感文件和远端状态，如果没问题就直接帮我通过 gh 创建私有仓库并推送到 GitHub。",
            },
          ];

  return (
    <section
      aria-label="AI conversation workspace"
      className="atlas-pane relative flex min-w-0 flex-1 flex-col overflow-hidden"
      style={{ backgroundColor: "var(--surface)" }}
      onDragOver={handleDragOver}
      onDragLeave={() => setDragOver(false)}
      onDrop={handleDrop}
    >
      {/* Drag-and-drop overlay */}
      {dragOver ? (
        <div
          className="pointer-events-none absolute inset-3 z-30 flex items-center justify-center border border-dashed"
          style={{
            borderColor: "var(--accent)",
            backgroundColor: "var(--accent-tint)",
          }}
        >
          <div className="flex items-center gap-2 text-[13px] font-medium">
            <Sparkles
              className="h-4 w-4"
              style={{ color: "var(--accent-text)" }}
              aria-hidden="true"
            />
            <span>松手加入上下文</span>
          </div>
        </div>
      ) : null}

      {/* 48px Draggable Context Header */}
      <header
        data-tauri-drag-region
        className="flex h-12 shrink-0 items-center justify-between gap-3 px-5 select-none"
        style={{ borderBottom: "1px solid var(--hairline)" }}
      >
        <div className="flex min-w-0 items-center gap-2.5">
          {mode === "project" && proj ? (
            <>
              <h1
                data-tauri-drag-region
                className="truncate-cell text-[15px] font-semibold tracking-tight"
              >
                {proj.name}
              </h1>
              <button
                type="button"
                onClick={handleCopyPath}
                title={proj.display_path}
                className="pane-hide-narrow inline-flex max-w-[280px] items-center gap-1.5 px-1.5 py-0.5 text-[11.5px] transition-colors hover:bg-[var(--hover)]"
                style={{ color: "var(--muted)" }}
              >
                <span className="truncate-cell font-mono-code">
                  {proj.display_path}
                </span>
                {copied ? (
                  <Check
                    className="h-3 w-3 shrink-0"
                    style={{ color: "var(--safe-text)" }}
                    aria-hidden="true"
                  />
                ) : (
                  <Copy
                    className="h-3 w-3 shrink-0 opacity-60"
                    aria-hidden="true"
                  />
                )}
              </button>
            </>
          ) : mode === "global_cleanup" ? (
            <h1
              data-tauri-drag-region
              className="truncate-cell text-[15px] font-semibold tracking-tight"
            >
              全局可清理
              {globalReclaimableBytes > 0 ? (
                <span
                  className="ml-2 text-[12.5px] font-medium tabular-nums"
                  style={{ color: "var(--safe-text)" }}
                >
                  {formatBytesCapped(
                    globalReclaimableBytes,
                    globalReclaimableCapped,
                  )}
                </span>
              ) : null}
            </h1>
          ) : mode === "standalone_conversations" ? (
            <h1
              data-tauri-drag-region
              className="truncate-cell text-[15px] font-semibold tracking-tight"
            >
              无归属对话
              {standaloneCount > 0 ? (
                <span
                  className="ml-2 text-[12.5px] font-normal tabular-nums"
                  style={{ color: "var(--muted)" }}
                >
                  {standaloneCount}
                </span>
              ) : null}
            </h1>
          ) : mode === "orphan_clones" ? (
            <h1
              data-tauri-drag-region
              className="truncate-cell text-[15px] font-semibold tracking-tight"
            >
              孤立临时副本
              {orphanCount > 0 ? (
                <span
                  className="ml-2 text-[12.5px] font-normal tabular-nums"
                  style={{ color: "var(--muted)" }}
                >
                  {orphanCount}
                </span>
              ) : null}
            </h1>
          ) : (
            <h1
              data-tauri-drag-region
              className="text-[15px] font-semibold tracking-tight"
            >
              RepoAstra
            </h1>
          )}
        </div>

        <div data-tauri-drag-region className="flex-1 self-stretch" />

        <div className="flex shrink-0 items-center gap-1">
          {mode === "project" && proj ? (
            <div className="mr-1 flex items-center gap-0.5">
              <button
                type="button"
                onClick={() => onOpenTarget("explorer")}
                title="在文件资源管理器中打开"
                aria-label="打开文件夹"
                className="flex h-7 w-7 items-center justify-center transition-colors hover:bg-[var(--hover)]"
                style={{ color: "var(--muted)" }}
              >
                <FolderOpen className="h-3.5 w-3.5" aria-hidden="true" />
              </button>
              <button
                type="button"
                onClick={() => onOpenTarget("terminal")}
                title="打开终端"
                aria-label="打开终端"
                className="flex h-7 w-7 items-center justify-center transition-colors hover:bg-[var(--hover)]"
                style={{ color: "var(--muted)" }}
              >
                <Terminal className="h-3.5 w-3.5" aria-hidden="true" />
              </button>
              <button
                type="button"
                onClick={() => onOpenTarget("editor")}
                title="用 VS Code 打开"
                aria-label="用 VS Code 打开"
                className="flex h-7 w-7 items-center justify-center transition-colors hover:bg-[var(--hover)]"
                style={{ color: "var(--muted)" }}
              >
                <Code2 className="h-3.5 w-3.5" aria-hidden="true" />
              </button>
            </div>
          ) : null}

          <button
            type="button"
            onClick={onToggleDeepClean}
            aria-pressed={deepClean}
            title="开启后由 AI 按 compact 思路排查已被覆盖或过时的历史对话"
            className="flex h-7 items-center gap-1.5 px-2.5 text-[12px] font-medium transition-colors hover:bg-[var(--hover)]"
            style={{
              backgroundColor: deepClean ? "var(--accent-tint)" : "var(--bg)",
              color: deepClean ? "var(--accent-text)" : "var(--muted)",
            }}
          >
            <Sparkles className="h-3 w-3" aria-hidden="true" />
            <span>深度清理</span>
          </button>
        </div>
      </header>

      {/* Scrollable Reading & Conversation Column */}
      <div
        ref={scrollerRef}
        className="atlas-scroll flex-1 overflow-y-auto px-6 py-6"
      >
        <div className="mx-auto max-w-[680px] space-y-6">
          {/* Global Space-Hogs Top Strip (Q7) */}
          {mode === "global_cleanup" ? (
            <div
              className="space-y-3 pb-5"
              style={{ borderBottom: "1px solid var(--hairline)" }}
            >
              <div className="flex flex-wrap items-center justify-between gap-2 text-[12px]">
                <span style={{ color: "var(--muted)" }}>
                  全机 {allProjects.length} 个项目 · {orphanCount} 个孤立副本
                </span>
                {globalReclaimableBytes > 0 ? (
                  <span
                    className="font-medium tabular-nums"
                    style={{ color: "var(--safe-text)" }}
                  >
                    跨项目可安全释放{" "}
                    {formatBytesCapped(
                      globalReclaimableBytes,
                      globalReclaimableCapped,
                    )}
                  </span>
                ) : null}
              </div>

              {topSpaceProjects.length > 0 ? (
                <div className="space-y-1">
                  {topSpaceProjects.map((p) => (
                    <button
                      key={p.project.id}
                      type="button"
                      onClick={() => onSelectProject(p.project.id)}
                      className="flex h-8 w-full items-center justify-between gap-3 px-2 text-left text-[12.5px] transition-colors hover:bg-[var(--hover)]"
                    >
                      <span className="truncate-cell font-medium">
                        {p.project.name}
                      </span>
                      <span className="flex shrink-0 items-center gap-3 text-[11.5px] tabular-nums">
                        {p.attached_clone_count > 0 ? (
                          <span style={{ color: "var(--muted)" }}>
                            +{p.attached_clone_count} 副本
                          </span>
                        ) : null}
                        <span
                          className="font-medium"
                          style={{ color: "var(--safe-text)" }}
                        >
                          {formatBytesCapped(
                            p.reclaimable_bytes,
                            p.reclaimable_capped,
                          )}
                        </span>
                      </span>
                    </button>
                  ))}
                </div>
              ) : (
                <p className="text-[12px]" style={{ color: "var(--muted)" }}>
                  正在后台统计各项目缓存体积，扫完一项会自动更新。
                </p>
              )}
            </div>
          ) : null}

          {/* De-Boxed Grounding Summary Strip (no heavy nested border box) */}
          {mode === "project" && showLoadSpinner ? (
            <div
              className="flex items-center gap-2 py-2 text-[12.5px]"
              style={{ color: "var(--muted)" }}
            >
              <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
              <span>正在读取分支与缓存…</span>
            </div>
          ) : mode === "project" && detail ? (
            <div
              className="space-y-2.5 pb-5"
              style={{ borderBottom: "1px solid var(--hairline)" }}
            >
              <div className="flex flex-wrap items-center justify-between gap-2 text-[12px]">
                <div className="flex flex-wrap items-center gap-1.5">
                  {detail.summary.project.sources.map((s) => (
                    <span
                      key={s}
                      className="px-1.5 py-0.5 text-[11px] font-medium"
                      style={{
                        backgroundColor: "var(--bg)",
                        color: "var(--muted)",
                      }}
                    >
                      {s}
                    </span>
                  ))}
                  {detail.manifests.slice(0, 4).map((m) => (
                    <span
                      key={m}
                      className="font-mono-code px-1.5 py-0.5 text-[11px]"
                      style={{
                        backgroundColor: "var(--bg)",
                        color: "var(--muted)",
                      }}
                    >
                      {m}
                    </span>
                  ))}
                </div>

                <div
                  className="flex items-center gap-3 text-[12px] tabular-nums"
                  style={{ color: "var(--muted)" }}
                >
                  {branchCount > 0 ? (
                    <span className="inline-flex items-center gap-1">
                      <GitBranch className="h-3 w-3" aria-hidden="true" />
                      {branchCount} 分支
                    </span>
                  ) : null}
                  {convCount > 0 ? <span>{convCount} 对话</span> : null}
                  {totalSafeBytes > 0 ? (
                    <span
                      className="font-medium"
                      style={{ color: "var(--safe-text)" }}
                    >
                      可清理 {formatBytesCapped(totalSafeBytes, totalSafeCapped)}
                    </span>
                  ) : null}
                </div>
              </div>

              {readmeText ? (
                <p
                  className="line-clamp-2 text-[12.5px] leading-relaxed"
                  style={{ color: "var(--muted)" }}
                >
                  {readmeText}
                </p>
              ) : null}
            </div>
          ) : null}

          {/* Clean Direct Action Chips when thread is empty (no filler caption) */}
          {turns.length === 0 ? (
            <div className="flex flex-wrap gap-2">
              {quickPrompts.map((qp) => (
                <button
                  key={qp.label}
                  type="button"
                  disabled={chatBusy}
                  onClick={() => onSendMessage(qp.prompt)}
                  className="h-8 px-3 text-[12.5px] font-medium transition-colors hover:bg-[var(--hover)] disabled:opacity-45"
                  style={{
                    backgroundColor: "var(--bg)",
                    color: "var(--ink)",
                  }}
                >
                  {qp.label}
                </button>
              ))}
            </div>
          ) : null}

          {/* Conversation Messages */}
          {turns.map((t) =>
            t.role === "user" ? (
              <div key={t.id} className="flex justify-end">
                <div
                  className="max-w-[82%] px-4 py-2.5 text-[13px] whitespace-pre-wrap"
                  style={{
                    backgroundColor: "var(--bg)",
                    borderInlineEnd: "2px solid var(--accent)",
                    color: "var(--ink)",
                  }}
                >
                  {t.content}
                </div>
              </div>
            ) : (
              <div key={t.id} className="space-y-3">
                {t.error ? (
                  <div
                    role="alert"
                    className="px-3.5 py-2.5 text-[12.5px]"
                    style={{
                      backgroundColor: "var(--danger-bg)",
                      color: "var(--danger-text)",
                    }}
                  >
                    {t.error}
                  </div>
                ) : (
                  <div className="atlas-md">
                    <ReactMarkdown remarkPlugins={[remarkGfm]}>
                      {stripActionFences(t.content) ||
                        (t.streaming ? "思考中…" : "")}
                    </ReactMarkdown>
                  </div>
                )}

                {t.tagsAppliedCount && t.tagsAppliedCount > 0 ? (
                  <div
                    className="inline-flex items-center gap-1.5 px-2.5 py-1 text-[11.5px] font-medium"
                    style={{
                      backgroundColor: "var(--safe-bg)",
                      color: "var(--safe-text)",
                    }}
                  >
                    <Sparkles className="h-3 w-3" aria-hidden="true" />
                    <span>已打标 {t.tagsAppliedCount} 项到右栏处理方案</span>
                  </div>
                ) : null}

                {t.ghUploading ? (
                  <div
                    className="flex items-center gap-2 px-3 py-2 text-[12px]"
                    style={{
                      backgroundColor: "var(--bg)",
                      border: "1px solid var(--hairline)",
                    }}
                  >
                    <Loader2
                      className="h-3.5 w-3.5 animate-spin"
                      aria-hidden="true"
                    />
                    <span>正在通过 gh 推送到 GitHub…</span>
                  </div>
                ) : null}

                {t.ghResult ? (
                  <div
                    className="flex items-center justify-between gap-3 px-3.5 py-2.5 text-[12px]"
                    style={{
                      backgroundColor: t.ghResult.ok
                        ? "var(--safe-bg)"
                        : "var(--danger-bg)",
                      color: t.ghResult.ok
                        ? "var(--safe-text)"
                        : "var(--danger-text)",
                    }}
                  >
                    <div className="flex min-w-0 items-center gap-2">
                      <Github className="h-4 w-4 shrink-0" aria-hidden="true" />
                      <span className="break-words font-medium">
                        {t.ghResult.message}
                      </span>
                    </div>
                    {t.ghResult.repo_url ? (
                      <a
                        href={t.ghResult.repo_url}
                        target="_blank"
                        rel="noreferrer"
                        className="inline-flex shrink-0 items-center gap-1 underline"
                      >
                        打开仓库
                        <ExternalLink className="h-3 w-3" aria-hidden="true" />
                      </a>
                    ) : null}
                  </div>
                ) : null}
              </div>
            ),
          )}
        </div>
      </div>

      {/* Sharp 0px Borderless Auto-Growing IME-Safe Composer */}
      <div className="shrink-0 px-6 pt-1 pb-4">
        <form
          ref={formRef}
          onSubmit={handleFormSubmit}
          className="atlas-composer-box mx-auto max-w-[680px] p-2.5"
        >
          {pendingDrops.length > 0 ? (
            <div className="mb-2 flex flex-wrap gap-1.5 px-1">
              {pendingDrops.map((d) => (
                <span
                  key={d.id}
                  className="inline-flex items-center gap-1 ] px-2 py-0.5 text-[11.5px] font-medium"
                  style={{
                    backgroundColor: "var(--accent-tint)",
                    color: "var(--accent-text)",
                  }}
                >
                  <span className="max-w-[180px] truncate-cell">{d.label}</span>
                  <button
                    type="button"
                    onClick={() => onRemoveDrop(d.id)}
                    aria-label={`移除 ${d.label}`}
                    className="hover:opacity-75"
                  >
                    <X className="h-3 w-3" aria-hidden="true" />
                  </button>
                </span>
              ))}
            </div>
          ) : null}

          <label htmlFor={inputId} className="sr-only">
            向 AI 提问或发出指令
          </label>
          <textarea
            id={inputId}
            ref={textareaRef}
            value={input}
            onChange={(e) => setInput(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter" && !e.shiftKey) {
                e.preventDefault();
                if (e.nativeEvent.isComposing || e.keyCode === 229) return;
                if (!chatBusy) formRef.current?.requestSubmit();
              }
            }}
            placeholder={
              mode === "global_cleanup"
                ? "跨项目提问：最占空间又久未动的老项目有哪些？哪些可直接清理…"
                : mode === "standalone_conversations"
                  ? "梳理独立对话并打标到右栏…"
                  : "询问项目/分支用途、排查旧对话，或用 gh 上传到 GitHub…"
            }
            className="atlas-composer-input bg-transparent px-2 py-1 text-[13px] outline-none"
            style={{ color: "var(--ink)" }}
          />

          <div className="mt-1 flex items-center justify-between gap-2 px-1">
            <button
              type="button"
              onClick={onOpenSettings}
              className="] px-2 py-1 text-[11.5px] transition-colors hover:bg-[var(--hover)]"
              style={{ color: "var(--muted)" }}
            >
              {modelLabel}
            </button>

            {chatBusy ? (
              <button
                type="button"
                onClick={onStopChat}
                className="flex h-7 items-center gap-1.5 ] px-2.5 text-[12px] font-medium"
                style={{
                  backgroundColor: "var(--danger-bg)",
                  color: "var(--danger-text)",
                }}
              >
                <Square className="h-3 w-3 fill-current" aria-hidden="true" />
                <span>停止</span>
              </button>
            ) : (
              <button
                type="submit"
                disabled={!input.trim() && pendingDrops.length === 0}
                className="atlas-btn-primary flex h-7 items-center gap-1.5 ] px-3 text-[12px] font-medium"
              >
                <Send className="h-3 w-3" aria-hidden="true" />
                <span>发送</span>
              </button>
            )}
          </div>
        </form>
      </div>
    </section>
  );
}

export type { AiTagProposal };
