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
import { useI18n } from "../i18n";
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
  ghProposal?: {
    visibility: "private" | "public";
    repo_name: string | null;
    warning?: string | null;
  } | null;
  ghUploading?: boolean;
  ghResult?: GhUploadResult | null;
  error?: string | null;
}

interface ChatPaneProps {
  mode:
    | "global_cleanup"
    | "project"
    | "standalone_conversations"
    | "orphan_clones";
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
  onConfirmGhProposal?: (
    turnId: string,
    visibility: "private" | "public",
    repoName: string | null,
  ) => void;
  onDismissGhProposal?: (turnId: string) => void;
  settings: LlmSettings | null;
  onOpenSettings: () => void;
}

function safeGitHubHttpsUrl(raw: string | null | undefined): string | null {
  if (!raw) return null;
  try {
    const parsed = new URL(raw.trim());
    if (parsed.protocol !== "https:") return null;
    if (parsed.username || parsed.password) return null;
    const host = parsed.hostname.toLowerCase();
    if (host !== "github.com" && host !== "www.github.com") return null;
    if (!parsed.pathname || parsed.pathname === "/") return null;
    return `${parsed.origin}${parsed.pathname}`;
  } catch {
    return null;
  }
}

function stripActionFences(raw: string): string {
  return raw
    .replace(/```atlas-tags[\s\S]*?(?:```|$)/g, "")
    .replace(/```atlas-gh-upload[\s\S]*?(?:```|$)/g, "")
    .trim();
}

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
  onConfirmGhProposal,
  onDismissGhProposal,
  settings,
  onOpenSettings,
}: ChatPaneProps) {
  const { isZh, t } = useI18n();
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

  useEffect(() => {
    if (!detailLoading || detail) {
      setShowLoadSpinner(false);
      return;
    }
    const timer = window.setTimeout(() => setShowLoadSpinner(true), 200);
    return () => window.clearTimeout(timer);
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
    const followUpPrefix = isZh ? "\n\n补充问题：" : "\n\nFollow-up: ";
    const dropPrefix =
      pendingDrops.length > 0
        ? pendingDrops.map((d) => d.promptHint).join("\n") +
          (trimmed ? `${followUpPrefix}${trimmed}` : "")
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
      : settings?.model || t("chat.modelUnconfigured");

  const quickPrompts =
    mode === "global_cleanup"
      ? [
          {
            label: t("chat.prompt.globalTop5.label"),
            prompt: t("chat.prompt.globalTop5.text"),
          },
          {
            label: t("chat.prompt.globalStale.label"),
            prompt: t("chat.prompt.globalStale.text"),
          },
          {
            label: t("chat.prompt.globalClones.label"),
            prompt: t("chat.prompt.globalClones.text"),
          },
        ]
      : mode === "standalone_conversations"
        ? [
            {
              label: t("chat.prompt.standaloneClean.label"),
              prompt: t("chat.prompt.standaloneClean.text"),
            },
            {
              label: t("chat.prompt.standaloneShort.label"),
              prompt: t("chat.prompt.standaloneShort.text"),
            },
          ]
        : mode === "orphan_clones"
          ? [
              {
                label: t("chat.prompt.orphanAudit.label"),
                prompt: t("chat.prompt.orphanAudit.text"),
              },
            ]
          : [
              {
                label: t("chat.prompt.projSummary.label"),
                prompt: t("chat.prompt.projSummary.text"),
              },
              {
                label: t("chat.prompt.projChats.label"),
                prompt: t("chat.prompt.projChats.text"),
              },
              {
                label: t("chat.prompt.projBranches.label"),
                prompt: t("chat.prompt.projBranches.text"),
              },
              {
                label: t("chat.prompt.projGh.label"),
                prompt: t("chat.prompt.projGh.text"),
              },
            ];

  return (
    <section
      aria-label={t("chat.aria")}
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
            <span>{t("chat.dropOverlay")}</span>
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
              {t("chat.globalTitle")}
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
              {t("chat.standaloneTitle")}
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
              {t("chat.orphanTitle")}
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
                title={t("chat.openExplorer")}
                aria-label={t("chat.openExplorer")}
                className="flex h-7 w-7 items-center justify-center transition-colors hover:bg-[var(--hover)]"
                style={{ color: "var(--muted)" }}
              >
                <FolderOpen className="h-3.5 w-3.5" aria-hidden="true" />
              </button>
              <button
                type="button"
                onClick={() => onOpenTarget("terminal")}
                title={t("chat.openTerminal")}
                aria-label={t("chat.openTerminal")}
                className="flex h-7 w-7 items-center justify-center transition-colors hover:bg-[var(--hover)]"
                style={{ color: "var(--muted)" }}
              >
                <Terminal className="h-3.5 w-3.5" aria-hidden="true" />
              </button>
              <button
                type="button"
                onClick={() => onOpenTarget("editor")}
                title={t("chat.openEditor")}
                aria-label={t("chat.openEditor")}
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
            title={t("chat.deepCleanTitle")}
            className="flex h-7 items-center gap-1.5 px-2.5 text-[12px] font-medium transition-colors hover:bg-[var(--hover)]"
            style={{
              backgroundColor: deepClean ? "var(--accent-tint)" : "var(--bg)",
              color: deepClean ? "var(--accent-text)" : "var(--muted)",
            }}
          >
            <Sparkles className="h-3 w-3" aria-hidden="true" />
            <span>{t("chat.deepCleanBtn")}</span>
          </button>
        </div>
      </header>

      {/* Scrollable Reading & Conversation Column */}
      <div
        ref={scrollerRef}
        className="atlas-scroll flex-1 overflow-y-auto px-6 py-6"
      >
        <div className="mx-auto max-w-[680px] space-y-6">
          {/* Global Space-Hogs Top Strip */}
          {mode === "global_cleanup" ? (
            <div
              className="space-y-3 pb-5"
              style={{ borderBottom: "1px solid var(--hairline)" }}
            >
              <div className="flex flex-wrap items-center justify-between gap-2 text-[12px]">
                <span style={{ color: "var(--muted)" }}>
                  {t("chat.globalMeta", {
                    projects: allProjects.length,
                    orphans: orphanCount,
                  })}
                </span>
                {globalReclaimableBytes > 0 ? (
                  <span
                    className="font-medium tabular-nums"
                    style={{ color: "var(--safe-text)" }}
                  >
                    {t("chat.globalReclaimable", {
                      size: formatBytesCapped(
                        globalReclaimableBytes,
                        globalReclaimableCapped,
                      ),
                    })}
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
                            {t("chat.clonesShort", {
                              count: p.attached_clone_count,
                            })}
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
                  {t("chat.globalWarmup")}
                </p>
              )}
            </div>
          ) : null}

          {/* De-Boxed Grounding Summary Strip */}
          {mode === "project" && showLoadSpinner ? (
            <div
              className="flex items-center gap-2 py-2 text-[12.5px]"
              style={{ color: "var(--muted)" }}
            >
              <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
              <span>{t("chat.loadingDetail")}</span>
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
                      {t("chat.branchesCount", { count: branchCount })}
                    </span>
                  ) : null}
                  {convCount > 0 ? (
                    <span>{t("chat.convsCount", { count: convCount })}</span>
                  ) : null}
                  {totalSafeBytes > 0 ? (
                    <span
                      className="font-medium"
                      style={{ color: "var(--safe-text)" }}
                    >
                      {t("chat.reclaimableInline", {
                        size: formatBytesCapped(
                          totalSafeBytes,
                          totalSafeCapped,
                        ),
                      })}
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

          {/* Clean Direct Action Chips */}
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
          {turns.map((turn) =>
            turn.role === "user" ? (
              <div key={turn.id} className="flex justify-end">
                <div
                  className="max-w-[82%] px-4 py-2.5 text-[13px] whitespace-pre-wrap"
                  style={{
                    backgroundColor: "var(--bg)",
                    borderInlineEnd: "2px solid var(--accent)",
                    color: "var(--ink)",
                  }}
                >
                  {turn.content}
                </div>
              </div>
            ) : (
              <div key={turn.id} className="space-y-3">
                {turn.error ? (
                  <div
                    role="alert"
                    className="px-3.5 py-2.5 text-[12.5px]"
                    style={{
                      backgroundColor: "var(--danger-bg)",
                      color: "var(--danger-text)",
                    }}
                  >
                    {turn.error}
                  </div>
                ) : (
                  <div className="atlas-md">
                    <ReactMarkdown remarkPlugins={[remarkGfm]}>
                      {stripActionFences(turn.content) ||
                        (turn.streaming ? t("chat.thinking") : "")}
                    </ReactMarkdown>
                  </div>
                )}

                {turn.tagsAppliedCount && turn.tagsAppliedCount > 0 ? (
                  <div
                    className="inline-flex items-center gap-1.5 px-2.5 py-1 text-[11.5px] font-medium"
                    style={{
                      backgroundColor: "var(--safe-bg)",
                      color: "var(--safe-text)",
                    }}
                  >
                    <Sparkles className="h-3 w-3" aria-hidden="true" />
                    <span>
                      {t("chat.tagsApplied", { count: turn.tagsAppliedCount })}
                    </span>
                  </div>
                ) : null}

                {turn.ghProposal && !turn.ghResult && !turn.ghUploading ? (
                  <div
                    role="alert"
                    className="flex flex-wrap items-center justify-between gap-2 px-3.5 py-2.5 text-[12px]"
                    style={{
                      backgroundColor: "var(--review-bg)",
                      border: "1px solid var(--review-text)",
                    }}
                  >
                    <div className="flex min-w-0 items-center gap-2">
                      <Github
                        className="h-4 w-4 shrink-0"
                        style={{ color: "var(--review-text)" }}
                        aria-hidden="true"
                      />
                      <div className="min-w-0">
                        <span className="font-medium">
                          {detail?.gh_status.has_origin
                            ? isZh
                              ? `AI 提议推送到现有远端（${detail.gh_status.origin_url || "origin"}）— 需你手动确认`
                              : `AI proposed push to existing origin (${detail.gh_status.origin_url || "origin"}) — manual confirmation required`
                            : isZh
                              ? `AI 提议新建 GitHub 仓库并推送（${turn.ghProposal.visibility === "public" ? "公开" : "私有"}${turn.ghProposal.repo_name ? ` · ${turn.ghProposal.repo_name}` : ""}）— 需你手动确认`
                              : `AI proposed creating a GitHub repo & push (${turn.ghProposal.visibility}${turn.ghProposal.repo_name ? ` · ${turn.ghProposal.repo_name}` : ""}) — manual confirmation required`}
                        </span>
                        {turn.ghProposal.warning ? (
                          <div
                            className="mt-0.5 text-[11px]"
                            style={{ color: "var(--danger-text)" }}
                          >
                            {turn.ghProposal.warning}
                          </div>
                        ) : null}
                      </div>
                    </div>
                    <div className="flex shrink-0 items-center gap-1.5">
                      {onDismissGhProposal ? (
                        <button
                          type="button"
                          onClick={() => onDismissGhProposal(turn.id)}
                          className="h-7 px-2.5 text-[11.5px] hover:bg-[var(--hover)]"
                          style={{
                            border: "1px solid var(--hairline-strong)",
                            color: "var(--ink)",
                          }}
                        >
                          {t("common.cancel")}
                        </button>
                      ) : null}
                      {onConfirmGhProposal ? (
                        <button
                          type="button"
                          onClick={() =>
                            onConfirmGhProposal(
                              turn.id,
                              turn.ghProposal!.visibility,
                              turn.ghProposal!.repo_name,
                            )
                          }
                          className="atlas-btn-primary h-7 px-3 text-[11.5px] font-medium"
                        >
                          {t("common.confirm")}
                        </button>
                      ) : null}
                    </div>
                  </div>
                ) : null}

                {turn.ghUploading ? (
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
                    <span>{t("chat.ghUploading")}</span>
                  </div>
                ) : null}

                {turn.ghResult ? (
                  <div
                    className="flex items-center justify-between gap-3 px-3.5 py-2.5 text-[12px]"
                    style={{
                      backgroundColor: turn.ghResult.ok
                        ? "var(--safe-bg)"
                        : "var(--danger-bg)",
                      color: turn.ghResult.ok
                        ? "var(--safe-text)"
                        : "var(--danger-text)",
                    }}
                  >
                    <div className="flex min-w-0 items-center gap-2">
                      <Github className="h-4 w-4 shrink-0" aria-hidden="true" />
                      <span className="break-words font-medium">
                        {turn.ghResult.message}
                      </span>
                    </div>
                    {(() => {
                      const safeUrl = safeGitHubHttpsUrl(turn.ghResult.repo_url);
                      return safeUrl ? (
                        <a
                          href={safeUrl}
                          target="_blank"
                          rel="noreferrer"
                          className="inline-flex shrink-0 items-center gap-1 underline"
                        >
                          {t("chat.ghOpenRepo")}
                          <ExternalLink className="h-3 w-3" aria-hidden="true" />
                        </a>
                      ) : null;
                    })()}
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
                  className="inline-flex items-center gap-1 px-2 py-0.5 text-[11.5px] font-medium"
                  style={{
                    backgroundColor: "var(--accent-tint)",
                    color: "var(--accent-text)",
                  }}
                >
                  <span className="max-w-[180px] truncate-cell">
                    {d.label}
                  </span>
                  <button
                    type="button"
                    onClick={() => onRemoveDrop(d.id)}
                    aria-label={t("chat.removeContext", { label: d.label })}
                    className="hover:opacity-75"
                  >
                    <X className="h-3 w-3" aria-hidden="true" />
                  </button>
                </span>
              ))}
            </div>
          ) : null}

          <label htmlFor={inputId} className="sr-only">
            {t("chat.inputLabel")}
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
                ? t("chat.placeholderGlobal")
                : mode === "standalone_conversations"
                  ? t("chat.placeholderStandalone")
                  : t("chat.placeholderProject")
            }
            className="atlas-composer-input bg-transparent px-2 py-1 text-[13px] outline-none"
            style={{ color: "var(--ink)" }}
          />

          <div className="mt-1 flex items-center justify-between gap-2 px-1">
            <button
              type="button"
              onClick={onOpenSettings}
              className="px-2 py-1 text-[11.5px] transition-colors hover:bg-[var(--hover)]"
              style={{ color: "var(--muted)" }}
            >
              {modelLabel}
            </button>

            {chatBusy ? (
              <button
                type="button"
                onClick={onStopChat}
                className="flex h-7 items-center gap-1.5 px-2.5 text-[12px] font-medium"
                style={{
                  backgroundColor: "var(--danger-bg)",
                  color: "var(--danger-text)",
                }}
              >
                <Square className="h-3 w-3 fill-current" aria-hidden="true" />
                <span>{t("chat.stop")}</span>
              </button>
            ) : (
              <button
                type="submit"
                disabled={!input.trim() && pendingDrops.length === 0}
                className="atlas-btn-primary flex h-7 items-center gap-1.5 px-3 text-[12px] font-medium"
              >
                <Send className="h-3 w-3" aria-hidden="true" />
                <span>{t("chat.send")}</span>
              </button>
            )}
          </div>
        </form>
      </div>
    </section>
  );
}

export type { AiTagProposal };
