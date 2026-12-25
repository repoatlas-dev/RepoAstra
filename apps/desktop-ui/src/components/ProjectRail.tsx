import { forwardRef, useId, useMemo, useState } from "react";
import {
  Activity,
  ChevronDown,
  ChevronRight,
  Folder,
  FolderOpen,
  HardDrive,
  MessageSquare,
  Moon,
  Package,
  RefreshCw,
  Search,
  Settings,
  ShieldCheck,
  SlidersHorizontal,
  Sparkles,
  Sun,
  Trash2,
  X,
} from "lucide-react";
import type {
  AttachedCloneInfo,
  ConversationSummary,
  DroppedContext,
  WorkspaceProjectSummary,
} from "../types/atlas";
import { formatBytesCapped, formatObservedTime } from "../utils/format";

export type RailSelection =
  | { kind: "global_cleanup" }
  | { kind: "project"; projectId: string }
  | { kind: "standalone_conversations" }
  | { kind: "orphan_clones" }
  | { kind: "deep_clean" }
  | { kind: "analyze" }
  | { kind: "apps" }
  | { kind: "optimize" }
  | { kind: "status" };

type ProjectSortMode = "recent" | "size";

interface ProjectRailProps {
  width: number;
  projects: WorkspaceProjectSummary[];
  standaloneConversations: ConversationSummary[];
  orphanClones: AttachedCloneInfo[];
  globalReclaimableBytes: number;
  globalReclaimableCapped: boolean;
  deepCleanSafeBytes: number;
  selection: RailSelection | null;
  isScanning: boolean;
  warmupActive: boolean;
  renderedScheme: "light" | "dark";
  onSelect: (sel: RailSelection) => void;
  onScan: () => void;
  onOpenSettings: () => void;
  onToggleTheme: () => void;
  onRequestDeleteProject: (project: WorkspaceProjectSummary) => void;
  onQuickAskItem: (ctx: DroppedContext, autoSend?: boolean) => void;
}

export const ProjectRail = forwardRef<HTMLElement, ProjectRailProps>(
  function ProjectRail(
    {
      width,
      projects,
      standaloneConversations,
      orphanClones,
      globalReclaimableBytes,
      globalReclaimableCapped,
      deepCleanSafeBytes,
      selection,
      isScanning,
      warmupActive,
      renderedScheme,
      onSelect,
      onScan,
      onOpenSettings,
      onToggleTheme,
      onRequestDeleteProject,
      onQuickAskItem,
    },
    ref,
  ) {
    const searchId = useId();
    const [query, setQuery] = useState("");
    const [sortMode, setSortMode] = useState<ProjectSortMode>(() => {
      try {
        return localStorage.getItem("atlas.sortMode") === "size"
          ? "size"
          : "recent";
      } catch {
        return "recent";
      }
    });
    const [projectsExpanded, setProjectsExpanded] = useState<boolean>(() => {
      try {
        return localStorage.getItem("atlas.rail.projectsOpen") !== "false";
      } catch {
        return true;
      }
    });
    const [standaloneExpanded, setStandaloneExpanded] = useState<boolean>(() => {
      try {
        return localStorage.getItem("atlas.rail.standaloneOpen") === "true";
      } catch {
        return false;
      }
    });
    const [expandedProjects, setExpandedProjects] = useState<Set<string>>(
      () => new Set(),
    );

    const toggleProjectsSection = () => {
      setProjectsExpanded((prev) => {
        const next = !prev;
        try {
          localStorage.setItem("atlas.rail.projectsOpen", String(next));
        } catch {
          /* ignore */
        }
        return next;
      });
    };

    const toggleStandaloneSection = () => {
      setStandaloneExpanded((prev) => {
        const next = !prev;
        try {
          localStorage.setItem("atlas.rail.standaloneOpen", String(next));
        } catch {
          /* ignore */
        }
        return next;
      });
    };

    const switchSortMode = (next: ProjectSortMode) => {
      setSortMode(next);
      try {
        localStorage.setItem("atlas.sortMode", next);
      } catch {
        /* ignore */
      }
    };

    const filteredProjects = useMemo(() => {
      const q = query.trim().toLowerCase();
      const base = q
        ? projects.filter((p) => {
            const hay =
              `${p.project.name} ${p.project.display_path}`.toLowerCase();
            return hay.includes(q);
          })
        : projects;
      if (sortMode === "size") {
        return [...base].sort((a, b) => {
          const diff =
            (b.reclaimable_bytes ?? 0) - (a.reclaimable_bytes ?? 0);
          if (diff !== 0) return diff;
          return a.project.name.localeCompare(b.project.name);
        });
      }
      return base;
    }, [projects, query, sortMode]);

    const toggleExpand = (id: string, e: React.MouseEvent) => {
      e.stopPropagation();
      setExpandedProjects((prev) => {
        const next = new Set(prev);
        if (next.has(id)) next.delete(id);
        else next.add(id);
        return next;
      });
    };

    const handleDragProject = (
      e: React.DragEvent,
      p: WorkspaceProjectSummary,
    ) => {
      const payload: DroppedContext = {
        id: `project:${p.project.id}`,
        kind: "project",
        label: p.project.name,
        promptHint: `请简要总结项目「${p.project.name}」是干嘛的，以及有哪些可以清理的残留或旧分支。`,
      };
      e.dataTransfer.setData("application/x-atlas-ctx", JSON.stringify(payload));
      e.dataTransfer.effectAllowed = "copy";
    };

    const handleDragConversation = (
      e: React.DragEvent,
      c: ConversationSummary,
    ) => {
      const payload: DroppedContext = {
        id: `conv:${c.source}:${c.id}`,
        kind: "conversation",
        label: c.title,
        promptHint: `请看下对话「${c.title}」（${c.source}，${c.stale_days}天前，ID=${c.id}）的内容是否已被覆盖或过时，能不能清理？`,
      };
      e.dataTransfer.setData("application/x-atlas-ctx", JSON.stringify(payload));
      e.dataTransfer.effectAllowed = "copy";
    };

    const isGlobalSelected = selection?.kind === "global_cleanup";
    const isStandaloneSelected =
      selection?.kind === "standalone_conversations";
    const isOrphansSelected = selection?.kind === "orphan_clones";
    const isDeepCleanSelected = selection?.kind === "deep_clean";
    const isAnalyzeSelected = selection?.kind === "analyze";
    const isAppsSelected = selection?.kind === "apps";
    const isOptimizeSelected = selection?.kind === "optimize";
    const isStatusSelected = selection?.kind === "status";
    const effectiveProjectsOpen = projectsExpanded || query.trim().length > 0;

    return (
      <aside
        ref={ref}
        aria-label="Projects navigation"
        style={{
          width: `${width}px`,
          backgroundColor: "var(--bg)",
        }}
        className="atlas-pane flex shrink-0 flex-col overflow-hidden"
      >
        {/* Top 48px Draggable Brand Bar + Whisper 1px Scan/Warmup Hairline */}
        <div
          data-tauri-drag-region
          className="scan-line-host flex h-12 shrink-0 items-center justify-between gap-2 px-3 select-none"
          data-scanning={isScanning || warmupActive ? "true" : "false"}
          style={{ borderBottom: "1px solid var(--hairline)" }}
        >
          <div
            data-tauri-drag-region
            className="flex min-w-0 items-center gap-2"
          >
            <span
              data-tauri-drag-region
              className="flex h-5 w-5 shrink-0 items-center justify-center"
              style={{
                backgroundColor: "var(--cta-bg)",
                color: "var(--cta-ink)",
              }}
              aria-hidden="true"
            >
              <svg viewBox="0 0 16 16" className="h-3 w-3" fill="none">
                <circle cx="8" cy="3.5" r="1.9" fill="currentColor" />
                <circle cx="4.2" cy="12" r="1.6" fill="currentColor" />
                <circle cx="11.8" cy="12" r="1.6" fill="currentColor" />
                <path
                  d="M8 5.4V8.4M8 8.4L5 10.6M8 8.4L11 10.6"
                  stroke="currentColor"
                  strokeWidth="1.5"
                  strokeLinecap="round"
                />
              </svg>
            </span>
            <span
              data-tauri-drag-region
              className="text-[13.5px] font-semibold tracking-tight"
            >
              RepoAstra
            </span>
          </div>

          <div data-tauri-drag-region className="flex-1 self-stretch" />

          <button
            type="button"
            onClick={onScan}
            disabled={isScanning}
            title="重新扫描本地项目与对话"
            aria-label="重新扫描"
            className="flex h-7 w-7 shrink-0 items-center justify-center transition-colors hover:bg-[var(--hover)] disabled:opacity-45"
            style={{ color: "var(--muted)" }}
          >
            <RefreshCw
              className={`h-3.5 w-3.5 ${isScanning ? "animate-spin" : ""}`}
              aria-hidden="true"
            />
          </button>
        </div>

        {/* Borderless Flat Filter Field */}
        <div className="px-3 pt-3 pb-2">
          <label htmlFor={searchId} className="sr-only">
            筛选项目
          </label>
          <div className="relative flex items-center">
            <Search
              className="pointer-events-none absolute left-2.5 h-3.5 w-3.5"
              style={{ color: "var(--muted)" }}
              aria-hidden="true"
            />
            <input
              id={searchId}
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="筛选项目"
              className="h-8 w-full pr-7 pl-8 text-[12.5px]"
              style={{
                backgroundColor: "var(--surface)",
                borderBottom: "1px solid var(--hairline)",
                color: "var(--ink)",
              }}
            />
            {query ? (
              <button
                type="button"
                onClick={() => setQuery("")}
                aria-label="清空筛选"
                className="absolute right-1.5 flex h-5 w-5 items-center justify-center hover:bg-[var(--hover)]"
                style={{ color: "var(--muted)" }}
              >
                <X className="h-3 w-3" aria-hidden="true" />
              </button>
            ) : null}
          </div>
        </div>

        {/* Scrollable Projects + Conversations Rail */}
        <div className="atlas-scroll flex-1 overflow-y-auto px-2 pb-3">
          {/* Pinned Global Cleanup Overview Entry (Q2 / Q7) */}
          <div className="pt-1 pb-2">
            <button
              type="button"
              data-global-nav="true"
              data-active={isGlobalSelected ? "true" : "false"}
              onClick={() => onSelect({ kind: "global_cleanup" })}
              className="rail-item flex h-8 w-full items-center justify-between gap-2 px-2 text-left text-[12.5px] transition-colors hover:bg-[var(--hover)]"
              style={{
                color: isGlobalSelected ? "var(--ink)" : "var(--ink)",
              }}
            >
              <span className="flex min-w-0 items-center gap-2">
                <ShieldCheck
                  className="h-3.5 w-3.5 shrink-0"
                  style={{
                    color:
                      globalReclaimableBytes > 0
                        ? "var(--safe-text)"
                        : "var(--muted)",
                  }}
                  aria-hidden="true"
                />
                <span className="truncate-cell font-medium">全局可清理</span>
              </span>
              {globalReclaimableBytes > 0 ? (
                <span
                  className="shrink-0 text-[11px] font-medium tabular-nums"
                  style={{ color: "var(--safe-text)" }}
                >
                  {formatBytesCapped(
                    globalReclaimableBytes,
                    globalReclaimableCapped,
                  )}
                </span>
              ) : null}
            </button>
          </div>

          <div
            className="flex items-center justify-between px-1 pt-3 pb-1.5 select-none"
            style={{ borderTop: "1px solid var(--hairline)" }}
          >
            <button
              type="button"
              aria-expanded={effectiveProjectsOpen}
              onClick={toggleProjectsSection}
              className="flex items-center gap-1 px-1 py-0.5 transition-colors hover:bg-[var(--hover)]"
              style={{ color: "var(--muted)" }}
            >
              <ChevronDown
                className={`h-3 w-3 shrink-0 transition-transform ${
                  effectiveProjectsOpen ? "" : "-rotate-90"
                }`}
                aria-hidden="true"
              />
              <span className="text-[11px] font-medium">项目</span>
              {filteredProjects.length > 0 ? (
                <span className="text-[11px] tabular-nums">
                  {filteredProjects.length}
                </span>
              ) : null}
            </button>

            {/* Sort toggle: Recent Activity vs Reclaimable Bytes (Q2) */}
            {effectiveProjectsOpen ? (
              <div
                className="flex items-center p-0.5 text-[10.5px]"
                style={{ backgroundColor: "var(--surface)" }}
                role="group"
                aria-label="项目排序"
              >
                <button
                  type="button"
                  aria-pressed={sortMode === "recent"}
                  onClick={() => switchSortMode("recent")}
                  className="px-1.5 py-0.5 transition-colors"
                  style={{
                    backgroundColor:
                      sortMode === "recent" ? "var(--selected)" : "transparent",
                    color: sortMode === "recent" ? "var(--ink)" : "var(--muted)",
                    fontWeight: sortMode === "recent" ? 500 : 400,
                  }}
                >
                  活跃
                </button>
                <button
                  type="button"
                  aria-pressed={sortMode === "size"}
                  onClick={() => switchSortMode("size")}
                  className="px-1.5 py-0.5 transition-colors"
                  style={{
                    backgroundColor:
                      sortMode === "size" ? "var(--selected)" : "transparent",
                    color: sortMode === "size" ? "var(--ink)" : "var(--muted)",
                    fontWeight: sortMode === "size" ? 500 : 400,
                  }}
                >
                  体积
                </button>
              </div>
            ) : null}
          </div>

          {!effectiveProjectsOpen ? null : filteredProjects.length === 0 ? (
            <div className="px-2 py-4 text-[12px]" style={{ color: "var(--muted)" }}>
              {query ? (
                <div className="space-y-2">
                  <div>没有匹配的项目</div>
                  <button
                    type="button"
                    onClick={() => setQuery("")}
                    className="text-[12px] underline"
                    style={{ color: "var(--accent-text)" }}
                  >
                    清空筛选
                  </button>
                </div>
              ) : (
                <div className="space-y-2">
                  <div>未发现本地项目</div>
                  <button
                    type="button"
                    onClick={onScan}
                    className="text-[12px] underline"
                    style={{ color: "var(--accent-text)" }}
                  >
                    重新扫描
                  </button>
                </div>
              )}
            </div>
          ) : (
            <ul className="space-y-0.5">
              {filteredProjects.map((item) => {
                const pid = item.project.id;
                const active =
                  selection?.kind === "project" && selection.projectId === pid;
                const expanded = expandedProjects.has(pid);
                const hasConvs = item.top_conversations.length > 0;

                return (
                  <li key={pid}>
                    <div
                      role="button"
                      tabIndex={0}
                      data-project-name={item.project.name}
                      data-active={active ? "true" : "false"}
                      draggable
                      onDragStart={(e) => handleDragProject(e, item)}
                      onClick={() => {
                        if (window.getSelection()?.toString().trim()) return;
                        onSelect({ kind: "project", projectId: pid });
                      }}
                      onKeyDown={(e) => {
                        if (e.key === "Enter" || e.key === " ") {
                          e.preventDefault();
                          onSelect({ kind: "project", projectId: pid });
                        }
                      }}
                      title={item.project.display_path}
                      className="rail-item group flex h-8 cursor-pointer items-center gap-1.5 pr-1.5 pl-1 text-[12.5px] transition-colors hover:bg-[var(--hover)]"
                      style={{
                        color: active ? "var(--ink)" : "var(--muted)",
                      }}
                    >
                      <button
                        type="button"
                        onClick={(e) => toggleExpand(pid, e)}
                        aria-label={expanded ? "折叠对话" : "展开对话"}
                        className={`flex h-5 w-5 shrink-0 items-center justify-center hover:bg-[var(--hover)] ${
                          hasConvs ? "opacity-75" : "invisible"
                        }`}
                      >
                        {expanded ? (
                          <ChevronDown className="h-3 w-3" aria-hidden="true" />
                        ) : (
                          <ChevronRight className="h-3 w-3" aria-hidden="true" />
                        )}
                      </button>

                      {active ? (
                        <FolderOpen
                          className="h-3.5 w-3.5 shrink-0"
                          style={{ color: "var(--accent-text)" }}
                          aria-hidden="true"
                        />
                      ) : (
                        <Folder
                          className="h-3.5 w-3.5 shrink-0 opacity-75"
                          aria-hidden="true"
                        />
                      )}

                      <span
                        className="truncate-cell flex-1"
                        style={{ color: "var(--ink)" }}
                      >
                        {item.project.name}
                      </span>

                      {/* Right slot: hover/focus reveals whisper delete button; resting shows reclaimable bytes (Q2) -> clones -> convs */}
                      <div className="relative flex shrink-0 items-center">
                        {item.reclaimable_bytes != null &&
                        item.reclaimable_bytes > 0 ? (
                          <span
                            className="pr-1 text-[11px] font-medium tabular-nums transition-opacity group-hover:opacity-0 group-focus-within:opacity-0"
                            style={{ color: "var(--safe-text)" }}
                            title={`可安全清理 ${formatBytesCapped(item.reclaimable_bytes, item.reclaimable_capped)}`}
                          >
                            {formatBytesCapped(
                              item.reclaimable_bytes,
                              item.reclaimable_capped,
                            )}
                          </span>
                        ) : item.attached_clone_count > 0 ? (
                          <span
                            className="px-1 text-[10.5px] tabular-nums transition-opacity group-hover:opacity-0 group-focus-within:opacity-0"
                            style={{
                              backgroundColor: "var(--review-bg)",
                              color: "var(--review-text)",
                            }}
                            title={`${item.attached_clone_count} 个附属临时副本`}
                          >
                            +{item.attached_clone_count}
                          </span>
                        ) : item.top_conversation_count > 0 ? (
                          <span
                            className="pr-1 text-[11px] tabular-nums opacity-70 transition-opacity group-hover:opacity-0 group-focus-within:opacity-0"
                            title={`${item.top_conversation_count} 条对话`}
                          >
                            {item.top_conversation_count}
                          </span>
                        ) : null}

                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            onRequestDeleteProject(item);
                          }}
                          title={`删除项目「${item.project.name}」`}
                          aria-label={`删除项目 ${item.project.name}`}
                          className="absolute right-0 flex h-6 w-6 items-center justify-center opacity-0 transition-opacity group-hover:opacity-100 group-focus-within:opacity-100 hover:bg-[var(--danger-bg)] focus-visible:opacity-100"
                          style={{ color: "var(--danger-text)" }}
                        >
                          <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                        </button>
                      </div>
                    </div>

                    {/* Expanded top-level conversations under this project */}
                    {expanded && hasConvs ? (
                      <ul
                        className="mt-0.5 ml-5 space-y-0.5 border-l pl-2"
                        style={{ borderColor: "var(--hairline)" }}
                      >
                        {item.top_conversations.slice(0, 6).map((c) => (
                          <li key={`${c.source}:${c.id}`}>
                            <button
                              type="button"
                              draggable
                              onDragStart={(e) => handleDragConversation(e, c)}
                              onClick={() => {
                                onSelect({ kind: "project", projectId: pid });
                                onQuickAskItem(
                                  {
                                    id: `conv:${c.source}:${c.id}`,
                                    kind: "conversation",
                                    label: c.title,
                                    promptHint: `请简要总结对话「${c.title}」（${c.source}，${c.stale_days}天前），判断里面做的东西是否已被覆盖或可以清理？`,
                                  },
                                  false,
                                );
                              }}
                              title={c.title}
                              className="flex h-7 w-full items-center justify-between gap-2 px-2 text-left text-[11.5px] transition-colors hover:bg-[var(--hover)]"
                              style={{ color: "var(--muted)" }}
                            >
                              <span className="truncate-cell">{c.title}</span>
                              <span className="shrink-0 text-[10.5px] tabular-nums opacity-75">
                                {formatObservedTime(c.seen_s)}
                              </span>
                            </button>
                          </li>
                        ))}
                      </ul>
                    ) : null}
                  </li>
                );
              })}
            </ul>
          )}

          {/* Collapsible Standalone Conversations + Orphan Clones */}
          <div
            className="mt-3 pt-3"
            style={{ borderTop: "1px solid var(--hairline)" }}
          >
            <button
              type="button"
              aria-expanded={standaloneExpanded}
              onClick={toggleStandaloneSection}
              className="flex w-full items-center justify-between px-1 py-0.5 pb-1.5 select-none transition-colors hover:bg-[var(--hover)]"
              style={{ color: "var(--muted)" }}
            >
              <span className="flex items-center gap-1">
                <ChevronDown
                  className={`h-3 w-3 shrink-0 transition-transform ${
                    standaloneExpanded ? "" : "-rotate-90"
                  }`}
                  aria-hidden="true"
                />
                <span className="text-[11px] font-medium">独立对话与副本</span>
              </span>
              {standaloneConversations.length + orphanClones.length > 0 ? (
                <span className="pr-1 text-[11px] tabular-nums">
                  {standaloneConversations.length + orphanClones.length}
                </span>
              ) : null}
            </button>

            {standaloneExpanded ? (
              <>
                <button
                  type="button"
                  data-active={isStandaloneSelected ? "true" : "false"}
                  onClick={() =>
                    onSelect({ kind: "standalone_conversations" })
                  }
                  className="rail-item flex h-8 w-full items-center justify-between gap-2 px-2 text-left text-[12.5px] transition-colors hover:bg-[var(--hover)]"
                  style={{
                    color: isStandaloneSelected ? "var(--ink)" : "var(--muted)",
                  }}
                >
                  <span className="flex min-w-0 items-center gap-2">
                    <MessageSquare
                      className="h-3.5 w-3.5 shrink-0"
                      aria-hidden="true"
                    />
                    <span className="truncate-cell">无归属对话</span>
                  </span>
                  {standaloneConversations.length > 0 ? (
                    <span className="text-[11px] tabular-nums opacity-75">
                      {standaloneConversations.length}
                    </span>
                  ) : null}
                </button>

                {standaloneConversations.length > 0 ? (
                  <div className="mt-0.5 space-y-0.5 pl-2">
                    {standaloneConversations.slice(0, 3).map((c) => (
                      <button
                        key={`${c.source}:${c.id}`}
                        type="button"
                        draggable
                        onDragStart={(e) => handleDragConversation(e, c)}
                        onClick={() => {
                          onSelect({ kind: "standalone_conversations" });
                          onQuickAskItem(
                            {
                              id: `conv:${c.source}:${c.id}`,
                              kind: "conversation",
                              label: c.title,
                              promptHint: `帮我看看独立对话「${c.title}」（${c.source}，${c.stale_days}天前）是不是一次性对话、能不能清理？`,
                            },
                            false,
                          );
                        }}
                        className="flex h-6 w-full items-center justify-between gap-2 px-2 text-left text-[11.5px] transition-colors hover:bg-[var(--hover)]"
                        style={{ color: "var(--muted)" }}
                        title={c.title}
                      >
                        <span className="truncate-cell">{c.title}</span>
                        <span className="shrink-0 text-[10.5px] tabular-nums opacity-70">
                          {formatObservedTime(c.seen_s)}
                        </span>
                      </button>
                    ))}
                  </div>
                ) : null}

                {orphanClones.length > 0 ? (
                  <button
                    type="button"
                    data-active={isOrphansSelected ? "true" : "false"}
                    onClick={() => onSelect({ kind: "orphan_clones" })}
                    className="rail-item mt-1 flex h-8 w-full items-center justify-between gap-2 px-2 text-left text-[12.5px] transition-colors hover:bg-[var(--hover)]"
                    style={{
                      color: isOrphansSelected ? "var(--ink)" : "var(--muted)",
                    }}
                  >
                    <span className="flex min-w-0 items-center gap-2">
                      <Trash2
                        className="h-3.5 w-3.5 shrink-0"
                        aria-hidden="true"
                      />
                      <span className="truncate-cell">孤立临时副本</span>
                    </span>
                    <span
                      className="px-1.5 text-[10.5px] tabular-nums"
                      style={{
                        backgroundColor: "var(--review-bg)",
                        color: "var(--review-text)",
                      }}
                    >
                      {orphanClones.length}
                    </span>
                  </button>
                ) : null}
              </>
            ) : null}
          </div>

          {/* Local Maintenance Modules (Mole Parity — stacked cleanly in the same single left rail!) */}
          <div
            className="mt-3 pt-3"
            style={{ borderTop: "1px solid var(--hairline)" }}
          >
            <div className="px-2 pb-1.5 select-none">
              <span
                className="text-[11px] font-medium"
                style={{ color: "var(--muted)" }}
              >
                本机维护
              </span>
            </div>

            <div className="space-y-0.5">
              <button
                type="button"
                data-maintenance-nav="deep_clean"
                data-active={isDeepCleanSelected ? "true" : "false"}
                onClick={() => onSelect({ kind: "deep_clean" })}
                className="rail-item flex h-8 w-full items-center justify-between gap-2 px-2 text-left text-[12.5px] transition-colors hover:bg-[var(--hover)]"
                style={{
                  color: isDeepCleanSelected ? "var(--ink)" : "var(--muted)",
                }}
              >
                <span className="flex min-w-0 items-center gap-2">
                  <Sparkles
                    className="h-3.5 w-3.5 shrink-0"
                    style={{
                      color: isDeepCleanSelected
                        ? "var(--accent-text)"
                        : undefined,
                    }}
                    aria-hidden="true"
                  />
                  <span className="truncate-cell" style={{ color: "var(--ink)" }}>
                    深度清理
                  </span>
                </span>
                {deepCleanSafeBytes > 0 ? (
                  <span
                    className="shrink-0 text-[11px] font-medium tabular-nums"
                    style={{ color: "var(--safe-text)" }}
                  >
                    {formatBytesCapped(deepCleanSafeBytes, false)}
                  </span>
                ) : null}
              </button>

              <button
                type="button"
                data-maintenance-nav="analyze"
                data-active={isAnalyzeSelected ? "true" : "false"}
                onClick={() => onSelect({ kind: "analyze" })}
                className="rail-item flex h-8 w-full items-center gap-2 px-2 text-left text-[12.5px] transition-colors hover:bg-[var(--hover)]"
                style={{
                  color: isAnalyzeSelected ? "var(--ink)" : "var(--muted)",
                }}
              >
                <HardDrive
                  className="h-3.5 w-3.5 shrink-0"
                  style={{
                    color: isAnalyzeSelected ? "var(--accent-text)" : undefined,
                  }}
                  aria-hidden="true"
                />
                <span className="truncate-cell" style={{ color: "var(--ink)" }}>
                  空间分析
                </span>
              </button>

              <button
                type="button"
                data-maintenance-nav="apps"
                data-active={isAppsSelected ? "true" : "false"}
                onClick={() => onSelect({ kind: "apps" })}
                className="rail-item flex h-8 w-full items-center gap-2 px-2 text-left text-[12.5px] transition-colors hover:bg-[var(--hover)]"
                style={{
                  color: isAppsSelected ? "var(--ink)" : "var(--muted)",
                }}
              >
                <Package
                  className="h-3.5 w-3.5 shrink-0"
                  style={{
                    color: isAppsSelected ? "var(--accent-text)" : undefined,
                  }}
                  aria-hidden="true"
                />
                <span className="truncate-cell" style={{ color: "var(--ink)" }}>
                  应用卸载
                </span>
              </button>

              <button
                type="button"
                data-maintenance-nav="optimize"
                data-active={isOptimizeSelected ? "true" : "false"}
                onClick={() => onSelect({ kind: "optimize" })}
                className="rail-item flex h-8 w-full items-center gap-2 px-2 text-left text-[12.5px] transition-colors hover:bg-[var(--hover)]"
                style={{
                  color: isOptimizeSelected ? "var(--ink)" : "var(--muted)",
                }}
              >
                <SlidersHorizontal
                  className="h-3.5 w-3.5 shrink-0"
                  style={{
                    color: isOptimizeSelected
                      ? "var(--accent-text)"
                      : undefined,
                  }}
                  aria-hidden="true"
                />
                <span className="truncate-cell" style={{ color: "var(--ink)" }}>
                  系统优化
                </span>
              </button>

              <button
                type="button"
                data-maintenance-nav="status"
                data-active={isStatusSelected ? "true" : "false"}
                onClick={() => onSelect({ kind: "status" })}
                className="rail-item flex h-8 w-full items-center gap-2 px-2 text-left text-[12.5px] transition-colors hover:bg-[var(--hover)]"
                style={{
                  color: isStatusSelected ? "var(--ink)" : "var(--muted)",
                }}
              >
                <Activity
                  className="h-3.5 w-3.5 shrink-0"
                  style={{
                    color: isStatusSelected ? "var(--accent-text)" : undefined,
                  }}
                  aria-hidden="true"
                />
                <span className="truncate-cell" style={{ color: "var(--ink)" }}>
                  实时状态
                </span>
              </button>
            </div>
          </div>
        </div>

        {/* Quiet Footer: Settings + 2-state Comfort Theme Toggle */}
        <div
          className="flex h-11 shrink-0 items-center justify-between gap-1 px-2 select-none"
          style={{ borderTop: "1px solid var(--hairline)" }}
        >
          <button
            type="button"
            onClick={onOpenSettings}
            className="flex h-8 flex-1 items-center gap-2 px-2 text-[12.5px] transition-colors hover:bg-[var(--hover)]"
            style={{ color: "var(--muted)" }}
          >
            <Settings className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            <span>设置</span>
          </button>

          <button
            type="button"
            onClick={onToggleTheme}
            aria-label={
              renderedScheme === "dark" ? "切换到浅色主题" : "切换到深色主题"
            }
            title={
              renderedScheme === "dark" ? "切换到浅色主题" : "切换到深色主题"
            }
            className="flex h-8 w-8 shrink-0 items-center justify-center transition-colors hover:bg-[var(--hover)]"
            style={{ color: "var(--muted)" }}
          >
            {renderedScheme === "dark" ? (
              <Sun className="h-3.5 w-3.5" aria-hidden="true" />
            ) : (
              <Moon className="h-3.5 w-3.5" aria-hidden="true" />
            )}
          </button>
        </div>
      </aside>
    );
  },
);
