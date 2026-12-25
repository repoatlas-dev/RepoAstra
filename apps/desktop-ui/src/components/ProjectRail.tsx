import { forwardRef, useId, useMemo, useState } from "react";
import {
  Activity,
  ChevronDown,
  ChevronRight,
  Folder,
  FolderOpen,
  HardDrive,
  Layers,
  MessageSquare,
  Moon,
  Package,
  RefreshCw,
  Search,
  Settings,
  SlidersHorizontal,
  Sparkles,
  Sun,
  Trash2,
  Wrench,
  X,
} from "lucide-react";
import { useI18n } from "../i18n";
import type {
  AttachedCloneInfo,
  ConversationSummary,
  DroppedContext,
  WorkspaceProjectSummary,
} from "../types/atlas";
import { formatBytesCapped, formatObservedTime } from "../utils/format";
import { maskFileSystemPath, maskProjectLabel } from "../utils/privacyMask";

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
  zombieL1Count: number;
  projectPortsByPath?: Map<string, number[]>;
  privacyMask?: boolean;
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
      zombieL1Count,
      projectPortsByPath,
      privacyMask = false,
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
    const { locale, isZh, toggleLocale, t } = useI18n();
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
    const [standaloneExpanded, setStandaloneExpanded] = useState(false);
    // System Utilities (Apps + Optimize) collapsed by default so Viewport 1 stays clean developer-first!
    const [utilitiesOpen, setUtilitiesOpen] = useState(false);
    const [expandedProjects, setExpandedProjects] = useState<Set<string>>(
      () => new Set(),
    );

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
        promptHint: isZh
          ? `请简要总结项目「${p.project.name}」是干嘛的，以及有哪些可以清理的残留或旧分支。`
          : `Summarize what project "${p.project.name}" does and list cleanable caches, clones, or stale branches.`,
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
        promptHint: isZh
          ? `请看下对话「${c.title}」（${c.source}，${c.stale_days}天前，ID=${c.id}）的内容是否已被覆盖或过时，能不能清理？`
          : `Check whether conversation "${c.title}" (${c.source}, ${c.stale_days}d ago, ID=${c.id}) is superseded or safe to clean.`,
      };
      e.dataTransfer.setData("application/x-atlas-ctx", JSON.stringify(payload));
      e.dataTransfer.effectAllowed = "copy";
    };

    const isProjectsPillarActive =
      selection?.kind === "global_cleanup" ||
      selection?.kind === "project" ||
      selection?.kind === "standalone_conversations" ||
      selection?.kind === "orphan_clones";
    const isStandaloneSelected =
      selection?.kind === "standalone_conversations";
    const isOrphansSelected = selection?.kind === "orphan_clones";
    const isDeepCleanSelected = selection?.kind === "deep_clean";
    const isAnalyzeSelected = selection?.kind === "analyze";
    const isStatusSelected = selection?.kind === "status";
    const isAppsSelected = selection?.kind === "apps";
    const isOptimizeSelected = selection?.kind === "optimize";
    const effectiveUtilitiesOpen =
      utilitiesOpen || isAppsSelected || isOptimizeSelected;

    return (
      <aside
        ref={ref}
        aria-label={t("rail.aria")}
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
            title={t("rail.rescanTitle")}
            aria-label={t("rail.rescanAria")}
            className="flex h-7 w-7 shrink-0 items-center justify-center transition-colors hover:bg-[var(--hover)] disabled:opacity-45"
            style={{ color: "var(--muted)" }}
          >
            <RefreshCw
              className={`h-3.5 w-3.5 ${isScanning ? "animate-spin" : ""}`}
              aria-hidden="true"
            />
          </button>
        </div>

        {/* Converged 4-Pillar Primary Navigation: Projects | Clean | Space | Runtime */}
        <nav
          aria-label={t("rail.aria")}
          className="shrink-0 space-y-0.5 px-2 py-2 select-none"
          style={{ borderBottom: "1px solid var(--hairline)" }}
        >
          {/* 1. Projects */}
          <button
            type="button"
            data-primary-nav="projects"
            data-global-nav="true"
            data-active={
              selection?.kind === "global_cleanup" ? "true" : "false"
            }
            onClick={() => onSelect({ kind: "global_cleanup" })}
            className="rail-item flex h-8 w-full items-center justify-between gap-2 px-2 text-left text-[12.5px] transition-colors hover:bg-[var(--hover)]"
            style={{
              color: isProjectsPillarActive ? "var(--ink)" : "var(--muted)",
            }}
          >
            <span className="flex min-w-0 items-center gap-2">
              <Layers
                className="h-3.5 w-3.5 shrink-0"
                style={{
                  color: isProjectsPillarActive
                    ? "var(--accent-text)"
                    : undefined,
                }}
                aria-hidden="true"
              />
              <span
                className="truncate-cell font-medium"
                style={{ color: "var(--ink)" }}
              >
                {t("rail.nav.projects")}
              </span>
              {projects.length > 0 ? (
                <span
                  className="text-[11px] tabular-nums"
                  style={{ color: "var(--muted)" }}
                >
                  {projects.length}
                </span>
              ) : null}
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

          {/* 2. Clean */}
          <button
            type="button"
            data-primary-nav="clean"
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
                  color: isDeepCleanSelected ? "var(--accent-text)" : undefined,
                }}
                aria-hidden="true"
              />
              <span
                className="truncate-cell font-medium"
                style={{ color: "var(--ink)" }}
              >
                {t("rail.nav.clean")}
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

          {/* 3. Space */}
          <button
            type="button"
            data-primary-nav="space"
            data-maintenance-nav="analyze"
            data-active={isAnalyzeSelected ? "true" : "false"}
            onClick={() => onSelect({ kind: "analyze" })}
            className="rail-item flex h-8 w-full items-center justify-between gap-2 px-2 text-left text-[12.5px] transition-colors hover:bg-[var(--hover)]"
            style={{
              color: isAnalyzeSelected ? "var(--ink)" : "var(--muted)",
            }}
          >
            <span className="flex min-w-0 items-center gap-2">
              <HardDrive
                className="h-3.5 w-3.5 shrink-0"
                style={{
                  color: isAnalyzeSelected ? "var(--accent-text)" : undefined,
                }}
                aria-hidden="true"
              />
              <span
                className="truncate-cell font-medium"
                style={{ color: "var(--ink)" }}
              >
                {t("rail.nav.space")}
              </span>
            </span>
          </button>

          {/* 4. Runtime */}
          <button
            type="button"
            data-primary-nav="runtime"
            data-maintenance-nav="status"
            data-active={isStatusSelected ? "true" : "false"}
            onClick={() => onSelect({ kind: "status" })}
            className="rail-item flex h-8 w-full items-center justify-between gap-2 px-2 text-left text-[12.5px] transition-colors hover:bg-[var(--hover)]"
            style={{
              color: isStatusSelected ? "var(--ink)" : "var(--muted)",
            }}
          >
            <span className="flex min-w-0 items-center gap-2">
              <Activity
                className="h-3.5 w-3.5 shrink-0"
                style={{
                  color: isStatusSelected ? "var(--accent-text)" : undefined,
                }}
                aria-hidden="true"
              />
              <span
                className="truncate-cell font-medium"
                style={{ color: "var(--ink)" }}
              >
                {t("rail.nav.runtime")}
              </span>
            </span>
            {zombieL1Count > 0 ? (
              <span
                className="shrink-0 px-1.5 py-0.5 text-[10.5px] font-medium tabular-nums"
                style={{
                  backgroundColor: "var(--danger-bg)",
                  color: "var(--danger-text)",
                }}
                title={t("rail.zombiesBadgeTitle", { count: zombieL1Count })}
              >
                {zombieL1Count}
              </span>
            ) : null}
          </button>
        </nav>

        {/* Flat Project Filter + Sort Header */}
        <div className="shrink-0 space-y-2 px-3 pt-2.5 pb-1.5">
          <div className="relative flex items-center">
            <label htmlFor={searchId} className="sr-only">
              {t("rail.filterLabel")}
            </label>
            <Search
              className="pointer-events-none absolute left-2 h-3.5 w-3.5"
              style={{ color: "var(--muted)" }}
              aria-hidden="true"
            />
            <input
              id={searchId}
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder={t("rail.filterPlaceholder")}
              className="h-7 w-full pr-6 pl-7 text-[12px]"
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
                aria-label={t("rail.clearFilter")}
                className="absolute right-1 flex h-5 w-5 items-center justify-center hover:bg-[var(--hover)]"
                style={{ color: "var(--muted)" }}
              >
                <X className="h-3 w-3" aria-hidden="true" />
              </button>
            ) : null}
          </div>

          <div className="flex items-center justify-between select-none">
            <span
              className="text-[11px] font-medium"
              style={{ color: "var(--muted)" }}
            >
              {t("rail.nav.projects")} ({filteredProjects.length})
            </span>

            <div
              className="flex items-center p-0.5 text-[10.5px]"
              style={{ backgroundColor: "var(--surface)" }}
              role="group"
              aria-label={t("rail.sortLabel")}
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
                {t("rail.sort.recent")}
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
                {t("rail.sort.size")}
              </button>
            </div>
          </div>
        </div>

        {/* Scrollable Projects List + Micro-Badges */}
        <div className="atlas-scroll flex-1 overflow-y-auto px-2 pb-2">
          {filteredProjects.length === 0 ? (
            <div
              className="px-2 py-4 text-[12px]"
              style={{ color: "var(--muted)" }}
            >
              {query ? (
                <div className="space-y-2">
                  <div>{t("rail.emptyMatch")}</div>
                  <button
                    type="button"
                    onClick={() => setQuery("")}
                    className="text-[12px] underline"
                    style={{ color: "var(--accent-text)" }}
                  >
                    {t("rail.clearFilter")}
                  </button>
                </div>
              ) : (
                <div className="space-y-2">
                  <div>{t("rail.emptyNone")}</div>
                  <button
                    type="button"
                    onClick={onScan}
                    className="text-[12px] underline"
                    style={{ color: "var(--accent-text)" }}
                  >
                    {t("common.rescan")}
                  </button>
                </div>
              )}
            </div>
          ) : (
            <ul className="space-y-0.5">
              {filteredProjects.map((item, idx) => {
                const pid = item.project.id;
                const active =
                  selection?.kind === "project" && selection.projectId === pid;
                const expanded = expandedProjects.has(pid);
                const hasConvs = item.top_conversations.length > 0;
                const normPath = item.project.display_path
                  .replace(/\//g, "\\")
                  .replace(/\\+$/, "")
                  .toLowerCase();
                const ports = projectPortsByPath?.get(normPath) ?? [];
                const dirty = item.dirty_count ?? 0;
                const displayProjectName = privacyMask
                  ? maskProjectLabel(idx)
                  : item.project.name;
                const displayProjectPath = privacyMask
                  ? maskFileSystemPath(item.project.display_path)
                  : item.project.display_path;

                return (
                  <li key={pid}>
                    <div
                      role="button"
                      tabIndex={0}
                      data-project-name={displayProjectName}
                      data-active={active ? "true" : "false"}
                      draggable={!privacyMask}
                      onDragStart={(e) => {
                        if (!privacyMask) handleDragProject(e, item);
                      }}
                      onClick={() => {
                        if (window.getSelection()?.toString().trim()) return;
                        onSelect({ kind: "project", projectId: pid });
                      }}
                      onKeyDown={(e) => {
                        if (e.target !== e.currentTarget) return;
                        if (e.key === "Enter" || e.key === " ") {
                          e.preventDefault();
                          onSelect({ kind: "project", projectId: pid });
                        }
                      }}
                      title={displayProjectPath}
                      className="rail-item group flex h-8 cursor-pointer items-center gap-1 pr-1.5 pl-1 text-[12.5px] transition-colors hover:bg-[var(--hover)]"
                      style={{
                        color: active ? "var(--ink)" : "var(--muted)",
                      }}
                    >
                      <button
                        type="button"
                        onClick={(e) => toggleExpand(pid, e)}
                        aria-label={
                          expanded
                            ? t("rail.collapseConvs")
                            : t("rail.expandConvs")
                        }
                        className={`flex h-5 w-4 shrink-0 items-center justify-center hover:bg-[var(--hover)] ${
                          hasConvs ? "opacity-75" : "invisible"
                        }`}
                      >
                        {expanded ? (
                          <ChevronDown className="h-3 w-3" aria-hidden="true" />
                        ) : (
                          <ChevronRight
                            className="h-3 w-3"
                            aria-hidden="true"
                          />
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
                        {displayProjectName}
                      </span>

                      {/* Mounted Project Micro-Badges: Port / Dirty Status / Reclaimable Cache */}
                      <div className="relative flex shrink-0 items-center gap-1">
                        <div className="flex items-center gap-1 transition-opacity group-hover:opacity-0 group-focus-within:opacity-0">
                          {ports.length > 0 ? (
                            <span
                              className="font-mono-code px-1 text-[10px] tabular-nums"
                              style={{
                                backgroundColor: "var(--accent-tint)",
                                color: "var(--accent-text)",
                              }}
                              title={t("rail.portBadgeTitle", {
                                port: ports[0],
                              })}
                            >
                              :{ports[0]}
                            </span>
                          ) : null}

                          {dirty > 0 ? (
                            <span
                              className="h-1.5 w-1.5 shrink-0"
                              style={{ backgroundColor: "var(--accent)" }}
                              title={t("rail.dirtyTitle", { count: dirty })}
                              aria-label={t("rail.dirtyTitle", {
                                count: dirty,
                              })}
                            />
                          ) : null}

                          {item.reclaimable_bytes != null &&
                          item.reclaimable_bytes > 0 ? (
                            <span
                              className="pr-0.5 text-[11px] font-medium tabular-nums"
                              style={{ color: "var(--safe-text)" }}
                              title={t("rail.reclaimableTitle", {
                                size: formatBytesCapped(
                                  item.reclaimable_bytes,
                                  item.reclaimable_capped,
                                ),
                              })}
                            >
                              {formatBytesCapped(
                                item.reclaimable_bytes,
                                item.reclaimable_capped,
                              )}
                            </span>
                          ) : item.attached_clone_count > 0 ? (
                            <span
                              className="px-1 text-[10.5px] tabular-nums"
                              style={{
                                backgroundColor: "var(--review-bg)",
                                color: "var(--review-text)",
                              }}
                              title={t("rail.clonesTitle", {
                                count: item.attached_clone_count,
                              })}
                            >
                              +{item.attached_clone_count}
                            </span>
                          ) : item.top_conversation_count > 0 ? (
                            <span
                              className="pr-0.5 text-[11px] tabular-nums opacity-70"
                              title={t("rail.convsTitle", {
                                count: item.top_conversation_count,
                              })}
                            >
                              {item.top_conversation_count}
                            </span>
                          ) : null}
                        </div>

                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            onRequestDeleteProject(item);
                          }}
                          title={t("rail.deleteProject", {
                            name: displayProjectName,
                          })}
                          aria-label={t("rail.deleteProject", {
                            name: displayProjectName,
                          })}
                          className="absolute right-0 flex h-6 w-6 items-center justify-center opacity-0 transition-opacity group-hover:opacity-100 group-focus-within:opacity-100 hover:bg-[var(--danger-bg)] focus-visible:opacity-100"
                          style={{ color: "var(--danger-text)" }}
                        >
                          <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                        </button>
                      </div>
                    </div>

                    {/* Expanded top-level conversations */}
                    {expanded && hasConvs ? (
                      <ul
                        className="mt-0.5 ml-5 space-y-0.5 border-l pl-2"
                        style={{ borderColor: "var(--hairline)" }}
                      >
                        {item.top_conversations.slice(0, 6).map((c, cIdx) => {
                          const convDisplayTitle = privacyMask
                            ? `Session #${cIdx + 1}`
                            : c.title;
                          return (
                            <li key={`${c.source}:${c.id}`}>
                              <button
                                type="button"
                                draggable={!privacyMask}
                                onDragStart={(e) => {
                                  if (!privacyMask) handleDragConversation(e, c);
                                }}
                                onClick={() => {
                                  onSelect({ kind: "project", projectId: pid });
                                  if (!privacyMask) {
                                    onQuickAskItem(
                                      {
                                        id: `conv:${c.source}:${c.id}`,
                                        kind: "conversation",
                                        label: c.title,
                                        promptHint: isZh
                                          ? `请简要总结对话「${c.title}」（${c.source}，${c.stale_days}天前），判断里面做的东西是否已被覆盖或可以清理？`
                                          : `Summarize conversation "${c.title}" (${c.source}, ${c.stale_days}d ago) and check if it is superseded or cleanable.`,
                                      },
                                      false,
                                    );
                                  }
                                }}
                                title={convDisplayTitle}
                                className="flex h-7 w-full items-center justify-between gap-2 px-2 text-left text-[11.5px] transition-colors hover:bg-[var(--hover)]"
                                style={{ color: "var(--muted)" }}
                              >
                                <span className="truncate-cell">
                                  {convDisplayTitle}
                                </span>
                                <span className="shrink-0 text-[10.5px] tabular-nums opacity-75">
                                  {formatObservedTime(c.seen_s, locale)}
                                </span>
                              </button>
                            </li>
                          );
                        })}
                      </ul>
                    ) : null}
                  </li>
                );
              })}
            </ul>
          )}

          {/* Subtle Collapsed Disclosure for Standalone Chats & Orphan Clones inside Projects area */}
          {standaloneConversations.length + orphanClones.length > 0 ? (
            <div
              className="mt-3 pt-2.5"
              style={{ borderTop: "1px solid var(--hairline)" }}
            >
              <button
                type="button"
                aria-expanded={standaloneExpanded}
                onClick={() => setStandaloneExpanded((v) => !v)}
                className="flex w-full items-center justify-between px-1 py-0.5 select-none transition-colors hover:bg-[var(--hover)]"
                style={{ color: "var(--muted)" }}
              >
                <span className="flex items-center gap-1">
                  <ChevronDown
                    className={`h-3 w-3 shrink-0 transition-transform ${
                      standaloneExpanded ? "" : "-rotate-90"
                    }`}
                    aria-hidden="true"
                  />
                  <span className="text-[11px] font-medium">
                    {t("rail.standaloneGroup")}
                  </span>
                </span>
                <span className="pr-1 text-[11px] tabular-nums">
                  {standaloneConversations.length + orphanClones.length}
                </span>
              </button>

              {standaloneExpanded ? (
                <div className="mt-1 space-y-0.5">
                  <button
                    type="button"
                    data-active={isStandaloneSelected ? "true" : "false"}
                    onClick={() =>
                      onSelect({ kind: "standalone_conversations" })
                    }
                    className="rail-item flex h-7 w-full items-center justify-between gap-2 px-2 text-left text-[12px] transition-colors hover:bg-[var(--hover)]"
                    style={{
                      color: isStandaloneSelected
                        ? "var(--ink)"
                        : "var(--muted)",
                    }}
                  >
                    <span className="flex min-w-0 items-center gap-2">
                      <MessageSquare
                        className="h-3 w-3 shrink-0"
                        aria-hidden="true"
                      />
                      <span className="truncate-cell">
                        {t("rail.standaloneConvs")}
                      </span>
                    </span>
                    <span className="text-[11px] tabular-nums opacity-75">
                      {standaloneConversations.length}
                    </span>
                  </button>

                  {orphanClones.length > 0 ? (
                    <button
                      type="button"
                      data-active={isOrphansSelected ? "true" : "false"}
                      onClick={() => onSelect({ kind: "orphan_clones" })}
                      className="rail-item flex h-7 w-full items-center justify-between gap-2 px-2 text-left text-[12px] transition-colors hover:bg-[var(--hover)]"
                      style={{
                        color: isOrphansSelected
                          ? "var(--ink)"
                          : "var(--muted)",
                      }}
                    >
                      <span className="flex min-w-0 items-center gap-2">
                        <Trash2
                          className="h-3 w-3 shrink-0"
                          aria-hidden="true"
                        />
                        <span className="truncate-cell">
                          {t("rail.orphanClones")}
                        </span>
                      </span>
                      <span
                        className="px-1 text-[10.5px] tabular-nums"
                        style={{
                          backgroundColor: "var(--review-bg)",
                          color: "var(--review-text)",
                        }}
                      >
                        {orphanClones.length}
                      </span>
                    </button>
                  ) : null}
                </div>
              ) : null}
            </div>
          ) : null}
        </div>

        {/* Collapsible System Utilities Drawer (Default Collapsed — Apps + Optimize tucked cleanly) */}
        <div
          className="shrink-0 px-2 py-1.5 select-none"
          style={{ borderTop: "1px solid var(--hairline)" }}
          data-utilities-drawer="true"
        >
          <button
            type="button"
            aria-expanded={effectiveUtilitiesOpen}
            onClick={() => setUtilitiesOpen((v) => !v)}
            className="flex h-7 w-full items-center justify-between gap-2 px-2 text-left text-[11.5px] font-medium transition-colors hover:bg-[var(--hover)]"
            style={{ color: "var(--muted)" }}
          >
            <span className="flex min-w-0 items-center gap-2">
              <Wrench className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              <span className="truncate-cell">{t("rail.nav.utilities")}</span>
            </span>
            <ChevronDown
              className={`h-3 w-3 shrink-0 transition-transform ${
                effectiveUtilitiesOpen ? "" : "-rotate-90"
              }`}
              aria-hidden="true"
            />
          </button>

          {effectiveUtilitiesOpen ? (
            <div className="mt-1 space-y-0.5 pl-1">
              <button
                type="button"
                data-maintenance-nav="apps"
                data-active={isAppsSelected ? "true" : "false"}
                onClick={() => onSelect({ kind: "apps" })}
                className="rail-item flex h-7 w-full items-center gap-2 px-2 text-left text-[12px] transition-colors hover:bg-[var(--hover)]"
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
                  {t("rail.nav.apps")}
                </span>
              </button>

              <button
                type="button"
                data-maintenance-nav="optimize"
                data-active={isOptimizeSelected ? "true" : "false"}
                onClick={() => onSelect({ kind: "optimize" })}
                className="rail-item flex h-7 w-full items-center gap-2 px-2 text-left text-[12px] transition-colors hover:bg-[var(--hover)]"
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
                  {t("rail.nav.optimize")}
                </span>
              </button>
            </div>
          ) : null}
        </div>

        {/* Quiet Footer: Settings + 1-Click EN/中文 Switch + 2-State Theme Toggle */}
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
            <span>{t("rail.settings")}</span>
          </button>

          <button
            type="button"
            data-locale-toggle="true"
            onClick={toggleLocale}
            title={t("rail.switchLocaleTitle")}
            aria-label={t("rail.switchLocaleTitle")}
            className="font-mono-code flex h-8 shrink-0 items-center justify-center px-2 text-[11px] font-medium transition-colors hover:bg-[var(--hover)]"
            style={{ color: "var(--muted)" }}
          >
            {isZh ? "EN" : "ZH"}
          </button>

          <button
            type="button"
            onClick={onToggleTheme}
            aria-label={
              renderedScheme === "dark"
                ? t("rail.switchToLight")
                : t("rail.switchToDark")
            }
            title={
              renderedScheme === "dark"
                ? t("rail.switchToLight")
                : t("rail.switchToDark")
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
