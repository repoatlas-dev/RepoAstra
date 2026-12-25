import { forwardRef, useEffect, useId, useMemo, useRef, useState } from "react";
import {
  ArrowUp,
  ChevronRight,
  File,
  Folder,
  FolderOpen,
  HardDrive,
  Loader2,
  MessageCircleQuestion,
  RefreshCw,
  ShieldOff,
  Trash2,
  Zap,
} from "lucide-react";
import type {
  AnalyzeEntry,
  AnalyzeLargeFile,
  AnalyzeSnapshot,
  DriveInfo,
} from "../types/atlas";
import { formatBytes, formatBytesCapped, formatObservedTime } from "../utils/format";
import type { UiChatTurn } from "./ChatPane";
import { RightAdvisorSection } from "./RightAdvisorSection";
import { SpaceTreemap } from "./SpaceTreemap";
import { WindowControls } from "./WindowControls";

export type AnalyzeSelectedTarget =
  | {
      kind: "entry";
      name: string;
      path: string;
      isDir: boolean;
      bytes: number;
      fileCount: number;
      protected: boolean;
      mtimeS: number;
    }
  | {
      kind: "file";
      name: string;
      path: string;
      isDir: false;
      bytes: number;
      fileCount: 1;
      protected: boolean;
      mtimeS: number;
    };

interface AnalyzeCenterPaneProps {
  drives: DriveInfo[];
  userHome: string;
  currentRoot: string;
  snapshot: AnalyzeSnapshot | null;
  scanning: boolean;
  mftScanning: boolean;
  selectedTarget: AnalyzeSelectedTarget | null;
  onSelectRoot: (path: string) => void;
  onPickCustomDir: () => void;
  onRescan: () => void;
  onRunMftTurbo: (driveLetter: string) => void;
  onSelectTarget: (target: AnalyzeSelectedTarget) => void;
  onOpenPath: (path: string) => void;
  onAskAiTarget: (target: AnalyzeSelectedTarget) => void;
  onWhitelistPath: (path: string, label: string) => void;
}

export function AnalyzeCenterPane({
  drives,
  userHome,
  currentRoot,
  snapshot,
  scanning,
  mftScanning,
  selectedTarget,
  onSelectRoot,
  onPickCustomDir,
  onRescan,
  onRunMftTurbo,
  onSelectTarget,
  onOpenPath,
  onAskAiTarget,
  onWhitelistPath,
}: AnalyzeCenterPaneProps) {
  const [activeTab, setActiveTab] = useState<"split" | "blocks" | "files">(
    "split",
  );
  const tabBaseId = useId();
  const splitTabRef = useRef<HTMLButtonElement>(null);
  const blocksTabRef = useRef<HTMLButtonElement>(null);
  const filesTabRef = useRef<HTMLButtonElement>(null);

  // Detect the NTFS drive backing `currentRoot` (`C:\...`) so opt-in MFT Turbo is reachable from any folder!
  const activeNtfsDrive = useMemo(() => {
    const clean = currentRoot.replace(/\//g, "\\").trim();
    const m = /^([A-Za-z]):/.exec(clean);
    if (!m) return null;
    const letter = m[1].toUpperCase();
    return drives.find((d) => d.letter.toUpperCase() === letter && d.is_ntfs) ?? null;
  }, [currentRoot, drives]);

  const breadcrumbs = useMemo(() => {
    const clean = currentRoot.replace(/\//g, "\\").replace(/\\+$/, "");
    if (!clean) return [];
    const parts = clean.split("\\").filter(Boolean);
    const crumbs: { label: string; path: string }[] = [];
    let acc = "";
    for (let i = 0; i < parts.length; i++) {
      if (i === 0 && parts[0].endsWith(":")) {
        acc = `${parts[0]}\\`;
        crumbs.push({ label: acc, path: acc });
      } else {
        acc = acc.endsWith("\\") ? `${acc}${parts[i]}` : `${acc}\\${parts[i]}`;
        crumbs.push({ label: parts[i], path: acc });
      }
    }
    return crumbs;
  }, [currentRoot]);

  const parentPath =
    breadcrumbs.length > 1 ? breadcrumbs[breadcrumbs.length - 2].path : null;

  const entryToTarget = (e: AnalyzeEntry): AnalyzeSelectedTarget => ({
    kind: "entry",
    name: e.name,
    path: e.path,
    isDir: e.is_dir,
    bytes: e.bytes,
    fileCount: e.file_count,
    protected: e.protected,
    mtimeS: e.latest_mtime_s,
  });

  const fileToTarget = (f: AnalyzeLargeFile): AnalyzeSelectedTarget => ({
    kind: "file",
    name: f.name,
    path: f.path,
    isDir: false,
    bytes: f.bytes,
    fileCount: 1,
    protected: f.protected,
    mtimeS: f.mtime_s,
  });

  const busy = scanning || mftScanning;

  return (
    <section
      aria-label="磁盘空间分析工作区"
      className="atlas-pane flex min-w-0 flex-1 flex-col overflow-hidden"
      style={{ backgroundColor: "var(--surface)" }}
    >
      {/* 48px Draggable Header */}
      <header
        data-tauri-drag-region
        className="scan-line-host flex h-12 shrink-0 items-center justify-between gap-3 px-4 select-none"
        data-scanning={busy ? "true" : "false"}
        style={{ borderBottom: "1px solid var(--hairline)" }}
      >
        <div data-tauri-drag-region className="flex min-w-0 items-baseline gap-2.5">
          <h1
            data-tauri-drag-region
            className="truncate-cell text-[14px] font-semibold tracking-tight"
          >
            空间分析
          </h1>
          {snapshot ? (
            <span
              data-tauri-drag-region
              className="pane-hide-narrow text-[11.5px] tabular-nums"
              style={{ color: "var(--muted)" }}
            >
              {snapshot.engine_mode === "mft_turbo" ? "MFT 极速" : "Win32 并行"} ·{" "}
              {snapshot.from_cache && snapshot.scan_duration_ms === 0
                ? "内存树秒开 (<1ms)"
                : `${formatObservedTime(snapshot.scanned_at_s)} · ${snapshot.scan_duration_ms}ms`}
            </span>
          ) : null}
        </div>

        <div data-tauri-drag-region className="flex-1 self-stretch" />

        <div className="flex shrink-0 items-center gap-1.5">
          {activeNtfsDrive ? (
            <button
              type="button"
              disabled={busy}
              onClick={() => onRunMftTurbo(activeNtfsDrive.letter)}
              title="按需申请一次 UAC 管理员权限，直接读取 NTFS $MFT 秒扫全盘"
              className="flex h-7 items-center gap-1 px-2.5 text-[12px] font-medium transition-colors hover:bg-[var(--hover)] disabled:opacity-45"
              style={{
                border: "1px solid var(--accent)",
                color: "var(--accent-text)",
              }}
            >
              <Zap className="h-3.5 w-3.5" aria-hidden="true" />
              <span>
                {mftScanning
                  ? "MFT 扫描中"
                  : `${activeNtfsDrive.letter}: 盘 MFT 极速`}
              </span>
            </button>
          ) : null}

          <button
            type="button"
            disabled={busy}
            onClick={onRescan}
            className="flex h-7 items-center gap-1.5 px-2.5 text-[12px] transition-colors hover:bg-[var(--hover)] disabled:opacity-45"
            style={{
              border: "1px solid var(--hairline-strong)",
              color: "var(--ink)",
            }}
          >
            <RefreshCw
              className={`h-3.5 w-3.5 ${scanning ? "animate-spin" : ""}`}
              aria-hidden="true"
            />
            <span>{scanning ? "扫描中" : "重新扫描"}</span>
          </button>
        </div>
      </header>

      {/* Drive & Quick Root Strip */}
      <div
        className="flex shrink-0 flex-wrap items-center gap-1.5 px-4 py-2 select-none"
        style={{
          backgroundColor: "var(--bg)",
          borderBottom: "1px solid var(--hairline)",
        }}
      >
        {drives.map((d) => {
          const active =
            currentRoot.toUpperCase().startsWith(`${d.letter.toUpperCase()}:\\`) &&
            currentRoot.length <= 3;
          const pct =
            d.total_bytes > 0
              ? Math.round((d.used_bytes / d.total_bytes) * 100)
              : 0;
          return (
            <button
              key={d.root}
              type="button"
              onClick={() => onSelectRoot(d.root)}
              className="flex h-7 items-center gap-1.5 px-2.5 text-[12px] transition-colors hover:bg-[var(--hover)]"
              style={{
                backgroundColor: active ? "var(--selected)" : "var(--surface)",
                border: active
                  ? "1px solid var(--accent)"
                  : "1px solid var(--hairline)",
                color: active ? "var(--ink)" : "var(--muted)",
              }}
            >
              <HardDrive className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              <span className="font-medium" style={{ color: "var(--ink)" }}>
                {d.letter}:
              </span>
              <span className="text-[11px] tabular-nums">
                余 {formatBytes(d.free_bytes)} ({pct}%)
              </span>
            </button>
          );
        })}

        <button
          type="button"
          onClick={() => onSelectRoot(userHome)}
          className="flex h-7 items-center gap-1 px-2.5 text-[12px] transition-colors hover:bg-[var(--hover)]"
          style={{
            backgroundColor:
              currentRoot.toLowerCase() === userHome.toLowerCase()
                ? "var(--selected)"
                : "var(--surface)",
            border: "1px solid var(--hairline)",
            color: "var(--ink)",
          }}
        >
          <span>用户主目录</span>
        </button>

        <button
          type="button"
          onClick={onPickCustomDir}
          className="flex h-7 items-center gap-1 px-2.5 text-[12px] transition-colors hover:bg-[var(--hover)]"
          style={{
            border: "1px solid var(--hairline)",
            color: "var(--muted)",
          }}
        >
          <FolderOpen className="h-3.5 w-3.5" aria-hidden="true" />
          <span>选择目录…</span>
        </button>
      </div>

      {/* Breadcrumb Bar + Tabs */}
      <div
        className="flex shrink-0 items-center justify-between gap-2 px-4 py-1.5"
        style={{ borderBottom: "1px solid var(--hairline)" }}
      >
        <div className="flex min-w-0 flex-1 items-center gap-1 overflow-x-auto text-[12px]">
          <button
            type="button"
            disabled={!parentPath || busy}
            onClick={() => {
              if (parentPath) onSelectRoot(parentPath);
            }}
            title="返回上一级目录"
            aria-label="返回上一级目录"
            className="flex h-6 w-6 shrink-0 items-center justify-center hover:bg-[var(--hover)] disabled:opacity-30"
            style={{ color: "var(--muted)" }}
          >
            <ArrowUp className="h-3.5 w-3.5" aria-hidden="true" />
          </button>

          {breadcrumbs.map((c, idx) => (
            <span key={c.path} className="flex shrink-0 items-center gap-0.5">
              {idx > 0 ? (
                <ChevronRight
                  className="h-3 w-3 opacity-50"
                  aria-hidden="true"
                />
              ) : null}
              <button
                type="button"
                onClick={() => onSelectRoot(c.path)}
                className="px-1 py-0.5 hover:bg-[var(--hover)]"
                style={{
                  color:
                    idx === breadcrumbs.length - 1
                      ? "var(--ink)"
                      : "var(--muted)",
                  fontWeight: idx === breadcrumbs.length - 1 ? 500 : 400,
                }}
              >
                {c.label}
              </button>
            </span>
          ))}
        </div>

        {snapshot ? (
          <span
            className="shrink-0 text-[12px] font-medium tabular-nums"
            style={{ color: "var(--ink)" }}
          >
            合计 {formatBytesCapped(snapshot.total_bytes, snapshot.capped)}
          </span>
        ) : null}
      </div>

      <div
        role="tablist"
        aria-label="空间分析视图"
        className="atlas-tablist shrink-0 px-3 select-none"
      >
        <button
          ref={splitTabRef}
          id={`${tabBaseId}-split`}
          type="button"
          role="tab"
          aria-selected={activeTab === "split"}
          tabIndex={activeTab === "split" ? 0 : -1}
          onClick={() => setActiveTab("split")}
          onKeyDown={(e) => {
            if (e.key === "ArrowRight") {
              e.preventDefault();
              setActiveTab("blocks");
              blocksTabRef.current?.focus();
            } else if (e.key === "End") {
              e.preventDefault();
              setActiveTab("files");
              filesTabRef.current?.focus();
            }
          }}
          className="atlas-tab"
        >
          <span>空间块图</span>
          {snapshot ? (
            <span className="text-[11px] tabular-nums" style={{ color: "var(--muted)" }}>
              {snapshot.entries.length}
            </span>
          ) : null}
        </button>

        <button
          ref={blocksTabRef}
          id={`${tabBaseId}-blocks`}
          type="button"
          role="tab"
          aria-selected={activeTab === "blocks"}
          tabIndex={activeTab === "blocks" ? 0 : -1}
          onClick={() => setActiveTab("blocks")}
          onKeyDown={(e) => {
            if (e.key === "ArrowLeft" || e.key === "Home") {
              e.preventDefault();
              setActiveTab("split");
              splitTabRef.current?.focus();
            } else if (e.key === "ArrowRight" || e.key === "End") {
              e.preventDefault();
              setActiveTab("files");
              filesTabRef.current?.focus();
            }
          }}
          className="atlas-tab"
        >
          <span>全屏块图</span>
        </button>

        <button
          ref={filesTabRef}
          id={`${tabBaseId}-files`}
          type="button"
          role="tab"
          aria-selected={activeTab === "files"}
          tabIndex={activeTab === "files" ? 0 : -1}
          onClick={() => setActiveTab("files")}
          onKeyDown={(e) => {
            if (e.key === "ArrowLeft") {
              e.preventDefault();
              setActiveTab("blocks");
              blocksTabRef.current?.focus();
            } else if (e.key === "Home") {
              e.preventDefault();
              setActiveTab("split");
              splitTabRef.current?.focus();
            }
          }}
          className="atlas-tab"
        >
          <span>Top 大文件</span>
          {snapshot ? (
            <span className="text-[11px] tabular-nums" style={{ color: "var(--muted)" }}>
              {snapshot.large_files.length}
            </span>
          ) : null}
        </button>
      </div>

      {/* Results Area */}
      <div
        role="tabpanel"
        aria-labelledby={
          activeTab === "split"
            ? `${tabBaseId}-split`
            : activeTab === "blocks"
              ? `${tabBaseId}-blocks`
              : `${tabBaseId}-files`
        }
        className={`atlas-scroll flex flex-1 flex-col overflow-y-auto px-4 py-3 ${
          activeTab === "blocks" ? "min-h-0" : ""
        }`}
      >
        {busy && !snapshot ? (
          <div
            className="flex h-48 flex-col items-center justify-center gap-2.5 text-[12.5px]"
            style={{ color: "var(--muted)" }}
          >
            <Loader2 className="h-5 w-5 animate-spin" aria-hidden="true" />
            <div>
              {mftScanning
                ? "正在通过 NTFS $MFT 极速解析全盘空间…"
                : `正在 16 线程并行分析 ${currentRoot} …`}
            </div>
          </div>
        ) : !snapshot ? (
          <div
            className="flex h-48 flex-col items-center justify-center gap-2 text-[12.5px]"
            style={{ color: "var(--muted)" }}
          >
            选择顶部磁盘或目录开始空间分析
          </div>
        ) : activeTab === "blocks" ? (
          <div className="flex min-h-0 flex-1 flex-col">
            <SpaceTreemap
              entries={snapshot.entries}
              totalBytes={snapshot.total_bytes}
              selectedPath={selectedTarget?.path ?? null}
              fillHeight
              onSelectEntry={(e) => onSelectTarget(entryToTarget(e))}
              onDrillDir={(p) => onSelectRoot(p)}
            />
          </div>
        ) : activeTab === "split" ? (
          <div className="mx-auto w-full max-w-[860px] space-y-3">
            {snapshot.entries.length > 0 ? (
              <SpaceTreemap
                entries={snapshot.entries}
                totalBytes={snapshot.total_bytes}
                selectedPath={selectedTarget?.path ?? null}
                height={252}
                onSelectEntry={(e) => onSelectTarget(entryToTarget(e))}
                onDrillDir={(p) => onSelectRoot(p)}
              />
            ) : null}

            <div>
            {snapshot.entries.length === 0 ? (
              <div className="py-10 text-center text-[12.5px]" style={{ color: "var(--muted)" }}>
                该目录为空或无法读取子项。
              </div>
            ) : (
              snapshot.entries.map((e) => {
                const isSel = selectedTarget?.path === e.path;
                const barW = Math.max(0.5, Math.min(100, e.share_pct));
                const tgt = entryToTarget(e);
                return (
                  <div
                    key={e.path}
                    role="button"
                    tabIndex={0}
                    onClick={() => onSelectTarget(tgt)}
                    onKeyDown={(ev) => {
                      if (ev.key === "Enter" || ev.key === " ") {
                        ev.preventDefault();
                        onSelectTarget(tgt);
                      }
                    }}
                    onDoubleClick={() => {
                      if (e.is_dir) onSelectRoot(e.path);
                    }}
                    className="group relative cursor-pointer px-2.5 py-2 transition-colors hover:bg-[var(--hover)]"
                    style={{
                      borderBottom: "1px solid var(--hairline)",
                      backgroundColor: isSel ? "var(--selected)" : undefined,
                    }}
                  >
                    {/* Quiet optical proportion fill behind row */}
                    <div
                      aria-hidden="true"
                      className="pointer-events-none absolute inset-y-0 left-0"
                      style={{
                        width: `${barW}%`,
                        backgroundColor: "var(--accent-tint)",
                        opacity: 0.65,
                      }}
                    />

                    <div className="relative flex items-center justify-between gap-3">
                      <div className="flex min-w-0 flex-1 items-center gap-2">
                        {e.is_dir ? (
                          <Folder
                            className="h-3.5 w-3.5 shrink-0"
                            style={{ color: "var(--accent-text)" }}
                            aria-hidden="true"
                          />
                        ) : (
                          <File
                            className="h-3.5 w-3.5 shrink-0"
                            style={{ color: "var(--muted)" }}
                            aria-hidden="true"
                          />
                        )}
                        <span className="truncate-cell text-[12.5px] font-medium">
                          {e.name}
                        </span>
                        {e.is_dir ? (
                          <button
                            type="button"
                            onClick={(ev) => {
                              ev.stopPropagation();
                              onSelectRoot(e.path);
                            }}
                            className="shrink-0 px-1.5 py-0.5 text-[10.5px] opacity-0 transition-opacity group-hover:opacity-100 hover:bg-[var(--selected)]"
                            style={{ color: "var(--accent-text)" }}
                          >
                            进入
                          </button>
                        ) : null}
                      </div>

                      <div className="flex shrink-0 items-center gap-3">
                        <span
                          className="pane-hide-narrow text-[11px] tabular-nums"
                          style={{ color: "var(--muted)" }}
                        >
                          {e.share_pct.toFixed(1)}%
                        </span>
                        <span className="w-20 text-right text-[12.5px] font-medium tabular-nums">
                          {formatBytesCapped(e.bytes, e.capped)}
                        </span>

                        <div className="flex items-center gap-0.5 opacity-0 transition-opacity group-hover:opacity-100 group-focus-within:opacity-100">
                          <button
                            type="button"
                            onClick={(ev) => {
                              ev.stopPropagation();
                              onOpenPath(e.path);
                            }}
                            title="打开目录"
                            aria-label={`打开 ${e.name}`}
                            className="flex h-6 w-6 items-center justify-center hover:bg-[var(--selected)]"
                            style={{ color: "var(--muted)" }}
                          >
                            <FolderOpen className="h-3.5 w-3.5" aria-hidden="true" />
                          </button>
                          <button
                            type="button"
                            onClick={(ev) => {
                              ev.stopPropagation();
                              onSelectTarget(tgt);
                              onAskAiTarget(tgt);
                            }}
                            title="问 AI 这个目录/文件能不能删"
                            aria-label={`问 AI ${e.name}`}
                            className="flex h-6 w-6 items-center justify-center hover:bg-[var(--selected)]"
                            style={{ color: "var(--accent-text)" }}
                          >
                            <MessageCircleQuestion className="h-3.5 w-3.5" aria-hidden="true" />
                          </button>
                          <button
                            type="button"
                            onClick={(ev) => {
                              ev.stopPropagation();
                              onWhitelistPath(e.path, e.name);
                            }}
                            title="加入白名单"
                            aria-label={`将 ${e.name} 加入白名单`}
                            className="flex h-6 w-6 items-center justify-center hover:bg-[var(--selected)]"
                            style={{ color: "var(--muted)" }}
                          >
                            <ShieldOff className="h-3.5 w-3.5" aria-hidden="true" />
                          </button>
                        </div>
                      </div>
                    </div>
                  </div>
                );
              })
            )}
            </div>
          </div>
        ) : (
          <div className="mx-auto w-full max-w-[860px]">
            {snapshot.large_files.length === 0 ? (
              <div className="py-10 text-center text-[12.5px]" style={{ color: "var(--muted)" }}>
                当前目录下未发现超过 10 MB 的大型单文件。
              </div>
            ) : (
              snapshot.large_files.map((f) => {
                const isSel = selectedTarget?.path === f.path;
                const tgt = fileToTarget(f);
                return (
                  <div
                    key={f.path}
                    role="button"
                    tabIndex={0}
                    onClick={() => onSelectTarget(tgt)}
                    onKeyDown={(ev) => {
                      if (ev.key === "Enter" || ev.key === " ") {
                        ev.preventDefault();
                        onSelectTarget(tgt);
                      }
                    }}
                    className="group flex cursor-pointer items-center justify-between gap-3 px-2.5 py-2 transition-colors hover:bg-[var(--hover)]"
                    style={{
                      borderBottom: "1px solid var(--hairline)",
                      backgroundColor: isSel ? "var(--selected)" : undefined,
                    }}
                  >
                    <div className="min-w-0 flex-1">
                      <div className="truncate-cell text-[12.5px] font-medium">
                        {f.name}
                      </div>
                      <div
                        className="truncate-cell font-mono-code text-[11px]"
                        style={{ color: "var(--muted)" }}
                        title={f.path}
                      >
                        {f.path}
                      </div>
                    </div>

                    <div className="flex shrink-0 items-center gap-2">
                      <span
                        className="text-[12.5px] font-medium tabular-nums"
                        style={{ color: "var(--review-text)" }}
                      >
                        {formatBytes(f.bytes)}
                      </span>
                      <button
                        type="button"
                        onClick={(ev) => {
                          ev.stopPropagation();
                          onOpenPath(f.path);
                        }}
                        title="在资源管理器中定位"
                        aria-label={`定位 ${f.name}`}
                        className="flex h-6 w-6 items-center justify-center opacity-0 group-hover:opacity-100 hover:bg-[var(--selected)]"
                        style={{ color: "var(--muted)" }}
                      >
                        <FolderOpen className="h-3.5 w-3.5" aria-hidden="true" />
                      </button>
                      <button
                        type="button"
                        onClick={(ev) => {
                          ev.stopPropagation();
                          onSelectTarget(tgt);
                          onAskAiTarget(tgt);
                        }}
                        title="问 AI 这个大文件能不能删"
                        aria-label={`问 AI ${f.name}`}
                        className="flex h-6 w-6 items-center justify-center opacity-0 group-hover:opacity-100 hover:bg-[var(--selected)]"
                        style={{ color: "var(--accent-text)" }}
                      >
                        <MessageCircleQuestion className="h-3.5 w-3.5" aria-hidden="true" />
                      </button>
                    </div>
                  </div>
                );
              })
            )}
          </div>
        )}
      </div>
    </section>
  );
}

interface AnalyzeRightPaneProps {
  width: number;
  target: AnalyzeSelectedTarget | null;
  permanentDelete: boolean;
  deleting: boolean;
  onDrillIn: (path: string) => void;
  onOpenPath: (path: string) => void;
  onDeleteTarget: (path: string) => void;
  onWhitelistTarget: (path: string, label: string) => void;
  advisorOpen: boolean;
  onToggleAdvisor: () => void;
  advisorLabel: string | null;
  advisorTurns: UiChatTurn[];
  advisorBusy: boolean;
  onSendAdvisor: (q: string) => void;
  onStopAdvisor: () => void;
}

export const AnalyzeRightPane = forwardRef<HTMLElement, AnalyzeRightPaneProps>(
  function AnalyzeRightPane(
    {
      width,
      target,
      permanentDelete,
      deleting,
      onDrillIn,
      onOpenPath,
      onDeleteTarget,
      onWhitelistTarget,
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
    const [confirming, setConfirming] = useState(false);

    useEffect(() => {
      setConfirming(false);
    }, [target?.path]);

    return (
      <aside
        ref={ref}
        aria-label="空间项详情与 AI 参谋"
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
            路径详情
          </span>
          <div data-tauri-drag-region className="flex-1 self-stretch" />
          <WindowControls />
        </header>

        <div className="atlas-scroll flex-1 space-y-4 overflow-y-auto px-4 py-4 text-[12.5px]">
          {!target ? (
            <div style={{ color: "var(--muted)" }}>
              点击左侧任意目录或大文件查看详情、定位目录、问 AI 用途，或安全移入回收站。双击文件夹可直接钻取。
            </div>
          ) : (
            <div className="space-y-4">
              <div>
                <div className="text-[14px] font-semibold">{target.name}</div>
                <div
                  className="font-mono-code mt-1 break-all text-[11px]"
                  style={{ color: "var(--muted)" }}
                >
                  {target.path}
                </div>
              </div>

              <div
                className="grid grid-cols-2 gap-2 py-3 text-[12px]"
                style={{
                  borderTop: "1px solid var(--hairline)",
                  borderBottom: "1px solid var(--hairline)",
                }}
              >
                <div>
                  <div className="text-[11px]" style={{ color: "var(--muted)" }}>
                    占用空间
                  </div>
                  <div className="mt-0.5 text-[15px] font-semibold tabular-nums">
                    {formatBytes(target.bytes)}
                  </div>
                </div>
                <div>
                  <div className="text-[11px]" style={{ color: "var(--muted)" }}>
                    最近修改
                  </div>
                  <div className="mt-0.5 text-[13px] tabular-nums">
                    {formatObservedTime(target.mtimeS)}
                  </div>
                </div>
              </div>

              <div className="space-y-2">
                {target.isDir ? (
                  <button
                    type="button"
                    onClick={() => onDrillIn(target.path)}
                    className="atlas-btn-primary flex h-8 w-full items-center justify-center gap-1.5 text-[12px] font-medium"
                  >
                    <Folder className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>钻取进入此目录</span>
                  </button>
                ) : null}

                <div className="grid grid-cols-2 gap-2">
                  <button
                    type="button"
                    onClick={() => onOpenPath(target.path)}
                    className="flex h-8 items-center justify-center gap-1.5 text-[12px] hover:bg-[var(--hover)]"
                    style={{
                      border: "1px solid var(--hairline-strong)",
                      color: "var(--ink)",
                    }}
                  >
                    <FolderOpen className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>打开位置</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => onWhitelistTarget(target.path, target.name)}
                    className="flex h-8 items-center justify-center gap-1.5 text-[12px] hover:bg-[var(--hover)]"
                    style={{
                      border: "1px solid var(--hairline-strong)",
                      color: "var(--ink)",
                    }}
                  >
                    <ShieldOff className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>加白名单</span>
                  </button>
                </div>

                {target.protected ? (
                  <div
                    className="px-2.5 py-2 text-[11.5px]"
                    style={{
                      backgroundColor: "var(--selected)",
                      color: "var(--muted)",
                    }}
                  >
                    该路径处于红线保护区，禁止在 RepoAstra 中删除。
                  </div>
                ) : confirming ? (
                  <div className="space-y-2 pt-1">
                    <div
                      className="px-2.5 py-2 text-[11.5px]"
                      style={{
                        backgroundColor: "var(--danger-bg)",
                        color: "var(--danger-text)",
                      }}
                    >
                      确认将「{target.name}」（{formatBytes(target.bytes)}）
                      {permanentDelete ? "直接永久删除" : "移入 Windows 回收站"}？
                    </div>
                    <div className="flex gap-2">
                      <button
                        type="button"
                        onClick={() => setConfirming(false)}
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
                        disabled={deleting}
                        onClick={() => {
                          setConfirming(false);
                          onDeleteTarget(target.path);
                        }}
                        className="h-8 flex-1 text-[12px] font-medium"
                        style={{
                          backgroundColor: "var(--danger-solid)",
                          color: "#fff",
                        }}
                      >
                        {deleting ? "删除中…" : "确认删除"}
                      </button>
                    </div>
                  </div>
                ) : (
                  <button
                    type="button"
                    onClick={() => setConfirming(true)}
                    className="flex h-8 w-full items-center justify-center gap-1.5 text-[12px] hover:bg-[var(--danger-bg)]"
                    style={{
                      border: "1px solid var(--hairline-strong)",
                      color: "var(--danger-text)",
                    }}
                  >
                    <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>
                      {permanentDelete ? "永久删除此项" : "移入回收站"}
                    </span>
                  </button>
                )}
              </div>
            </div>
          )}
        </div>

        <RightAdvisorSection
          open={advisorOpen}
          onToggle={onToggleAdvisor}
          label={advisorLabel}
          turns={advisorTurns}
          busy={advisorBusy}
          onSend={onSendAdvisor}
          onStop={onStopAdvisor}
        />
      </aside>
    );
  },
);
