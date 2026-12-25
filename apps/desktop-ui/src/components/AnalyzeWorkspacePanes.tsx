import { forwardRef, useEffect, useId, useMemo, useRef, useState } from "react";
import {
  ArrowUp,
  ChevronRight,
  Eye,
  EyeOff,
  File,
  Folder,
  FolderOpen,
  HardDrive,
  Loader2,
  MessageCircleQuestion,
  RefreshCw,
  Share2,
  ShieldOff,
  Trash2,
  Zap,
} from "lucide-react";
import { useI18n } from "../i18n";
import type {
  AnalyzeEntry,
  AnalyzeLargeFile,
  AnalyzeSnapshot,
  DriveInfo,
} from "../types/atlas";
import {
  formatBytes,
  formatBytesCapped,
  formatObservedTime,
} from "../utils/format";
import {
  createEntryMasker,
  maskFileSystemPath,
  maskLargeFile,
} from "../utils/privacyMask";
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
  privacyMask: boolean;
  selectedTarget: AnalyzeSelectedTarget | null;
  onTogglePrivacyMask: () => void;
  onSelectRoot: (path: string) => void;
  onPickCustomDir: () => void;
  onRescan: () => void;
  onRunMftTurbo: (driveLetter: string) => void;
  onSelectTarget: (target: AnalyzeSelectedTarget) => void;
  onOpenReceipt: () => void;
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
  privacyMask,
  selectedTarget,
  onTogglePrivacyMask,
  onSelectRoot,
  onPickCustomDir,
  onRescan,
  onRunMftTurbo,
  onSelectTarget,
  onOpenReceipt,
  onOpenPath,
  onAskAiTarget,
  onWhitelistPath,
}: AnalyzeCenterPaneProps) {
  const { locale, t } = useI18n();
  const [activeTab, setActiveTab] = useState<"split" | "blocks" | "files">(
    "split",
  );
  const tabBaseId = useId();
  const splitTabRef = useRef<HTMLButtonElement>(null);
  const blocksTabRef = useRef<HTMLButtonElement>(null);
  const filesTabRef = useRef<HTMLButtonElement>(null);

  const activeNtfsDrive = useMemo(() => {
    const clean = currentRoot.replace(/\//g, "\\").trim();
    const m = /^([A-Za-z]):/.exec(clean);
    if (!m) return null;
    const letter = m[1].toUpperCase();
    return (
      drives.find((d) => d.letter.toUpperCase() === letter && d.is_ntfs) ?? null
    );
  }, [currentRoot, drives]);

  const breadcrumbs = useMemo(() => {
    const rawClean = currentRoot.replace(/\//g, "\\").replace(/\\+$/, "");
    if (!rawClean) return [];
    const maskedFull = privacyMask ? maskFileSystemPath(rawClean) : rawClean;
    const rawParts = rawClean.split("\\").filter(Boolean);
    const maskedParts = maskedFull.split("\\").filter(Boolean);
    const crumbs: { label: string; path: string }[] = [];
    let acc = "";
    for (let i = 0; i < rawParts.length; i++) {
      if (i === 0 && rawParts[0].endsWith(":")) {
        acc = `${rawParts[0]}\\`;
        crumbs.push({ label: acc, path: acc });
      } else {
        acc = acc.endsWith("\\")
          ? `${acc}${rawParts[i]}`
          : `${acc}\\${rawParts[i]}`;
        crumbs.push({ label: maskedParts[i] ?? rawParts[i], path: acc });
      }
    }
    return crumbs;
  }, [currentRoot, privacyMask]);

  const parentPath =
    breadcrumbs.length > 1 ? breadcrumbs[breadcrumbs.length - 2].path : null;

  const entryMasker = useMemo(
    () => createEntryMasker(snapshot?.entries ?? []),
    [snapshot?.entries],
  );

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
      aria-label={t("space.aria")}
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
        <div
          data-tauri-drag-region
          className="flex min-w-0 items-baseline gap-2.5"
        >
          <h1
            data-tauri-drag-region
            className="truncate-cell text-[14px] font-semibold tracking-tight"
          >
            {t("space.title")}
          </h1>
          {snapshot ? (
            <span
              data-tauri-drag-region
              className="pane-hide-narrow text-[11.5px] tabular-nums"
              style={{ color: "var(--muted)" }}
            >
              {snapshot.engine_mode === "mft_turbo"
                ? t("space.engineMft")
                : t("space.engineNt")}{" "}
              ·{" "}
              {snapshot.from_cache && snapshot.scan_duration_ms === 0
                ? t("space.memCache")
                : `${formatObservedTime(snapshot.scanned_at_s, locale)} · ${snapshot.scan_duration_ms}ms`}
            </span>
          ) : null}
        </div>

        <div data-tauri-drag-region className="flex-1 self-stretch" />

        <div className="flex shrink-0 items-center gap-1.5">
          {/* Privacy Mask One-Click Toggle for Screen Recordings */}
          <button
            type="button"
            data-privacy-mask="true"
            aria-pressed={privacyMask}
            onClick={onTogglePrivacyMask}
            title={t("space.privacyMaskTitle")}
            className="flex h-7 items-center gap-1.5 px-2.5 text-[12px] font-medium transition-colors hover:bg-[var(--hover)]"
            style={{
              backgroundColor: privacyMask
                ? "var(--accent-tint)"
                : "transparent",
              border: privacyMask
                ? "1px solid var(--accent)"
                : "1px solid var(--hairline-strong)",
              color: privacyMask ? "var(--accent-text)" : "var(--ink)",
            }}
          >
            {privacyMask ? (
              <EyeOff className="h-3.5 w-3.5" aria-hidden="true" />
            ) : (
              <Eye className="h-3.5 w-3.5" aria-hidden="true" />
            )}
            <span>{t("space.privacyMask")}</span>
          </button>

          {snapshot ? (
            <button
              type="button"
              onClick={onOpenReceipt}
              title={t("common.shareReceipt")}
              aria-label={t("common.shareReceipt")}
              className="flex h-7 w-7 items-center justify-center transition-colors hover:bg-[var(--hover)]"
              style={{
                border: "1px solid var(--hairline-strong)",
                color: "var(--ink)",
              }}
            >
              <Share2 className="h-3.5 w-3.5" aria-hidden="true" />
            </button>
          ) : null}

          {activeNtfsDrive ? (
            <button
              type="button"
              disabled={busy}
              onClick={() => onRunMftTurbo(activeNtfsDrive.letter)}
              title={t("space.mftTitle")}
              className="flex h-7 items-center gap-1 px-2.5 text-[12px] font-medium transition-colors hover:bg-[var(--hover)] disabled:opacity-45"
              style={{
                border: "1px solid var(--accent)",
                color: "var(--accent-text)",
              }}
            >
              <Zap className="h-3.5 w-3.5" aria-hidden="true" />
              <span>
                {mftScanning
                  ? t("space.mftScanning")
                  : t("space.mftBtn", { letter: activeNtfsDrive.letter })}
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
            <span>{scanning ? t("common.scanning") : t("common.rescan")}</span>
          </button>
        </div>
      </header>

      {/* Privacy Mask Active Notice Strip */}
      {privacyMask ? (
        <div
          className="flex shrink-0 items-center gap-2 px-4 py-1 text-[11.5px]"
          style={{
            backgroundColor: "var(--accent-tint)",
            borderBottom: "1px solid var(--hairline)",
            color: "var(--accent-text)",
          }}
        >
          <EyeOff className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          <span>{t("space.privacyActiveBanner")}</span>
        </div>
      ) : null}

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
            currentRoot
              .toUpperCase()
              .startsWith(`${d.letter.toUpperCase()}:\\`) &&
            currentRoot.length <= 3;
          const freePct =
            d.total_bytes > 0
              ? Math.round((d.free_bytes / d.total_bytes) * 100)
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
                {t("space.freePct", {
                  free: formatBytes(d.free_bytes),
                  pct: freePct,
                })}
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
          <span>{t("space.userHome")}</span>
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
          <span>{t("space.pickDir")}</span>
        </button>
      </div>

      {/* Breadcrumb Bar */}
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
            title={t("space.parentDir")}
            aria-label={t("space.parentDir")}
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
            {t("space.total", {
              size: formatBytesCapped(snapshot.total_bytes, snapshot.capped),
            })}
          </span>
        ) : null}
      </div>

      {/* View Mode Tabs */}
      <div
        role="tablist"
        aria-label={t("space.viewsAria")}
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
          <span>{t("space.tab.split")}</span>
          {snapshot ? (
            <span
              className="text-[11px] tabular-nums"
              style={{ color: "var(--muted)" }}
            >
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
          <span>{t("space.tab.blocks")}</span>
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
          <span>{t("space.tab.files")}</span>
          {snapshot ? (
            <span
              className="text-[11px] tabular-nums"
              style={{ color: "var(--muted)" }}
            >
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
                ? t("space.scanningMft")
                : t("space.scanningNt", {
                    root: privacyMask
                      ? maskFileSystemPath(currentRoot)
                      : currentRoot,
                  })}
            </div>
          </div>
        ) : !snapshot ? (
          <div
            className="flex h-48 flex-col items-center justify-center gap-2 text-[12.5px]"
            style={{ color: "var(--muted)" }}
          >
            {t("space.emptyPrompt")}
          </div>
        ) : activeTab === "blocks" ? (
          <div className="flex min-h-0 flex-1 flex-col">
            <SpaceTreemap
              entries={snapshot.entries}
              totalBytes={snapshot.total_bytes}
              selectedPath={selectedTarget?.path ?? null}
              privacyMask={privacyMask}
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
                privacyMask={privacyMask}
                height={252}
                onSelectEntry={(e) => onSelectTarget(entryToTarget(e))}
                onDrillDir={(p) => onSelectRoot(p)}
              />
            ) : null}

            <div>
              {snapshot.entries.length === 0 ? (
                <div
                  className="py-10 text-center text-[12.5px]"
                  style={{ color: "var(--muted)" }}
                >
                  {t("space.emptyDir")}
                </div>
              ) : (
                snapshot.entries.map((e) => {
                  const isSel = selectedTarget?.path === e.path;
                  const barW = Math.max(0.5, Math.min(100, e.share_pct));
                  const tgt = entryToTarget(e);
                  const displayName = privacyMask
                    ? entryMasker.labelForEntry(e)
                    : e.name;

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
                            {displayName}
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
                              {t("space.enterDir")}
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
                              title={t("common.openFolder")}
                              aria-label={`${t("common.openFolder")} ${displayName}`}
                              className="flex h-6 w-6 items-center justify-center hover:bg-[var(--selected)]"
                              style={{ color: "var(--muted)" }}
                            >
                              <FolderOpen
                                className="h-3.5 w-3.5"
                                aria-hidden="true"
                              />
                            </button>
                            <button
                              type="button"
                              onClick={(ev) => {
                                ev.stopPropagation();
                                onSelectTarget(tgt);
                                onAskAiTarget(tgt);
                              }}
                              title={t("common.askAi")}
                              aria-label={`${t("common.askAi")} ${displayName}`}
                              className="flex h-6 w-6 items-center justify-center hover:bg-[var(--selected)]"
                              style={{ color: "var(--accent-text)" }}
                            >
                              <MessageCircleQuestion
                                className="h-3.5 w-3.5"
                                aria-hidden="true"
                              />
                            </button>
                            <button
                              type="button"
                              onClick={(ev) => {
                                ev.stopPropagation();
                                onWhitelistPath(e.path, e.name);
                              }}
                              title={t("common.whitelist")}
                              aria-label={`${t("common.whitelist")} ${displayName}`}
                              className="flex h-6 w-6 items-center justify-center hover:bg-[var(--selected)]"
                              style={{ color: "var(--muted)" }}
                            >
                              <ShieldOff
                                className="h-3.5 w-3.5"
                                aria-hidden="true"
                              />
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
              <div
                className="py-10 text-center text-[12.5px]"
                style={{ color: "var(--muted)" }}
              >
                {t("space.noLargeFiles")}
              </div>
            ) : (
              snapshot.large_files.map((f, idx) => {
                const isSel = selectedTarget?.path === f.path;
                const tgt = fileToTarget(f);
                const masked = privacyMask ? maskLargeFile(f, idx) : null;
                const displayName = masked ? masked.name : f.name;
                const displayPath = masked ? masked.path : f.path;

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
                        {displayName}
                      </div>
                      <div
                        className="truncate-cell font-mono-code text-[11px]"
                        style={{ color: "var(--muted)" }}
                        title={displayPath}
                      >
                        {displayPath}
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
                        title={t("space.openLocation")}
                        aria-label={`${t("space.openLocation")} ${displayName}`}
                        className="flex h-6 w-6 items-center justify-center opacity-0 group-hover:opacity-100 hover:bg-[var(--selected)]"
                        style={{ color: "var(--muted)" }}
                      >
                        <FolderOpen
                          className="h-3.5 w-3.5"
                          aria-hidden="true"
                        />
                      </button>
                      <button
                        type="button"
                        onClick={(ev) => {
                          ev.stopPropagation();
                          onSelectTarget(tgt);
                          onAskAiTarget(tgt);
                        }}
                        title={t("common.askAi")}
                        aria-label={`${t("common.askAi")} ${displayName}`}
                        className="flex h-6 w-6 items-center justify-center opacity-0 group-hover:opacity-100 hover:bg-[var(--selected)]"
                        style={{ color: "var(--accent-text)" }}
                      >
                        <MessageCircleQuestion
                          className="h-3.5 w-3.5"
                          aria-hidden="true"
                        />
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
  privacyMask: boolean;
  deleting: boolean;
  onDrillIn: (path: string) => void;
  onOpenPath: (path: string) => void;
  onDeleteTarget: (path: string, permanent: boolean) => void;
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
      privacyMask,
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
    const { locale, t } = useI18n();
    const [confirming, setConfirming] = useState(false);
    const [oneTimePermanent, setOneTimePermanent] = useState(false);

    useEffect(() => {
      setConfirming(false);
      setOneTimePermanent(false);
    }, [target?.path]);

    const displayPath = target
      ? privacyMask
        ? maskFileSystemPath(target.path)
        : target.path
      : "";
    const displayName = target
      ? privacyMask
        ? displayPath.split("\\").filter(Boolean).pop() ?? target.name
        : target.name
      : "";

    return (
      <aside
        ref={ref}
        aria-label={t("space.rightAria")}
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
            {t("space.rightTitle")}
          </span>
          <div data-tauri-drag-region className="flex-1 self-stretch" />
          <WindowControls />
        </header>

        <div className="atlas-scroll flex-1 space-y-4 overflow-y-auto px-4 py-4 text-[12.5px]">
          {!target ? (
            <div style={{ color: "var(--muted)" }}>{t("space.rightEmpty")}</div>
          ) : (
            <div className="space-y-4">
              <div>
                <div className="text-[14px] font-semibold">{displayName}</div>
                <div
                  className="font-mono-code mt-1 break-all text-[11px]"
                  style={{ color: "var(--muted)" }}
                >
                  {displayPath}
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
                    {t("space.sizeLabel")}
                  </div>
                  <div className="mt-0.5 text-[15px] font-semibold tabular-nums">
                    {formatBytes(target.bytes)}
                  </div>
                </div>
                <div>
                  <div className="text-[11px]" style={{ color: "var(--muted)" }}>
                    {t("space.mtimeLabel")}
                  </div>
                  <div className="mt-0.5 text-[13px] tabular-nums">
                    {formatObservedTime(target.mtimeS, locale)}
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
                    <span>{t("space.drillIn")}</span>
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
                    <span>{t("space.openLocation")}</span>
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
                    <span>{t("common.whitelist")}</span>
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
                    {t("space.protectedNote")}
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
                      {t("space.deleteConfirm", {
                        name: displayName,
                        size: formatBytes(target.bytes),
                        mode: oneTimePermanent
                          ? t("studio.verbPermanent")
                          : t("studio.verbRecycle"),
                      })}
                    </div>
                    <label
                      className="flex cursor-pointer items-start gap-2 text-[11.5px]"
                      style={{
                        color: oneTimePermanent
                          ? "var(--danger-text)"
                          : "var(--muted)",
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
                    <div className="flex gap-2">
                      <button
                        type="button"
                        onClick={() => {
                          setConfirming(false);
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
                        disabled={deleting}
                        onClick={() => {
                          const perm = oneTimePermanent;
                          setConfirming(false);
                          setOneTimePermanent(false);
                          onDeleteTarget(target.path, perm);
                        }}
                        className="h-8 flex-1 text-[12px] font-medium"
                        style={{
                          backgroundColor: "var(--danger-solid)",
                          color: "#fff",
                        }}
                      >
                        {deleting
                          ? t("space.deleting")
                          : t("space.confirmDelete")}
                      </button>
                    </div>
                  </div>
                ) : (
                  <button
                    type="button"
                    onClick={() => {
                      setOneTimePermanent(false);
                      setConfirming(true);
                    }}
                    className="flex h-8 w-full items-center justify-center gap-1.5 text-[12px] hover:bg-[var(--danger-bg)]"
                    style={{
                      border: "1px solid var(--hairline-strong)",
                      color: "var(--danger-text)",
                    }}
                  >
                    <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>{t("space.moveRecycle")}</span>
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
