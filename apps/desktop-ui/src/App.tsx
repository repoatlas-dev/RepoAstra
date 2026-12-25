import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  addScanRoot,
  addWhitelistEntry,
  analyzeDirectory,
  analyzeDriveMftTurbo,
  cancelChat,
  chatAgentTurn,
  cleanAppLeftovers,
  deleteAnalyzeTarget,
  deleteProject,
  executeActionItems,
  executeDeepCleanItems,
  getCachedAnalyze,
  getCachedDeepClean,
  getDefaultUserHome,
  getLlmSettings,
  getOptimizeOverview,
  getProtectedZones,
  getWorkspaceSnapshot,
  ghUploadProject,
  inspectProjectWorkspace,
  killProcessSafe,
  launchOfficialUninstaller,
  listAutoScanRoots,
  listInstalledApps,
  listLocalDrives,
  listScanRoots,
  listWhitelist,
  openProjectTarget,
  openRawPath,
  pickDirectory,
  removeScanRoot,
  removeWhitelistEntry,
  runOptimizeTask,
  sampleSystemStatus,
  saveLlmSettings,
  scanAppLeftovers,
  scanDeepClean,
  setStartupItemEnabled,
  startScan,
  subscribeEvents,
} from "./api/client";
import { ActionStudioPane } from "./components/ActionStudioPane";
import {
  AnalyzeCenterPane,
  AnalyzeRightPane,
  type AnalyzeSelectedTarget,
} from "./components/AnalyzeWorkspacePanes";
import { AppsCenterPane, AppsRightPane } from "./components/AppsWorkspacePanes";
import { ChatPane, type UiChatTurn } from "./components/ChatPane";
import { DeepCleanCenterPane } from "./components/DeepCleanCenterPane";
import { DeleteProjectDialog } from "./components/DeleteProjectDialog";
import { MaintenanceActionPane } from "./components/MaintenanceActionPane";
import {
  OptimizeCenterPane,
  OptimizeRightPane,
} from "./components/OptimizeWorkspacePanes";
import { ProjectRail, type RailSelection } from "./components/ProjectRail";
import { SettingsDialog } from "./components/SettingsDialog";
import { Splitter } from "./components/Splitter";
import {
  StatusCenterPane,
  StatusRightPane,
} from "./components/StatusWorkspacePanes";
import type {
  ActionItem,
  ActionItemOutcome,
  AiAppPick,
  AiTagProposal,
  AnalyzeSnapshot,
  AppLeftoverItem,
  DeepCleanCategoryId,
  DeepCleanItem,
  DeepCleanOutcome,
  DeepCleanSnapshot,
  DeleteProjectOptions,
  DriveInfo,
  DroppedContext,
  InstalledAppInfo,
  ListeningPortInfo,
  LlmSettings,
  OpenTarget,
  OptimizeOverview,
  OptimizeRunResult,
  ProcessMetric,
  ProjectWorkspaceDetail,
  ScanRoot,
  StartupItemInfo,
  SystemStatusSnapshot,
  WhitelistEntry,
  WorkspaceProjectSummary,
  WorkspaceSnapshot,
} from "./types/atlas";
import { useColorScheme } from "./utils/theme";

const DEFAULT_LEFT = 244;
const DEFAULT_RIGHT = 336;
const MIN_LEFT = 196;
const MIN_RIGHT = 264;
const MIN_CENTER = 360;

function readSavedNum(key: string, fallback: number, min: number): number {
  try {
    const v = Number(localStorage.getItem(key));
    return Number.isFinite(v) && v >= min ? v : fallback;
  } catch {
    return fallback;
  }
}

export function App() {
  const { pref, systemScheme, renderedScheme, setPref, toggleComfortScheme } =
    useColorScheme();

  const [snapshot, setSnapshot] = useState<WorkspaceSnapshot | null>(null);
  const [selection, setSelection] = useState<RailSelection | null>(null);
  const [detail, setDetail] = useState<ProjectWorkspaceDetail | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);

  const [deepClean, setDeepClean] = useState(false);
  const [isScanning, setIsScanning] = useState(false);
  const [warmupActive, setWarmupActive] = useState(false);
  const [executing, setExecuting] = useState(false);
  const [ghUploading, setGhUploading] = useState(false);
  const [deletingProject, setDeletingProject] = useState(false);
  const [deleteTarget, setDeleteTarget] =
    useState<WorkspaceProjectSummary | null>(null);
  const [lastOutcomes, setLastOutcomes] = useState<ActionItemOutcome[]>([]);

  const [chatsByKey, setChatsByKey] = useState<Record<string, UiChatTurn[]>>(
    {},
  );
  const [aiTaggedByKey, setAiTaggedByKey] = useState<
    Record<string, ActionItem[]>
  >({});
  const [chatBusy, setChatBusy] = useState(false);
  const [pendingDrops, setPendingDrops] = useState<DroppedContext[]>([]);

  const [settingsOpen, setSettingsOpen] = useState(false);
  const [settings, setSettings] = useState<LlmSettings>({
    provider: "codex_cli",
    base_url: "https://api.openai.com/v1",
    api_key: "",
    model: "gpt-4.1-mini",
    compact_model: "",
    permanent_delete: false,
    minimize_to_tray: false,
    auto_discover_projects: true,
  });
  const [scanRoots, setScanRoots] = useState<ScanRoot[]>([]);
  const [autoScanRoots, setAutoScanRoots] = useState<string[]>([]);
  const [whitelist, setWhitelist] = useState<WhitelistEntry[]>([]);
  const [protectedZones, setProtectedZones] = useState<string[]>([]);

  // P1 Deep Clean state (lazy scan on first visit + instant SQLite cache hydration)
  const [deepCleanSnap, setDeepCleanSnap] = useState<DeepCleanSnapshot | null>(
    null,
  );
  const [deepCleanScanning, setDeepCleanScanning] = useState(false);
  const [deepCleanCheckedIds, setDeepCleanCheckedIds] = useState<Set<string>>(
    () => new Set(),
  );
  const [deepCleanExecuting, setDeepCleanExecuting] = useState(false);
  const [deepCleanOutcomes, setDeepCleanOutcomes] = useState<
    DeepCleanOutcome[]
  >([]);
  const [advisorOpen, setAdvisorOpen] = useState(false);
  const [advisorLabel, setAdvisorLabel] = useState<string | null>(null);
  const [advisorContext, setAdvisorContext] = useState<string>("");
  const [advisorTurns, setAdvisorTurns] = useState<UiChatTurn[]>([]);
  const [advisorBusy, setAdvisorBusy] = useState(false);
  const advisorTurnsRef = useRef(advisorTurns);
  advisorTurnsRef.current = advisorTurns;

  // P2 Space Analyzer state
  const [drives, setDrives] = useState<DriveInfo[]>([]);
  const [userHome, setUserHome] = useState<string>("");
  const [analyzeRoot, setAnalyzeRoot] = useState<string>("");
  const [analyzeSnap, setAnalyzeSnap] = useState<AnalyzeSnapshot | null>(null);
  const [analyzeScanning, setAnalyzeScanning] = useState(false);
  const [mftScanning, setMftScanning] = useState(false);
  const [analyzeTarget, setAnalyzeTarget] =
    useState<AnalyzeSelectedTarget | null>(null);
  const [analyzeDeleting, setAnalyzeDeleting] = useState(false);
  const analyzeReqSeqRef = useRef(0);

  // P2 Live Status state (strictly polled only while on `status` tab)
  const [statusSnap, setStatusSnap] = useState<SystemStatusSnapshot | null>(
    null,
  );
  const [cpuHistory, setCpuHistory] = useState<number[]>([]);

  // P3 Apps Uninstaller state
  const [installedApps, setInstalledApps] = useState<InstalledAppInfo[]>([]);
  const [appsLoading, setAppsLoading] = useState(false);
  const [appsLoadedOnce, setAppsLoadedOnce] = useState(false);
  const [selectedApp, setSelectedApp] = useState<InstalledAppInfo | null>(null);
  const [checkedAppIds, setCheckedAppIds] = useState<Set<string>>(
    () => new Set(),
  );
  const [aiAppPicksById, setAiAppPicksById] = useState<
    Record<string, AiAppPick>
  >({});
  const [appsAdvisorTurns, setAppsAdvisorTurns] = useState<UiChatTurn[]>([]);
  const [appsAdvisorBusy, setAppsAdvisorBusy] = useState(false);
  const appsAdvisorTurnsRef = useRef(appsAdvisorTurns);
  appsAdvisorTurnsRef.current = appsAdvisorTurns;
  const [appLeftovers, setAppLeftovers] = useState<AppLeftoverItem[]>([]);
  const [leftoversScanning, setLeftoversScanning] = useState(false);
  const [leftoversCleaning, setLeftoversCleaning] = useState(false);

  // P3 System Optimize state
  const [optimizeOverview, setOptimizeOverview] =
    useState<OptimizeOverview | null>(null);
  const [optimizeLoading, setOptimizeLoading] = useState(false);
  const [runningTaskId, setRunningTaskId] = useState<string | null>(null);
  const [togglingStartupId, setTogglingStartupId] = useState<string | null>(
    null,
  );
  const [optimizeRunLog, setOptimizeRunLog] = useState<OptimizeRunResult[]>([]);

  const [toast, setToast] = useState<{
    tone: "info" | "ok" | "err";
    msg: string;
  } | null>(null);

  const leftRailRef = useRef<HTMLElement>(null);
  const rightStudioRef = useRef<HTMLElement>(null);
  const [leftWidth, setLeftWidth] = useState(() =>
    readSavedNum("atlas.leftWidth", DEFAULT_LEFT, MIN_LEFT),
  );
  const [rightWidth, setRightWidth] = useState(() =>
    readSavedNum("atlas.rightWidth", DEFAULT_RIGHT, MIN_RIGHT),
  );

  useEffect(() => {
    try {
      localStorage.setItem("atlas.leftWidth", String(leftWidth));
      localStorage.setItem("atlas.rightWidth", String(rightWidth));
    } catch {
      /* ignore */
    }
  }, [leftWidth, rightWidth]);

  useEffect(() => {
    if (!toast) return;
    const t = window.setTimeout(() => setToast(null), 4200);
    return () => window.clearTimeout(t);
  }, [toast]);

  const notify = useCallback((tone: "info" | "ok" | "err", msg: string) => {
    setToast({ tone, msg });
  }, []);

  const scopeKey = useMemo(() => {
    if (!selection) return "none";
    if (selection.kind === "project") return `project:${selection.projectId}`;
    return selection.kind;
  }, [selection]);

  const loadSnapshot = useCallback(async () => {
    try {
      const [snap, roots, autoRoots, cfg, cachedDc, wl, zones] = await Promise.all([
        getWorkspaceSnapshot(),
        listScanRoots(),
        listAutoScanRoots(),
        getLlmSettings(),
        getCachedDeepClean(),
        listWhitelist(),
        getProtectedZones(),
      ]);
      setSnapshot(snap);
      setScanRoots(roots);
      setAutoScanRoots(autoRoots);
      setSettings(cfg);
      setWhitelist(wl);
      setProtectedZones(zones);
      if (cachedDc) {
        setDeepCleanSnap((prev) => prev ?? cachedDc);
      }
      setSelection((prev) => {
        if (
          prev?.kind === "project" &&
          snap.projects.some((p) => p.project.id === prev.projectId)
        ) {
          return prev;
        }
        if (
          prev?.kind === "global_cleanup" ||
          prev?.kind === "standalone_conversations" ||
          prev?.kind === "orphan_clones" ||
          prev?.kind === "deep_clean" ||
          prev?.kind === "analyze" ||
          prev?.kind === "apps" ||
          prev?.kind === "optimize" ||
          prev?.kind === "status"
        ) {
          return prev;
        }
        if (snap.projects.length > 0) {
          return { kind: "project", projectId: snap.projects[0].project.id };
        }
        return { kind: "standalone_conversations" };
      });
    } catch (err) {
      notify("err", `加载工作区失败：${err}`);
    }
  }, [notify]);

  const warmupRefreshTimerRef = useRef<number | null>(null);
  const scheduleWarmupSnapshotRefresh = useCallback(
    (immediate: boolean) => {
      if (immediate) {
        if (warmupRefreshTimerRef.current != null) {
          window.clearTimeout(warmupRefreshTimerRef.current);
          warmupRefreshTimerRef.current = null;
        }
        void loadSnapshot();
        return;
      }
      if (warmupRefreshTimerRef.current == null) {
        warmupRefreshTimerRef.current = window.setTimeout(() => {
          warmupRefreshTimerRef.current = null;
          void loadSnapshot();
        }, 350);
      }
    },
    [loadSnapshot],
  );

  useEffect(() => {
    let alive = true;
    subscribeEvents((ev) => {
      if (!alive) return;
      if (ev.type === "scan_started") setIsScanning(true);
      if (ev.type === "scan_finished") {
        setIsScanning(false);
        void loadSnapshot();
      }
      if (ev.type === "scan_failed") {
        setIsScanning(false);
        notify("err", ev.error);
      }
      if (ev.type === "db_revision_changed") {
        void loadSnapshot();
      }
      if (ev.type === "warmup_progress") {
        setWarmupActive(ev.active);
        scheduleWarmupSnapshotRefresh(!ev.active);
      }
    }).catch(() => {});
    void loadSnapshot();
    return () => {
      alive = false;
      if (warmupRefreshTimerRef.current != null) {
        window.clearTimeout(warmupRefreshTimerRef.current);
        warmupRefreshTimerRef.current = null;
      }
    };
  }, [loadSnapshot, notify, scheduleWarmupSnapshotRefresh]);

  const detailReqSeqRef = useRef(0);
  const refreshProjectDetail = useCallback(
    async (projectId: string, deep: boolean) => {
      const seq = ++detailReqSeqRef.current;
      setDetailLoading(true);
      try {
        const res = await inspectProjectWorkspace(projectId, deep);
        if (detailReqSeqRef.current === seq) {
          setDetail(res);
        }
      } catch (err) {
        if (detailReqSeqRef.current === seq) {
          notify("err", `读取项目详情失败：${err}`);
        }
      } finally {
        if (detailReqSeqRef.current === seq) {
          setDetailLoading(false);
        }
      }
    },
    [notify],
  );

  useEffect(() => {
    setLastOutcomes([]);
    if (selection?.kind === "project") {
      setDetail((prev) =>
        prev?.summary.project.id === selection.projectId ? prev : null,
      );
      void refreshProjectDetail(selection.projectId, deepClean);
    } else {
      detailReqSeqRef.current += 1;
      setDetail(null);
      setDetailLoading(false);
    }
  }, [selection, deepClean, refreshProjectDetail]);

  const mergedActions: ActionItem[] = useMemo(() => {
    const base = selection?.kind === "project" ? (detail?.actions ?? []) : [];
    const aiExtras = aiTaggedByKey[scopeKey] ?? [];
    if (aiExtras.length === 0) return base;

    const map = new Map<string, ActionItem>();
    for (const item of base) map.set(item.id, item);
    for (const aiItem of aiExtras) {
      const prev = map.get(aiItem.id);
      if (prev) {
        map.set(aiItem.id, {
          ...prev,
          tier: aiItem.tier,
          reason: aiItem.reason || prev.reason,
          source: "llm",
          default_checked: aiItem.tier === "safe",
        });
      } else {
        map.set(aiItem.id, aiItem);
      }
    }
    return [...map.values()];
  }, [selection, detail, aiTaggedByKey, scopeKey]);

  const mergeTagsIntoScope = useCallback(
    (key: string, tags: AiTagProposal[]) => {
      const mapped: ActionItem[] = tags.map((t) => ({
        id: t.id,
        tier: t.tier,
        action_type: t.action_type,
        title: t.title,
        reason: t.reason,
        bytes: null,
        risk_note: t.tier === "review" ? "AI 打标待确认" : null,
        target_path: null,
        branch_ref: null,
        branch_oid: null,
        conversation_ids: t.conversation_ids ?? [],
        source: "llm",
        default_checked: t.tier === "safe",
      }));
      setAiTaggedByKey((prev) => {
        const cur = prev[key] ?? [];
        const byId = new Map(cur.map((x) => [x.id, x]));
        for (const m of mapped) byId.set(m.id, m);
        return { ...prev, [key]: [...byId.values()] };
      });
    },
    [],
  );

  const chatsRef = useRef(chatsByKey);
  chatsRef.current = chatsByKey;

  const handleSendMessage = useCallback(
    async (text: string) => {
      if (chatBusy) return;
      const key = scopeKey;
      const userTurn: UiChatTurn = {
        id: `u-${Date.now()}`,
        role: "user",
        content: text,
      };
      const asstId = `a-${Date.now() + 1}`;
      const asstTurn: UiChatTurn = {
        id: asstId,
        role: "assistant",
        content: "",
        streaming: true,
      };

      const prevTurns = chatsRef.current[key] ?? [];
      const historyForApi = [...prevTurns, userTurn]
        .filter((t) => !t.error)
        .slice(-12)
        .map((t) => ({ role: t.role, content: t.content }));

      setChatsByKey((prev) => ({
        ...prev,
        [key]: [...(prev[key] ?? []), userTurn, asstTurn],
      }));
      setPendingDrops([]);
      setChatBusy(true);

      const patchAsst = (fn: (t: UiChatTurn) => UiChatTurn) => {
        setChatsByKey((prev) => ({
          ...prev,
          [key]: (prev[key] ?? []).map((t) => (t.id === asstId ? fn(t) : t)),
        }));
      };

      try {
        await chatAgentTurn(
          {
            projectId:
              selection?.kind === "project" ? selection.projectId : null,
            standaloneMode: selection?.kind === "standalone_conversations",
            globalMode: selection?.kind === "global_cleanup",
            deepClean,
            messages: historyForApi,
          },
          (ev) => {
            if (ev.type === "delta") {
              patchAsst((t) => ({ ...t, content: t.content + ev.text }));
            } else if (ev.type === "tags_proposed") {
              mergeTagsIntoScope(key, ev.tags);
              patchAsst((t) => ({
                ...t,
                tagsAppliedCount:
                  (t.tagsAppliedCount ?? 0) + ev.tags.length,
              }));
            } else if (ev.type === "gh_upload_started") {
              patchAsst((t) => ({ ...t, ghUploading: true }));
            } else if (ev.type === "gh_upload_finished") {
              patchAsst((t) => ({
                ...t,
                ghUploading: false,
                ghResult: ev.result,
              }));
              if (ev.result.ok && selection?.kind === "project") {
                void refreshProjectDetail(selection.projectId, deepClean);
              }
            } else if (ev.type === "error") {
              patchAsst((t) => ({
                ...t,
                streaming: false,
                error: ev.message,
              }));
            } else if (ev.type === "done") {
              patchAsst((t) => ({ ...t, streaming: false }));
            }
          },
        );
      } catch (err) {
        patchAsst((t) => ({
          ...t,
          streaming: false,
          error: String(err),
        }));
      } finally {
        patchAsst((t) => ({ ...t, streaming: false }));
        setChatBusy(false);
      }
    },
    [
      chatBusy,
      scopeKey,
      selection,
      deepClean,
      mergeTagsIntoScope,
      refreshProjectDetail,
    ],
  );

  const handleQuickAskItem = useCallback(
    (ctx: DroppedContext, autoSend = false) => {
      if (autoSend) {
        void handleSendMessage(ctx.promptHint);
        return;
      }
      setPendingDrops((prev) =>
        prev.some((d) => d.id === ctx.id) ? prev : [...prev, ctx],
      );
    },
    [handleSendMessage],
  );

  const handleExecuteItems = async (
    items: ActionItem[],
    forcePermanent = false,
  ) => {
    setExecuting(true);
    try {
      const pid = selection?.kind === "project" ? selection.projectId : null;
      const outcomes = await executeActionItems(pid, items, {
        permanent_delete: forcePermanent || settings.permanent_delete,
      });
      setLastOutcomes(outcomes);
      const okCount = outcomes.filter((o) => o.ok).length;
      const failCount = outcomes.length - okCount;
      notify(
        failCount > 0 ? "err" : "ok",
        failCount > 0
          ? `完成 ${okCount} 项，失败 ${failCount} 项`
          : `已清理 ${okCount} 项`,
      );
      await loadSnapshot();
      if (selection?.kind === "project") {
        await refreshProjectDetail(selection.projectId, deepClean);
      }
    } catch (err) {
      notify("err", `执行失败：${err}`);
    } finally {
      setExecuting(false);
    }
  };

  const handleConfirmDeleteProject = async (
    projectId: string,
    options: DeleteProjectOptions,
  ) => {
    setDeletingProject(true);
    try {
      const res = await deleteProject(projectId, options);
      setDeleteTarget(null);
      notify(
        res.warnings.length > 0 ? "info" : "ok",
        res.warnings.length > 0
          ? `${res.message}（${res.warnings[0]}）`
          : res.message,
      );
      if (selection?.kind === "project" && selection.projectId === projectId) {
        setDetail(null);
      }
      await loadSnapshot();
    } catch (err) {
      notify("err", `删除项目失败：${err}`);
    } finally {
      setDeletingProject(false);
    }
  };

  const handleDirectGhUpload = async (visibility: "private" | "public") => {
    if (selection?.kind !== "project") return;
    setGhUploading(true);
    try {
      const res = await ghUploadProject(selection.projectId, visibility);
      notify(res.ok ? "ok" : "err", res.message);
      await refreshProjectDetail(selection.projectId, deepClean);
    } catch (err) {
      notify("err", String(err));
    } finally {
      setGhUploading(false);
    }
  };

  const handleScan = async () => {
    setIsScanning(true);
    try {
      await startScan();
      await loadSnapshot();
      if (selection?.kind === "project") {
        await refreshProjectDetail(selection.projectId, deepClean);
      }
      notify("ok", "扫描完成");
    } catch (err) {
      notify("err", `扫描失败：${err}`);
    } finally {
      setIsScanning(false);
    }
  };

  const handleOpenTarget = async (target: OpenTarget) => {
    if (selection?.kind !== "project") return;
    try {
      const res = await openProjectTarget(selection.projectId, target);
      notify("info", `已通过 ${res.launched} 打开`);
    } catch (err) {
      notify("err", String(err));
    }
  };

  const handleAddRoot = async () => {
    const picked = await pickDirectory("选择要扫描的本地代码目录");
    if (!picked) return;
    const label = picked.split(/[\\/]/).filter(Boolean).pop() ?? picked;
    const updated = await addScanRoot(picked, label);
    setScanRoots(updated);
    listAutoScanRoots().then(setAutoScanRoots).catch(() => {});
    notify("ok", `已添加目录 ${label}`);
    void handleScan();
  };

  const handleRemoveRoot = async (id: number) => {
    const updated = await removeScanRoot(id);
    setScanRoots(updated);
    listAutoScanRoots().then(setAutoScanRoots).catch(() => {});
    notify("info", "已移除扫描目录");
  };

  const selectedSummary = useMemo(() => {
    if (selection?.kind !== "project" || !snapshot) return null;
    return (
      snapshot.projects.find((p) => p.project.id === selection.projectId) ??
      null
    );
  }, [selection, snapshot]);

  // Sync default-checked Safe items whenever a new Deep Clean snapshot arrives
  const applyDeepCleanSnapshot = useCallback((next: DeepCleanSnapshot) => {
    setDeepCleanSnap(next);
    setDeepCleanCheckedIds(
      new Set(
        next.items
          .filter(
            (it) =>
              it.default_checked &&
              !it.whitelisted &&
              it.action_kind !== "advisory_only",
          )
          .map((it) => it.id),
      ),
    );
  }, []);

  const handleRunDeepCleanScan = useCallback(async () => {
    setDeepCleanScanning(true);
    setDeepCleanOutcomes([]);
    try {
      const res = await scanDeepClean();
      applyDeepCleanSnapshot(res);
    } catch (err) {
      notify("err", `深度清理扫描失败：${err}`);
    } finally {
      setDeepCleanScanning(false);
    }
  }, [applyDeepCleanSnapshot, notify]);

  // Lazy-on-visit: entering `深度清理` scans automatically if no cached snapshot exists
  useEffect(() => {
    if (selection?.kind === "deep_clean") {
      if (!deepCleanSnap && !deepCleanScanning) {
        void handleRunDeepCleanScan();
      } else if (deepCleanSnap && deepCleanCheckedIds.size === 0) {
        applyDeepCleanSnapshot(deepCleanSnap);
      }
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selection?.kind]);

  const handleToggleDeepCleanItem = (id: string) => {
    setDeepCleanCheckedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const handleToggleCategorySafe = (category: DeepCleanCategoryId) => {
    if (!deepCleanSnap) return;
    const targets = deepCleanSnap.items.filter(
      (it) =>
        it.category === category &&
        !it.whitelisted &&
        it.tier === "safe" &&
        it.action_kind !== "advisory_only",
    );
    const allChecked =
      targets.length > 0 && targets.every((t) => deepCleanCheckedIds.has(t.id));
    setDeepCleanCheckedIds((prev) => {
      const next = new Set(prev);
      for (const t of targets) {
        if (allChecked) next.delete(t.id);
        else next.add(t.id);
      }
      return next;
    });
  };

  const handleExecuteDeepClean = async (
    items: DeepCleanItem[],
    forcePermanent: boolean,
  ) => {
    setDeepCleanExecuting(true);
    try {
      const res = await executeDeepCleanItems(
        items,
        forcePermanent || settings.permanent_delete,
      );
      setDeepCleanOutcomes(res);
      const okCount = res.filter((o) => o.ok).length;
      const failCount = res.length - okCount;
      notify(
        failCount > 0 ? "err" : "ok",
        failCount > 0
          ? `完成 ${okCount} 项，失败 ${failCount} 项`
          : `已清理 ${okCount} 项`,
      );
      const refreshed = await scanDeepClean();
      applyDeepCleanSnapshot(refreshed);
    } catch (err) {
      notify("err", `深度清理执行失败：${err}`);
    } finally {
      setDeepCleanExecuting(false);
    }
  };

  const handleToggleDeepCleanWhitelist = async (item: DeepCleanItem) => {
    if (!item.path) return;
    try {
      if (item.whitelisted) {
        const nextWl = await removeWhitelistEntry(item.path);
        setWhitelist(nextWl);
        notify("info", `已从白名单移出：${item.title}`);
      } else {
        await addWhitelistEntry(item.path, item.title);
        const nextWl = await listWhitelist();
        setWhitelist(nextWl);
        notify("ok", `已加入白名单：${item.title}`);
      }
      const cached = await getCachedDeepClean();
      if (cached) applyDeepCleanSnapshot(cached);
    } catch (err) {
      notify("err", `更新白名单失败：${err}`);
    }
  };

  const handleAddWhitelistPathFromProject = async (
    displayPath: string,
    label: string,
  ) => {
    try {
      await addWhitelistEntry(displayPath, label);
      setWhitelist(await listWhitelist());
      notify("ok", `已加入白名单：${label}`);
      await loadSnapshot();
      if (selection?.kind === "project") {
        await refreshProjectDetail(selection.projectId, deepClean);
      }
    } catch (err) {
      notify("err", `加入白名单失败：${err}`);
    }
  };

  const handleAddWhitelistDir = async () => {
    const picked = await pickDirectory("选择要加入白名单的目录（以后永远跳过清理）");
    if (!picked) return;
    const label = picked.split(/[\\/]/).filter(Boolean).pop() ?? picked;
    await addWhitelistEntry(picked, label);
    setWhitelist(await listWhitelist());
    notify("ok", `已将 ${label} 加入白名单`);
    const cached = await getCachedDeepClean();
    if (cached) applyDeepCleanSnapshot(cached);
    await loadSnapshot();
  };

  const handleRemoveWhitelist = async (pathKey: string) => {
    const nextWl = await removeWhitelistEntry(pathKey);
    setWhitelist(nextWl);
    notify("info", "已从白名单移出");
    const cached = await getCachedDeepClean();
    if (cached) applyDeepCleanSnapshot(cached);
    await loadSnapshot();
  };

  const sendAdvisorPrompt = useCallback(
    async (question: string, ctxOverride?: string) => {
      if (advisorBusy) return;
      const ctx = ctxOverride ?? advisorContext;
      const uTurn: UiChatTurn = {
        id: `adv-u-${Date.now()}`,
        role: "user",
        content: question,
      };
      const aId = `adv-a-${Date.now() + 1}`;
      const aTurn: UiChatTurn = {
        id: aId,
        role: "assistant",
        content: "",
        streaming: true,
      };
      const history = [...advisorTurnsRef.current, uTurn]
        .filter((t) => !t.error)
        .slice(-8)
        .map((t) => ({ role: t.role, content: t.content }));

      setAdvisorTurns((prev) => [...prev, uTurn, aTurn]);
      setAdvisorBusy(true);

      const patch = (fn: (t: UiChatTurn) => UiChatTurn) => {
        setAdvisorTurns((prev) =>
          prev.map((t) => (t.id === aId ? fn(t) : t)),
        );
      };

      try {
        await chatAgentTurn(
          {
            projectId: null,
            standaloneMode: false,
            globalMode: false,
            maintenanceContext:
              ctx ||
              "用户正在深度清理面板审查本机缓存、AI 工具残留、开发包缓存或安装包。",
            deepClean: false,
            messages: history,
          },
          (ev) => {
            if (ev.type === "delta") {
              patch((t) => ({ ...t, content: t.content + ev.text }));
            } else if (ev.type === "error") {
              patch((t) => ({ ...t, streaming: false, error: ev.message }));
            } else if (ev.type === "done") {
              patch((t) => ({ ...t, streaming: false }));
            }
          },
        );
      } catch (err) {
        patch((t) => ({ ...t, streaming: false, error: String(err) }));
      } finally {
        patch((t) => ({ ...t, streaming: false }));
        setAdvisorBusy(false);
      }
    },
    [advisorBusy, advisorContext],
  );

  const openAdvisorWithContext = useCallback(
    (label: string, ctx: string, question: string) => {
      setAdvisorOpen(true);
      setAdvisorLabel(label);
      setAdvisorContext(ctx);
      setAdvisorTurns([]);
      void sendAdvisorPrompt(question, ctx);
    },
    [sendAdvisorPrompt],
  );

  const handleAskAiDeepCleanItem = (item: DeepCleanItem) => {
    const ctx = [
      `分类：${item.category} / ${item.group}`,
      `名称：${item.title}`,
      `路径：${item.path || "(Windows 回收站)"}`,
      `体积：${item.bytes} 字节（约 ${item.file_count} 个文件，闲置 ${item.stale_days} 天）`,
      `当前分级：${item.tier}（${item.reason}）`,
    ].join("\n");
    openAdvisorWithContext(
      item.title,
      ctx,
      `请帮我判断「${item.title}」能不能放心清理？删掉之后有什么影响？`,
    );
  };

  // --- P2 Space Analyzer handlers ---
  const loadAnalyzePath = useCallback(
    async (root: string, forceRescan = false) => {
      const trimmed = root.trim();
      if (!trimmed) return;
      const seq = ++analyzeReqSeqRef.current;
      setAnalyzeRoot(trimmed);
      setAnalyzeTarget(null);
      if (!forceRescan) {
        try {
          const cached = await getCachedAnalyze(trimmed);
          if (analyzeReqSeqRef.current !== seq) return;
          if (cached) {
            setAnalyzeSnap(cached);
            return;
          }
        } catch {
          /* fall through to fresh scan */
        }
      }
      setAnalyzeScanning(true);
      try {
        const res = await analyzeDirectory(trimmed);
        if (analyzeReqSeqRef.current === seq) {
          setAnalyzeSnap(res);
        }
      } catch (err) {
        if (analyzeReqSeqRef.current === seq) {
          notify("err", `空间分析失败：${err}`);
        }
      } finally {
        if (analyzeReqSeqRef.current === seq) {
          setAnalyzeScanning(false);
        }
      }
    },
    [notify],
  );

  useEffect(() => {
    if (selection?.kind !== "analyze") return;
    let cancelled = false;
    void (async () => {
      try {
        let nextDrives = drives;
        let nextHome = userHome;
        if (nextDrives.length === 0 || !nextHome) {
          const [dList, home] = await Promise.all([
            listLocalDrives(),
            getDefaultUserHome(),
          ]);
          if (cancelled) return;
          nextDrives = dList;
          nextHome = home;
          setDrives(dList);
          setUserHome(home);
        }
        if (!analyzeRoot && !analyzeSnap && !analyzeScanning) {
          const initial = nextHome || nextDrives[0]?.root || "";
          if (initial) {
            await loadAnalyzePath(initial, false);
          }
        }
      } catch (err) {
        if (!cancelled) notify("err", `读取磁盘列表失败：${err}`);
      }
    })();
    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selection?.kind]);

  const handlePickAnalyzeDir = async () => {
    const picked = await pickDirectory("选择要分析空间占用的目录");
    if (!picked) return;
    await loadAnalyzePath(picked, false);
  };

  const handleRunMftTurbo = async (driveLetter: string) => {
    const seq = ++analyzeReqSeqRef.current;
    setMftScanning(true);
    setAnalyzeTarget(null);
    try {
      const res = await analyzeDriveMftTurbo(
        driveLetter,
        analyzeRoot || undefined,
      );
      if (analyzeReqSeqRef.current === seq) {
        setAnalyzeRoot(res.root_path);
        setAnalyzeSnap(res);
        notify("ok", `${driveLetter}: 盘 MFT 极速扫描完成（${res.scan_duration_ms}ms）`);
      }
    } catch (err) {
      if (analyzeReqSeqRef.current === seq) {
        notify("err", `MFT 极速扫描未完成：${err}`);
      }
    } finally {
      if (analyzeReqSeqRef.current === seq) {
        setMftScanning(false);
      }
    }
  };

  const handleDeleteAnalyzeTarget = async (path: string) => {
    setAnalyzeDeleting(true);
    try {
      const msg = await deleteAnalyzeTarget(path, settings.permanent_delete);
      notify("ok", msg);
      setAnalyzeTarget(null);
      if (analyzeRoot) {
        await loadAnalyzePath(analyzeRoot, true);
      }
    } catch (err) {
      notify("err", `删除失败：${err}`);
    } finally {
      setAnalyzeDeleting(false);
    }
  };

  const handleWhitelistRawPath = async (path: string, label: string) => {
    try {
      await addWhitelistEntry(path, label);
      setWhitelist(await listWhitelist());
      notify("ok", `已加入白名单：${label}`);
      if (analyzeRoot && selection?.kind === "analyze") {
        await loadAnalyzePath(analyzeRoot, true);
      }
    } catch (err) {
      notify("err", `加入白名单失败：${err}`);
    }
  };

  const handleAskAiAnalyzeTarget = (target: AnalyzeSelectedTarget) => {
    const ctx = [
      `模块：空间分析`,
      `名称：${target.name}（${target.isDir ? "文件夹" : "文件"}）`,
      `路径：${target.path}`,
      `占用空间：${target.bytes} 字节（约 ${target.fileCount} 个文件）`,
      `受红线保护：${target.protected ? "是" : "否"}`,
    ].join("\n");
    openAdvisorWithContext(
      target.name,
      ctx,
      `请帮我判断「${target.name}」这个${target.isDir ? "目录" : "文件"}是什么用途？能不能删除？`,
    );
  };

  // --- P2 Live Status handlers (strictly active ONLY on `status` tab) ---
  const refreshStatusOnce = useCallback(async () => {
    try {
      const s = await sampleSystemStatus();
      setStatusSnap(s);
      setCpuHistory((prev) => [...prev.slice(-29), s.cpu_usage_pct]);
    } catch (err) {
      notify("err", `采样系统状态失败：${err}`);
    }
  }, [notify]);

  useEffect(() => {
    if (selection?.kind !== "status") return;
    let alive = true;
    const poll = async () => {
      try {
        const s = await sampleSystemStatus();
        if (!alive) return;
        setStatusSnap(s);
        setCpuHistory((prev) => [...prev.slice(-29), s.cpu_usage_pct]);
      } catch {
        /* ignore transient poll error */
      }
    };
    void poll();
    const timer = window.setInterval(() => void poll(), 2000);
    return () => {
      alive = false;
      window.clearInterval(timer);
    };
  }, [selection?.kind]);

  const handleKillProcess = async (pid: number, label: string) => {
    try {
      const msg = await killProcessSafe(pid);
      notify("ok", `${label}：${msg}`);
      await refreshStatusOnce();
    } catch (err) {
      notify("err", `结束进程失败：${err}`);
    }
  };

  const handleJumpAnalyzeDrive = (driveRoot: string) => {
    setSelection({ kind: "analyze" });
    void loadAnalyzePath(driveRoot, false);
  };

  const handleAskAiProcess = (proc: ProcessMetric) => {
    const ctx = [
      `模块：实时状态（进程）`,
      `进程：${proc.name} (PID ${proc.pid})`,
      `内存占用：${proc.rss_bytes} 字节`,
      `可执行路径：${proc.exe_path || "(系统隐藏或权限受限)"}`,
    ].join("\n");
    openAdvisorWithContext(
      `${proc.name} (${proc.pid})`,
      ctx,
      `请问进程「${proc.name}」（PID ${proc.pid}）是干什么的？结束它有没有风险？`,
    );
  };

  const handleAskAiPort = (port: ListeningPortInfo) => {
    const ctx = [
      `模块：实时状态（监听端口）`,
      `端口：:${port.port} (${port.local_addr})`,
      `占用进程：${port.process_name} (PID ${port.pid})`,
      `可执行路径：${port.exe_path || "(未知)"}`,
    ].join("\n");
    openAdvisorWithContext(
      `:${port.port} ${port.process_name}`,
      ctx,
      `端口 :${port.port} 被「${port.process_name}」(PID ${port.pid}) 占用了，可以安全释放吗？`,
    );
  };

  // --- P3 Apps Uninstaller handlers ---
  const loadInstalledApps = useCallback(async () => {
    setAppsLoading(true);
    try {
      const list = await listInstalledApps();
      setInstalledApps(list);
      setAppsLoadedOnce(true);
    } catch (err) {
      notify("err", `读取已安装应用失败：${err}`);
    } finally {
      setAppsLoading(false);
    }
  }, [notify]);

  useEffect(() => {
    if (selection?.kind === "apps" && !appsLoadedOnce && !appsLoading) {
      void loadInstalledApps();
    }
  }, [selection?.kind, appsLoadedOnce, appsLoading, loadInstalledApps]);

  const handleSelectApp = (app: InstalledAppInfo) => {
    setSelectedApp(app);
    setAppLeftovers([]);
  };

  const handleLaunchUninstaller = async (app: InstalledAppInfo) => {
    try {
      const msg = await launchOfficialUninstaller(app);
      notify("info", msg);
    } catch (err) {
      notify("err", `启动卸载程序失败：${err}`);
    }
  };

  const handleScanAppLeftovers = async (app: InstalledAppInfo) => {
    setLeftoversScanning(true);
    try {
      const items = await scanAppLeftovers(app);
      setAppLeftovers(items);
      notify(
        "info",
        items.length > 0
          ? `发现 ${items.length} 个关联目录/残留项`
          : "未在常见目录中发现残留项",
      );
    } catch (err) {
      notify("err", `扫描残留失败：${err}`);
    } finally {
      setLeftoversScanning(false);
    }
  };

  const handleCleanAppLeftovers = async (paths: string[]) => {
    if (paths.length === 0) return;
    setLeftoversCleaning(true);
    try {
      const res = await cleanAppLeftovers(paths, settings.permanent_delete);
      const okCount = res.filter(([, ok]) => ok).length;
      const failCount = res.length - okCount;
      notify(
        failCount > 0 ? "err" : "ok",
        failCount > 0
          ? `已清理 ${okCount} 项，失败 ${failCount} 项`
          : `已清理 ${okCount} 个残留项`,
      );
      if (selectedApp) {
        await handleScanAppLeftovers(selectedApp);
      }
    } catch (err) {
      notify("err", `清理残留失败：${err}`);
    } finally {
      setLeftoversCleaning(false);
    }
  };

  const handleToggleCheckApp = (appId: string) => {
    setCheckedAppIds((prev) => {
      const next = new Set(prev);
      if (next.has(appId)) next.delete(appId);
      else next.add(appId);
      return next;
    });
  };

  const handleClearCheckedApps = () => {
    setCheckedAppIds(new Set());
  };

  const sendAppsAdvisorPrompt = useCallback(
    async (question: string) => {
      if (appsAdvisorBusy || installedApps.length === 0) return;
      const uTurn: UiChatTurn = {
        id: `apps-u-${Date.now()}`,
        role: "user",
        content: question,
      };
      const aId = `apps-a-${Date.now() + 1}`;
      const aTurn: UiChatTurn = {
        id: aId,
        role: "assistant",
        content: "",
        streaming: true,
      };
      const history = [...appsAdvisorTurnsRef.current, uTurn]
        .filter((t) => !t.error)
        .slice(-8)
        .map((t) => ({ role: t.role, content: t.content }));

      setAppsAdvisorTurns((prev) => [...prev, uTurn, aTurn]);
      setAppsAdvisorBusy(true);

      const patch = (fn: (t: UiChatTurn) => UiChatTurn) => {
        setAppsAdvisorTurns((prev) =>
          prev.map((t) => (t.id === aId ? fn(t) : t)),
        );
      };

      try {
        await chatAgentTurn(
          {
            projectId: null,
            standaloneMode: false,
            globalMode: false,
            appsContext: installedApps,
            deepClean: false,
            messages: history,
          },
          (ev) => {
            if (ev.type === "delta") {
              patch((t) => ({ ...t, content: t.content + ev.text }));
            } else if (ev.type === "app_picks_proposed") {
              setAiAppPicksById((prev) => {
                const next = { ...prev };
                for (const p of ev.picks) {
                  next[p.app_id] = p;
                }
                return next;
              });
              setCheckedAppIds((prev) => {
                const next = new Set(prev);
                for (const p of ev.picks) {
                  next.add(p.app_id);
                }
                return next;
              });
              notify(
                "ok",
                `AI 已自动勾选 ${ev.picks.length} 款候选软件，请审阅后手动启动卸载`,
              );
            } else if (ev.type === "error") {
              patch((t) => ({ ...t, streaming: false, error: ev.message }));
            } else if (ev.type === "done") {
              patch((t) => ({ ...t, streaming: false }));
            }
          },
        );
      } catch (err) {
        patch((t) => ({ ...t, streaming: false, error: String(err) }));
      } finally {
        patch((t) => ({ ...t, streaming: false }));
        setAppsAdvisorBusy(false);
      }
    },
    [appsAdvisorBusy, installedApps, notify],
  );

  const handleAskAiApp = (app: InstalledAppInfo) => {
    void sendAppsAdvisorPrompt(
      `请评估软件「${app.name}」（发布者：${app.publisher || "未知"}，版本：${app.version || "-"}，id=${app.id}）是什么用途？如果建议卸载，请帮我自动勾选它。`,
    );
  };

  const handleAskAiLeftover = (item: AppLeftoverItem) => {
    void sendAppsAdvisorPrompt(
      `关联应用「${selectedApp?.name ?? "未知"}」的残留目录 ${item.location_kind}（${item.path}，${item.bytes} 字节）可以安全删除吗？`,
    );
  };

  // --- P3 System Optimize handlers ---
  const loadOptimizeOverview = useCallback(async () => {
    setOptimizeLoading(true);
    try {
      const ov = await getOptimizeOverview();
      setOptimizeOverview(ov);
    } catch (err) {
      notify("err", `读取系统优化状态失败：${err}`);
    } finally {
      setOptimizeLoading(false);
    }
  }, [notify]);

  useEffect(() => {
    if (selection?.kind === "optimize" && !optimizeOverview && !optimizeLoading) {
      void loadOptimizeOverview();
    }
  }, [selection?.kind, optimizeOverview, optimizeLoading, loadOptimizeOverview]);

  const handleRunOptimizeTask = async (taskId: string) => {
    setRunningTaskId(taskId);
    try {
      const res = await runOptimizeTask(taskId);
      setOptimizeRunLog((prev) => [res, ...prev.slice(0, 14)]);
      notify(res.ok ? "ok" : "err", res.message);
      await loadOptimizeOverview();
    } catch (err) {
      notify("err", `维护任务执行失败：${err}`);
    } finally {
      setRunningTaskId(null);
    }
  };

  const handleToggleStartupItem = async (
    item: StartupItemInfo,
    nextEnabled: boolean,
  ) => {
    setTogglingStartupId(item.id);
    try {
      await setStartupItemEnabled(item.scope, item.name, nextEnabled);
      notify("ok", `${item.name} 已${nextEnabled ? "启用" : "禁用"}开机自启`);
      await loadOptimizeOverview();
    } catch (err) {
      notify("err", `切换开机自启失败：${err}`);
    } finally {
      setTogglingStartupId(null);
    }
  };

  const handleAskAiStartup = (item: StartupItemInfo) => {
    const ctx = [
      `模块：系统优化（开机自启）`,
      `名称：${item.name}`,
      `作用域：${item.scope}`,
      `当前状态：${item.enabled ? "已启用" : "已禁用"}`,
      `启动命令：${item.command}`,
    ].join("\n");
    openAdvisorWithContext(
      item.name,
      ctx,
      `开机启动项「${item.name}」是做什么的？禁用它会不会影响正常使用？`,
    );
  };

  const selectedDeepCleanItems = useMemo(() => {
    if (!deepCleanSnap) return [];
    return deepCleanSnap.items.filter(
      (it) =>
        !it.whitelisted &&
        it.action_kind !== "advisory_only" &&
        deepCleanCheckedIds.has(it.id),
    );
  }, [deepCleanSnap, deepCleanCheckedIds]);

  const maintenanceMode =
    selection?.kind === "deep_clean" ||
    selection?.kind === "analyze" ||
    selection?.kind === "apps" ||
    selection?.kind === "optimize" ||
    selection?.kind === "status"
      ? selection.kind
      : null;

  const paneMode =
    selection?.kind === "global_cleanup"
      ? "global_cleanup"
      : selection?.kind === "standalone_conversations"
        ? "standalone_conversations"
        : selection?.kind === "orphan_clones"
          ? "orphan_clones"
          : "project";

  return (
    <div className="flex h-full w-full overflow-hidden">
      <main className="flex min-h-0 flex-1 overflow-hidden">
        <ProjectRail
          ref={leftRailRef}
          width={leftWidth}
          projects={snapshot?.projects ?? []}
          standaloneConversations={snapshot?.standalone_conversations ?? []}
          orphanClones={snapshot?.orphan_clones ?? []}
          globalReclaimableBytes={snapshot?.global_reclaimable_bytes ?? 0}
          globalReclaimableCapped={snapshot?.global_reclaimable_capped ?? false}
          deepCleanSafeBytes={deepCleanSnap?.safe_bytes ?? 0}
          selection={selection}
          isScanning={isScanning}
          warmupActive={warmupActive}
          renderedScheme={renderedScheme}
          onSelect={(sel) => setSelection(sel)}
          onScan={handleScan}
          onOpenSettings={() => setSettingsOpen(true)}
          onToggleTheme={toggleComfortScheme}
          onRequestDeleteProject={(proj) => setDeleteTarget(proj)}
          onQuickAskItem={handleQuickAskItem}
        />

        <Splitter
          targetRef={leftRailRef}
          side="left"
          minWidth={MIN_LEFT}
          getMaxWidth={() =>
            Math.max(MIN_LEFT, window.innerWidth - rightWidth - MIN_CENTER)
          }
          onCommitWidth={setLeftWidth}
          ariaLabel="调整左侧项目栏宽度"
        />

        {maintenanceMode === "deep_clean" ? (
          <DeepCleanCenterPane
            snapshot={deepCleanSnap}
            scanning={deepCleanScanning}
            checkedIds={deepCleanCheckedIds}
            onToggleItem={handleToggleDeepCleanItem}
            onToggleCategorySafe={handleToggleCategorySafe}
            onRescan={() => void handleRunDeepCleanScan()}
            onOpenPath={(p) =>
              void openRawPath(p).catch((e) => notify("err", String(e)))
            }
            onToggleWhitelist={(it) => void handleToggleDeepCleanWhitelist(it)}
            onAskAiItem={handleAskAiDeepCleanItem}
          />
        ) : maintenanceMode === "analyze" ? (
          <AnalyzeCenterPane
            drives={drives}
            userHome={userHome}
            currentRoot={analyzeRoot}
            snapshot={analyzeSnap}
            scanning={analyzeScanning}
            mftScanning={mftScanning}
            selectedTarget={analyzeTarget}
            onSelectRoot={(p) => void loadAnalyzePath(p, false)}
            onPickCustomDir={() => void handlePickAnalyzeDir()}
            onRescan={() => void loadAnalyzePath(analyzeRoot, true)}
            onRunMftTurbo={(letter) => void handleRunMftTurbo(letter)}
            onSelectTarget={setAnalyzeTarget}
            onOpenPath={(p) =>
              void openRawPath(p).catch((e) => notify("err", String(e)))
            }
            onAskAiTarget={handleAskAiAnalyzeTarget}
            onWhitelistPath={(p, lbl) => void handleWhitelistRawPath(p, lbl)}
          />
        ) : maintenanceMode === "status" ? (
          <StatusCenterPane
            snapshot={statusSnap}
            cpuHistory={cpuHistory}
            onRefresh={() => void refreshStatusOnce()}
            onJumpAnalyzeDrive={handleJumpAnalyzeDrive}
            onKillPid={(pid, lbl) => void handleKillProcess(pid, lbl)}
            onAskAiProcess={handleAskAiProcess}
          />
        ) : maintenanceMode === "apps" ? (
          <AppsCenterPane
            apps={installedApps}
            loading={appsLoading}
            selectedApp={selectedApp}
            checkedAppIds={checkedAppIds}
            aiPicksById={aiAppPicksById}
            onSelectApp={handleSelectApp}
            onToggleCheckApp={handleToggleCheckApp}
            onClearCheckedApps={handleClearCheckedApps}
            onRefresh={() => void loadInstalledApps()}
            onAskAiApp={handleAskAiApp}
          />
        ) : maintenanceMode === "optimize" ? (
          <OptimizeCenterPane
            overview={optimizeOverview}
            loading={optimizeLoading}
            runningTaskId={runningTaskId}
            togglingStartupId={togglingStartupId}
            onRefresh={() => void loadOptimizeOverview()}
            onRunTask={(id) => void handleRunOptimizeTask(id)}
            onToggleStartup={(item, next) =>
              void handleToggleStartupItem(item, next)
            }
            onAskAiStartup={handleAskAiStartup}
          />
        ) : (
          <ChatPane
            mode={paneMode}
            allProjects={snapshot?.projects ?? []}
            globalReclaimableBytes={snapshot?.global_reclaimable_bytes ?? 0}
            globalReclaimableCapped={snapshot?.global_reclaimable_capped ?? false}
            selectedSummary={selectedSummary}
            detail={detail}
            detailLoading={detailLoading}
            standaloneCount={snapshot?.standalone_conversations.length ?? 0}
            orphanCount={snapshot?.orphan_clones.length ?? 0}
            deepClean={deepClean}
            onToggleDeepClean={() => setDeepClean((v) => !v)}
            turns={chatsByKey[scopeKey] ?? []}
            chatBusy={chatBusy}
            pendingDrops={pendingDrops}
            onAddDrop={(ctx) =>
              setPendingDrops((prev) =>
                prev.some((d) => d.id === ctx.id) ? prev : [...prev, ctx],
              )
            }
            onRemoveDrop={(id) =>
              setPendingDrops((prev) => prev.filter((d) => d.id !== id))
            }
            onSendMessage={handleSendMessage}
            onStopChat={() => {
              void cancelChat();
              setChatBusy(false);
            }}
            onOpenTarget={handleOpenTarget}
            onSelectProject={(projectId) =>
              setSelection({ kind: "project", projectId })
            }
            settings={settings}
            onOpenSettings={() => setSettingsOpen(true)}
          />
        )}

        <Splitter
          targetRef={rightStudioRef}
          side="right"
          minWidth={MIN_RIGHT}
          getMaxWidth={() =>
            Math.max(MIN_RIGHT, window.innerWidth - leftWidth - MIN_CENTER)
          }
          onCommitWidth={setRightWidth}
          ariaLabel="调整右侧处理方案栏宽度"
        />

        {maintenanceMode === "deep_clean" ? (
          <MaintenanceActionPane
            ref={rightStudioRef}
            width={rightWidth}
            selectedItems={selectedDeepCleanItems}
            permanentDelete={settings.permanent_delete}
            executing={deepCleanExecuting}
            outcomes={deepCleanOutcomes}
            onExecute={(items, perm) =>
              void handleExecuteDeepClean(items, perm)
            }
            onUnselectItem={handleToggleDeepCleanItem}
            advisorOpen={advisorOpen}
            onToggleAdvisor={() => setAdvisorOpen((v) => !v)}
            advisorLabel={advisorLabel}
            advisorTurns={advisorTurns}
            advisorBusy={advisorBusy}
            onSendAdvisorQuestion={(q) => void sendAdvisorPrompt(q)}
            onStopAdvisor={() => {
              void cancelChat();
              setAdvisorBusy(false);
            }}
          />
        ) : maintenanceMode === "analyze" ? (
          <AnalyzeRightPane
            ref={rightStudioRef}
            width={rightWidth}
            target={analyzeTarget}
            permanentDelete={settings.permanent_delete}
            deleting={analyzeDeleting}
            onDrillIn={(p) => void loadAnalyzePath(p, false)}
            onOpenPath={(p) =>
              void openRawPath(p).catch((e) => notify("err", String(e)))
            }
            onDeleteTarget={(p) => void handleDeleteAnalyzeTarget(p)}
            onWhitelistTarget={(p, lbl) => void handleWhitelistRawPath(p, lbl)}
            advisorOpen={advisorOpen}
            onToggleAdvisor={() => setAdvisorOpen((v) => !v)}
            advisorLabel={advisorLabel}
            advisorTurns={advisorTurns}
            advisorBusy={advisorBusy}
            onSendAdvisor={(q) => void sendAdvisorPrompt(q)}
            onStopAdvisor={() => {
              void cancelChat();
              setAdvisorBusy(false);
            }}
          />
        ) : maintenanceMode === "status" ? (
          <StatusRightPane
            ref={rightStudioRef}
            width={rightWidth}
            ports={statusSnap?.listening_ports ?? []}
            onKillPid={(pid, lbl) => void handleKillProcess(pid, lbl)}
            onAskAiPort={handleAskAiPort}
            advisorOpen={advisorOpen}
            onToggleAdvisor={() => setAdvisorOpen((v) => !v)}
            advisorLabel={advisorLabel}
            advisorTurns={advisorTurns}
            advisorBusy={advisorBusy}
            onSendAdvisor={(q) => void sendAdvisorPrompt(q)}
            onStopAdvisor={() => {
              void cancelChat();
              setAdvisorBusy(false);
            }}
          />
        ) : maintenanceMode === "apps" ? (
          <AppsRightPane
            ref={rightStudioRef}
            width={rightWidth}
            allApps={installedApps}
            selectedApp={selectedApp}
            checkedAppIds={checkedAppIds}
            aiPicksById={aiAppPicksById}
            leftovers={appLeftovers}
            scanningLeftovers={leftoversScanning}
            cleaningLeftovers={leftoversCleaning}
            permanentDelete={settings.permanent_delete}
            onSelectApp={handleSelectApp}
            onToggleCheckApp={handleToggleCheckApp}
            onClearCheckedApps={handleClearCheckedApps}
            onLaunchUninstaller={(app) => void handleLaunchUninstaller(app)}
            onScanLeftovers={(app) => void handleScanAppLeftovers(app)}
            onCleanLeftovers={(paths) => void handleCleanAppLeftovers(paths)}
            onOpenPath={(p) =>
              void openRawPath(p).catch((e) => notify("err", String(e)))
            }
            onAskAiLeftover={handleAskAiLeftover}
            appsAdvisorTurns={appsAdvisorTurns}
            appsAdvisorBusy={appsAdvisorBusy}
            onSendAppsAdvisor={(q) => void sendAppsAdvisorPrompt(q)}
            onStopAppsAdvisor={() => {
              void cancelChat();
              setAppsAdvisorBusy(false);
            }}
          />
        ) : maintenanceMode === "optimize" ? (
          <OptimizeRightPane
            ref={rightStudioRef}
            width={rightWidth}
            overview={optimizeOverview}
            runLog={optimizeRunLog}
            advisorOpen={advisorOpen}
            onToggleAdvisor={() => setAdvisorOpen((v) => !v)}
            advisorLabel={advisorLabel}
            advisorTurns={advisorTurns}
            advisorBusy={advisorBusy}
            onSendAdvisor={(q) => void sendAdvisorPrompt(q)}
            onStopAdvisor={() => {
              void cancelChat();
              setAdvisorBusy(false);
            }}
          />
        ) : (
          <ActionStudioPane
            key={scopeKey}
            ref={rightStudioRef}
            width={rightWidth}
            mode={paneMode}
            selectedSummary={selectedSummary}
            detail={detail}
            standaloneConversations={snapshot?.standalone_conversations ?? []}
            orphanClones={snapshot?.orphan_clones ?? []}
            globalSafeActions={snapshot?.global_safe_actions ?? []}
            actions={mergedActions}
            permanentDelete={settings.permanent_delete}
            executing={executing}
            lastOutcomes={lastOutcomes}
            onExecuteItems={(items) => handleExecuteItems(items, false)}
            onRetryItemPermanent={(item) => handleExecuteItems([item], true)}
            onDirectGhUpload={handleDirectGhUpload}
            ghUploading={ghUploading}
            onAskAi={handleQuickAskItem}
            onRequestDeleteProject={(proj) => setDeleteTarget(proj)}
            onAddWhitelistPath={(p, lbl) =>
              void handleAddWhitelistPathFromProject(p, lbl)
            }
          />
        )}
      </main>

      <SettingsDialog
        open={settingsOpen}
        settings={settings}
        scanRoots={scanRoots}
        autoScanRoots={autoScanRoots}
        whitelist={whitelist}
        protectedZones={protectedZones}
        colorSchemePref={pref}
        systemScheme={systemScheme}
        onChangeColorScheme={setPref}
        onClose={() => setSettingsOpen(false)}
        onSaveSettings={async (next) => {
          await saveLlmSettings(next);
          setSettings(next);
          notify("ok", "设置已保存");
        }}
        onAddRoot={handleAddRoot}
        onRemoveRoot={handleRemoveRoot}
        onAddWhitelistDir={() => void handleAddWhitelistDir()}
        onRemoveWhitelist={(pk) => void handleRemoveWhitelist(pk)}
      />

      <DeleteProjectDialog
        target={deleteTarget}
        detail={detail}
        permanentDelete={settings.permanent_delete}
        deleting={deletingProject}
        onClose={() => {
          if (!deletingProject) setDeleteTarget(null);
        }}
        onConfirm={handleConfirmDeleteProject}
      />

      {toast ? (
        <div
          role={toast.tone === "err" ? "alert" : "status"}
          aria-live="polite"
          className="fixed right-4 bottom-4 z-50 max-w-sm px-3.5 py-2 text-[12px] font-medium"
          style={{
            backgroundColor:
              toast.tone === "err"
                ? "var(--danger-bg)"
                : toast.tone === "ok"
                  ? "var(--safe-bg)"
                  : "var(--raised)",
            color:
              toast.tone === "err"
                ? "var(--danger-text)"
                : toast.tone === "ok"
                  ? "var(--safe-text)"
                  : "var(--ink)",
            boxShadow: "var(--card-shadow)",
          }}
        >
          {toast.msg}
        </div>
      ) : null}
    </div>
  );
}

export default App;
