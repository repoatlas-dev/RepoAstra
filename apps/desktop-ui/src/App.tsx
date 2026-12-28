import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  addScanRoot,
  addWhitelistEntry,
  analyzeDirectory,
  analyzeDriveMftTurbo,
  cancelChat,
  chatAgentTurn,
  cleanAppLeftovers,
  compactStateVscdbSafe,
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
  isTauriRuntime,
  killProcessSafe,
  killZombieProcesses,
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
  scanAiStorage,
  scanAppLeftovers,
  scanDeepClean,
  scanZombieProcesses,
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
import { ReceiptDialog } from "./components/ReceiptDialog";
import { SettingsDialog } from "./components/SettingsDialog";
import { Splitter } from "./components/Splitter";
import {
  StatusCenterPane,
  StatusRightPane,
} from "./components/StatusWorkspacePanes";
import { useI18n } from "./i18n";
import type {
  ActionItem,
  ActionItemOutcome,
  AiAppPick,
  AiStorageSnapshot,
  AiTagProposal,
  AnalyzeSnapshot,
  AppLeftoverItem,
  BuildRedactedReceiptInput,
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
  ReceiptCategoryStat,
  ScanRoot,
  StartupItemInfo,
  SystemStatusSnapshot,
  VscdbCompactOutcome,
  WhitelistEntry,
  WorkspaceProjectSummary,
  WorkspaceSnapshot,
  ZombieKillOutcome,
  ZombieKillTarget,
  ZombieProcessItem,
  ZombieScanSnapshot,
} from "./types/atlas";
import { maskFileSystemPath } from "./utils/privacyMask";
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
  const { locale, isZh, t } = useI18n();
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
  const [deleteTargetDetail, setDeleteTargetDetail] =
    useState<ProjectWorkspaceDetail | null>(null);
  const deleteDetailReqSeqRef = useRef(0);
  const [lastOutcomes, setLastOutcomes] = useState<ActionItemOutcome[]>([]);

  const selectionRef = useRef(selection);
  selectionRef.current = selection;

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

  // P1 Deep Clean state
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

  // v0.2 AI Heavy Storage Clinic state
  const [aiStorageSnap, setAiStorageSnap] = useState<AiStorageSnapshot | null>(
    null,
  );
  const [aiStorageScanning, setAiStorageScanning] = useState(false);
  const [compactingDbPath, setCompactingDbPath] = useState<string | null>(null);
  const [lastCompactOutcome, setLastCompactOutcome] =
    useState<VscdbCompactOutcome | null>(null);

  // v0.2 Zombie MCP Hunter state
  const [zombieSnap, setZombieSnap] = useState<ZombieScanSnapshot | null>(null);
  const [zombieScanning, setZombieScanning] = useState(false);
  const [zombieKilling, setZombieKilling] = useState(false);
  const [zombieOutcomes, setZombieOutcomes] = useState<ZombieKillOutcome[]>([]);

  // v0.2 Redacted Receipt session counters & modal state
  const [receiptOpen, setReceiptOpen] = useState(false);
  const [sessionReclaimedBytes, setSessionReclaimedBytes] = useState(0);
  const [sessionZombiesKilled, setSessionZombiesKilled] = useState(0);
  const [sessionCategoryBytes, setSessionCategoryBytes] = useState<
    Record<string, number>
  >({});
  const deepCleanInitRef = useRef(false);

  // Shared Right Advisor Drawer
  const [advisorOpen, setAdvisorOpen] = useState(false);
  const [advisorLabel, setAdvisorLabel] = useState<string | null>(null);
  const [advisorContext, setAdvisorContext] = useState<string>("");
  const [advisorTurns, setAdvisorTurns] = useState<UiChatTurn[]>([]);
  const [advisorBusy, setAdvisorBusy] = useState(false);
  const advisorTurnsRef = useRef(advisorTurns);
  advisorTurnsRef.current = advisorTurns;

  // P2 Space Analyzer + Privacy Mask state
  const [drives, setDrives] = useState<DriveInfo[]>([]);
  const [userHome, setUserHome] = useState<string>("");
  const [analyzeRoot, setAnalyzeRoot] = useState<string>("");
  const analyzeRootRef = useRef(analyzeRoot);
  analyzeRootRef.current = analyzeRoot;
  const [analyzeSnap, setAnalyzeSnap] = useState<AnalyzeSnapshot | null>(null);
  const [analyzeScanning, setAnalyzeScanning] = useState(false);
  const [mftScanning, setMftScanning] = useState(false);
  const [privacyMask, setPrivacyMask] = useState(false);
  const privacyMaskRef = useRef(privacyMask);
  privacyMaskRef.current = privacyMask;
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
  const leftoversReqSeqRef = useRef(0);
  const selectedAppIdRef = useRef<string | null>(null);
  selectedAppIdRef.current = selectedApp?.id ?? null;

  // P3 System Optimize state
  const [optimizeOverview, setOptimizeOverview] =
    useState<OptimizeOverview | null>(null);
  const [optimizeLoading, setOptimizeLoading] = useState(false);
  const [optimizeAttempted, setOptimizeAttempted] = useState(false);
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
    const timer = window.setTimeout(() => setToast(null), 4200);
    return () => window.clearTimeout(timer);
  }, [toast]);

  const notify = useCallback((tone: "info" | "ok" | "err", msg: string) => {
    setToast({ tone, msg });
  }, []);

  const handleTogglePrivacyMask = useCallback(() => {
    setPrivacyMask((prev) => {
      const next = !prev;
      privacyMaskRef.current = next;
      // Immediately clear any lingering toast when turning Privacy Mask ON (P1-04).
      if (next) {
        setToast(null);
      }
      return next;
    });
  }, []);

  const scopeKey = useMemo(() => {
    if (!selection) return "none";
    if (selection.kind === "project") return `project:${selection.projectId}`;
    return selection.kind;
  }, [selection]);

  const loadSnapshot = useCallback(async () => {
    try {
      const [snap, roots, autoRoots, cfg, cachedDc, wl, zones] =
        await Promise.all([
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
      setSettings({ ...cfg, permanent_delete: false });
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
      notify("err", t("toast.loadFailed", { err: String(err) }));
    }
  }, [notify, t]);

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

  // Initial lightweight zombie check so Runtime badge & AI Care banner reflect live state
  const handleScanZombies = useCallback(async () => {
    setZombieScanning(true);
    try {
      const res = await scanZombieProcesses();
      setZombieSnap(res);
    } catch (err) {
      notify("err", t("toast.zombieScanFailed", { err: String(err) }));
    } finally {
      setZombieScanning(false);
    }
  }, [notify, t]);

  const handleScanAiStorage = useCallback(async () => {
    setAiStorageScanning(true);
    try {
      const res = await scanAiStorage();
      setAiStorageSnap(res);
    } catch (err) {
      notify("err", t("toast.aiStorageFailed", { err: String(err) }));
    } finally {
      setAiStorageScanning(false);
    }
  }, [notify, t]);

  const loadSnapshotRef = useRef(loadSnapshot);
  loadSnapshotRef.current = loadSnapshot;
  const notifyRef = useRef(notify);
  notifyRef.current = notify;
  const scheduleWarmupRef = useRef(scheduleWarmupSnapshotRefresh);
  scheduleWarmupRef.current = scheduleWarmupSnapshotRefresh;

  useEffect(() => {
    let alive = true;
    subscribeEvents((ev) => {
      if (!alive) return;
      if (ev.type === "scan_started") setIsScanning(true);
      if (ev.type === "scan_finished") {
        setIsScanning(false);
        void loadSnapshotRef.current();
      }
      if (ev.type === "scan_failed") {
        setIsScanning(false);
        notifyRef.current("err", ev.error);
      }
      if (ev.type === "db_revision_changed") {
        void loadSnapshotRef.current();
      }
      if (ev.type === "warmup_progress") {
        setWarmupActive(ev.active);
        scheduleWarmupRef.current(!ev.active);
      }
    }).catch(() => {});
    void loadSnapshotRef.current();
    void scanZombieProcesses()
      .then((res) => {
        if (alive) setZombieSnap(res);
      })
      .catch(() => {});
    return () => {
      alive = false;
      if (warmupRefreshTimerRef.current != null) {
        window.clearTimeout(warmupRefreshTimerRef.current);
        warmupRefreshTimerRef.current = null;
      }
    };
  }, []);

  const detailReqSeqRef = useRef(0);
  const refreshProjectDetail = useCallback(
    async (projectId: string, deep: boolean) => {
      const seq = ++detailReqSeqRef.current;
      setDetailLoading(true);
      try {
        const res = await inspectProjectWorkspace(projectId, deep);
        const curSel = selectionRef.current;
        if (
          detailReqSeqRef.current === seq &&
          curSel?.kind === "project" &&
          curSel.projectId === projectId
        ) {
          setDetail(res);
        }
      } catch (err) {
        const curSel = selectionRef.current;
        if (
          detailReqSeqRef.current === seq &&
          curSel?.kind === "project" &&
          curSel.projectId === projectId
        ) {
          notify("err", t("toast.detailFailed", { err: String(err) }));
        }
      } finally {
        if (detailReqSeqRef.current === seq) {
          setDetailLoading(false);
        }
      }
    },
    [notify, t],
  );

  // Fetch target project detail whenever delete dialog opens for an unselected project (UI-P1-11)
  useEffect(() => {
    const seq = ++deleteDetailReqSeqRef.current;
    if (!deleteTarget) {
      setDeleteTargetDetail(null);
      return;
    }
    if (detail && detail.summary.project.id === deleteTarget.project.id) {
      setDeleteTargetDetail(detail);
      return;
    }
    setDeleteTargetDetail(null);
    void inspectProjectWorkspace(deleteTarget.project.id, false)
      .then((res) => {
        if (deleteDetailReqSeqRef.current === seq) {
          setDeleteTargetDetail(res);
        }
      })
      .catch(() => {
        if (deleteDetailReqSeqRef.current === seq) {
          setDeleteTargetDetail(null);
        }
      });
  }, [deleteTarget, detail]);

  // In Browser Preview Mode, re-hydrate preview mock data on live locale switch so ZERO stale Chinese/English remains!
  useEffect(() => {
    if (isTauriRuntime()) return;
    void loadSnapshot();
    if (selection?.kind === "project") {
      void refreshProjectDetail(selection.projectId, deepClean);
    }
    if (deepCleanSnap) {
      void scanDeepClean()
        .then((res) => setDeepCleanSnap(res))
        .catch(() => {});
    }
    if (optimizeOverview) {
      void getOptimizeOverview()
        .then((ov) => setOptimizeOverview(ov))
        .catch(() => {});
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [locale]);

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
          // Never allow AI tags to override 7-day active-protected or default-unchecked safety bounds (UI-P1-9)
          default_checked:
            prev.default_checked &&
            !prev.active_protected &&
            aiItem.tier === "safe",
        });
      } else {
        map.set(aiItem.id, aiItem);
      }
    }
    return [...map.values()];
  }, [selection, detail, aiTaggedByKey, scopeKey]);

  const mergeTagsIntoScope = useCallback(
    (key: string, tags: AiTagProposal[]) => {
      const mapped: ActionItem[] = tags.map((tag) => ({
        id: tag.id,
        tier: tag.tier,
        action_type: tag.action_type,
        title: tag.title,
        reason: tag.reason,
        bytes: null,
        risk_note:
          tag.tier === "review"
            ? isZh
              ? "AI 打标待确认"
              : "AI-tagged for review"
            : null,
        target_path: null,
        branch_ref: null,
        branch_oid: null,
        conversation_ids: tag.conversation_ids ?? [],
        source: "llm",
        default_checked: tag.tier === "safe",
      }));
      setAiTaggedByKey((prev) => {
        const cur = prev[key] ?? [];
        const byId = new Map(cur.map((x) => [x.id, x]));
        for (const m of mapped) byId.set(m.id, m);
        return { ...prev, [key]: [...byId.values()] };
      });
    },
    [isZh],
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
        .filter((turn) => !turn.error)
        .slice(-12)
        .map((turn) => ({ role: turn.role, content: turn.content }));

      setChatsByKey((prev) => ({
        ...prev,
        [key]: [...(prev[key] ?? []), userTurn, asstTurn],
      }));
      setPendingDrops([]);
      setChatBusy(true);

      const patchAsst = (fn: (turn: UiChatTurn) => UiChatTurn) => {
        setChatsByKey((prev) => ({
          ...prev,
          [key]: (prev[key] ?? []).map((turn) =>
            turn.id === asstId ? fn(turn) : turn,
          ),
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
            locale,
          },
          (ev) => {
            if (ev.type === "delta") {
              patchAsst((turn) => ({
                ...turn,
                content: turn.content + ev.text,
              }));
            } else if (ev.type === "tags_proposed") {
              mergeTagsIntoScope(key, ev.tags);
              patchAsst((turn) => ({
                ...turn,
                tagsAppliedCount: (turn.tagsAppliedCount ?? 0) + ev.tags.length,
              }));
            } else if (ev.type === "gh_upload_proposed") {
              const vis =
                ev.proposal?.visibility ?? ev.visibility ?? "private";
              const rName =
                ev.proposal?.repo_name ?? ev.repo_name ?? null;
              const warning = ev.proposal?.warning ?? null;
              patchAsst((turn) => ({
                ...turn,
                ghProposal: {
                  visibility: vis === "public" ? "public" : "private",
                  repo_name: rName,
                  warning,
                },
              }));
            } else if (ev.type === "gh_upload_started") {
              patchAsst((turn) => ({ ...turn, ghUploading: true }));
            } else if (ev.type === "gh_upload_finished") {
              patchAsst((turn) => ({
                ...turn,
                ghUploading: false,
                ghResult: ev.result,
              }));
              const curSel = selectionRef.current;
              if (
                ev.result.ok &&
                selection?.kind === "project" &&
                curSel?.kind === "project" &&
                curSel.projectId === selection.projectId
              ) {
                void refreshProjectDetail(selection.projectId, deepClean);
              }
            } else if (ev.type === "error") {
              patchAsst((turn) => ({
                ...turn,
                streaming: false,
                error: ev.message,
              }));
            } else if (ev.type === "done") {
              patchAsst((turn) => ({ ...turn, streaming: false }));
            }
          },
        );
      } catch (err) {
        patchAsst((turn) => ({
          ...turn,
          streaming: false,
          error: String(err),
        }));
      } finally {
        patchAsst((turn) => ({ ...turn, streaming: false }));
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
    permanent = false,
  ) => {
    setExecuting(true);
    try {
      const pid = selection?.kind === "project" ? selection.projectId : null;
      const outcomes = await executeActionItems(pid, items, {
        permanent_delete: permanent,
      });
      setLastOutcomes(outcomes);
      const okCount = outcomes.filter((o) => o.ok).length;
      const failCount = outcomes.length - okCount;
      const freed = outcomes
        .filter((o) => o.ok)
        .reduce((s, o) => s + o.freed_bytes, 0);
      if (freed > 0) {
        setSessionReclaimedBytes((prev) => prev + freed);
        setSessionCategoryBytes((prev) => ({
          ...prev,
          project_caches: (prev.project_caches ?? 0) + freed,
        }));
      }

      notify(
        failCount > 0 ? "err" : "ok",
        failCount > 0
          ? t("toast.execPartial", { ok: okCount, fail: failCount })
          : t("toast.execDone", { ok: okCount }),
      );
      await loadSnapshot();
      const curSel = selectionRef.current;
      if (
        curSel?.kind === "project" &&
        selection?.kind === "project" &&
        curSel.projectId === selection.projectId
      ) {
        await refreshProjectDetail(selection.projectId, deepClean);
      }
    } catch (err) {
      notify("err", t("toast.execFailed", { err: String(err) }));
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
          ? `${res.message} (${res.warnings[0]})`
          : res.message,
      );
      if (selection?.kind === "project" && selection.projectId === projectId) {
        setDetail(null);
      }
      await loadSnapshot();
    } catch (err) {
      notify("err", t("toast.deleteProjFailed", { err: String(err) }));
    } finally {
      setDeletingProject(false);
    }
  };

  const handleDirectGhUpload = async (visibility: "private" | "public") => {
    if (selection?.kind !== "project") return;
    const targetProjectId = selection.projectId;
    setGhUploading(true);
    try {
      const res = await ghUploadProject(targetProjectId, visibility);
      notify(res.ok ? "ok" : "err", res.message);
      const curSel = selectionRef.current;
      if (curSel?.kind === "project" && curSel.projectId === targetProjectId) {
        await refreshProjectDetail(targetProjectId, deepClean);
      }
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
      const curSel = selectionRef.current;
      if (
        curSel?.kind === "project" &&
        selection?.kind === "project" &&
        curSel.projectId === selection.projectId
      ) {
        await refreshProjectDetail(selection.projectId, deepClean);
      }
      notify("ok", t("toast.scanDone"));
    } catch (err) {
      notify("err", t("toast.scanFailed", { err: String(err) }));
    } finally {
      setIsScanning(false);
    }
  };

  const handleOpenTarget = async (target: OpenTarget) => {
    if (selection?.kind !== "project") return;
    try {
      const res = await openProjectTarget(selection.projectId, target);
      notify("info", t("toast.openedWith", { launched: res.launched }));
    } catch (err) {
      notify("err", String(err));
    }
  };

  const handleAddRoot = async () => {
    const picked = await pickDirectory(t("dialog.pickScanRoot"));
    if (!picked) return;
    const label = picked.split(/[\\/]/).filter(Boolean).pop() ?? picked;
    const updated = await addScanRoot(picked, label);
    setScanRoots(updated);
    listAutoScanRoots()
      .then(setAutoScanRoots)
      .catch(() => {});
    notify("ok", t("toast.rootAdded", { label }));
    void handleScan();
  };

  const handleRemoveRoot = async (id: number) => {
    const updated = await removeScanRoot(id);
    setScanRoots(updated);
    listAutoScanRoots()
      .then(setAutoScanRoots)
      .catch(() => {});
    notify("info", t("toast.rootRemoved"));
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
    deepCleanInitRef.current = true;
    setDeepCleanSnap(next);
    setDeepCleanCheckedIds(
      new Set(
        next.items
          .filter(
            (it) =>
              it.default_checked &&
              !it.whitelisted &&
              it.action_kind !== "advisory_only" &&
              it.action_kind !== "empty_recycle_bin",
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
      notify("err", t("toast.deepCleanScanFailed", { err: String(err) }));
    } finally {
      setDeepCleanScanning(false);
    }
  }, [applyDeepCleanSnapshot, notify, t]);

  // Lazy-on-visit for Clean (Deep Clean + AI Storage Clinic + Zombie check)
  useEffect(() => {
    if (selection?.kind === "deep_clean") {
      if (!deepCleanSnap && !deepCleanScanning) {
        void handleRunDeepCleanScan();
      } else if (deepCleanSnap && !deepCleanInitRef.current) {
        applyDeepCleanSnapshot(deepCleanSnap);
      }
      if (!aiStorageSnap && !aiStorageScanning) {
        void handleScanAiStorage();
      }
      if (!zombieSnap && !zombieScanning) {
        void handleScanZombies();
      }
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selection?.kind]);

  const handleToggleDeepCleanItem = (id: string) => {
    const clicked = deepCleanSnap?.items.find((it) => it.id === id);
    const isEmptyBin = clicked?.action_kind === "empty_recycle_bin";
    setDeepCleanCheckedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) {
        next.delete(id);
        return next;
      }
      // Enforce standalone exclusivity for empty_recycle_bin (UI-P0-5 / SEC-P0-6)
      if (isEmptyBin) {
        return new Set([id]);
      }
      if (deepCleanSnap) {
        for (const it of deepCleanSnap.items) {
          if (it.action_kind === "empty_recycle_bin") {
            next.delete(it.id);
          }
        }
      }
      next.add(id);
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
        it.action_kind !== "advisory_only" &&
        it.action_kind !== "empty_recycle_bin",
    );
    const allChecked =
      targets.length > 0 && targets.every((tItem) => deepCleanCheckedIds.has(tItem.id));
    setDeepCleanCheckedIds((prev) => {
      const next = new Set(prev);
      if (!allChecked) {
        for (const it of deepCleanSnap.items) {
          if (it.action_kind === "empty_recycle_bin") next.delete(it.id);
        }
      }
      for (const item of targets) {
        if (allChecked) next.delete(item.id);
        else next.add(item.id);
      }
      return next;
    });
  };

  const handleExecuteDeepClean = async (
    items: DeepCleanItem[],
    permanent: boolean,
  ) => {
    setDeepCleanExecuting(true);
    try {
      const res = await executeDeepCleanItems(items, permanent);
      setDeepCleanOutcomes(res);
      const okCount = res.filter((o) => o.ok).length;
      const failCount = res.length - okCount;
      const itemById = new Map(items.map((it) => [it.id, it]));
      let freed = 0;
      const catDelta: Record<string, number> = {};
      for (const o of res) {
        const srcItem = itemById.get(o.id);
        // Do not double-count bytes from emptying Recycle Bin on top of files moved to Recycle Bin (P2)
        if (
          o.ok &&
          o.freed_bytes > 0 &&
          srcItem?.action_kind !== "empty_recycle_bin"
        ) {
          freed += o.freed_bytes;
          const cat = srcItem?.category ?? "other";
          catDelta[cat] = (catDelta[cat] ?? 0) + o.freed_bytes;
        }
      }
      if (freed > 0) {
        setSessionReclaimedBytes((prev) => prev + freed);
        setSessionCategoryBytes((prev) => {
          const next = { ...prev };
          for (const [k, v] of Object.entries(catDelta)) {
            next[k] = (next[k] ?? 0) + v;
          }
          return next;
        });
      }

      notify(
        failCount > 0 ? "err" : "ok",
        failCount > 0
          ? t("toast.execPartial", { ok: okCount, fail: failCount })
          : t("toast.execDone", { ok: okCount }),
      );
      const refreshed = await scanDeepClean();
      applyDeepCleanSnapshot(refreshed);
      if (aiStorageSnap) {
        void handleScanAiStorage();
      }
    } catch (err) {
      notify("err", t("toast.deepCleanExecFailed", { err: String(err) }));
    } finally {
      setDeepCleanExecuting(false);
    }
  };

  const handleCompactVscdb = async (dbPath: string, tempDir: string | null) => {
    setCompactingDbPath(dbPath);
    try {
      const outcome = await compactStateVscdbSafe(dbPath, tempDir);
      setLastCompactOutcome(outcome);
      if (outcome.ok && outcome.freed_bytes > 0) {
        setSessionReclaimedBytes((prev) => prev + outcome.freed_bytes);
        setSessionCategoryBytes((prev) => ({
          ...prev,
          ai_storage: (prev.ai_storage ?? 0) + outcome.freed_bytes,
        }));
      }
      notify(
        outcome.ok ? "ok" : "err",
        isZh ? outcome.message_zh : outcome.message_en,
      );
      await handleScanAiStorage();
    } catch (err) {
      notify("err", t("toast.vscdbCompactFailed", { err: String(err) }));
    } finally {
      setCompactingDbPath(null);
    }
  };

  const handleKillZombies = async (targets: ZombieKillTarget[]) => {
    setZombieKilling(true);
    try {
      const outcomes = await killZombieProcesses(targets);
      setZombieOutcomes(outcomes);
      const okCount = outcomes.filter((o) => o.killed).length;
      const freed = outcomes
        .filter((o) => o.killed)
        .reduce((s, o) => s + o.reclaimed_rss_bytes, 0);
      if (okCount > 0) {
        setSessionZombiesKilled((prev) => prev + okCount);
      }
      notify(
        okCount === outcomes.length ? "ok" : "info",
        t("zombie.killedReceipt", {
          ok: okCount,
          total: outcomes.length,
          size: `${Math.round(freed / (1024 * 1024))} MB`,
        }),
      );
      await handleScanZombies();
      await refreshStatusOnce();
    } catch (err) {
      notify("err", t("toast.zombieKillFailed", { err: String(err) }));
    } finally {
      setZombieKilling(false);
    }
  };

  const handleToggleDeepCleanWhitelist = async (item: DeepCleanItem) => {
    if (!item.path) return;
    const maskedLabel =
      maskFileSystemPath(item.path).split("\\").filter(Boolean).pop() ?? "Item";
    try {
      if (item.whitelisted) {
        const nextWl = await removeWhitelistEntry(item.path);
        setWhitelist(nextWl);
        const safeLabel = privacyMaskRef.current ? maskedLabel : item.title;
        notify("info", t("toast.whitelistRemoved", { label: safeLabel }));
      } else {
        await addWhitelistEntry(item.path, item.title);
        const nextWl = await listWhitelist();
        setWhitelist(nextWl);
        const safeLabel = privacyMaskRef.current ? maskedLabel : item.title;
        notify("ok", t("toast.whitelistAdded", { label: safeLabel }));
      }
      const cached = await getCachedDeepClean();
      if (cached) applyDeepCleanSnapshot(cached);
    } catch (err) {
      notify(
        "err",
        privacyMaskRef.current
          ? t("toast.whitelistMaskedErr", { label: maskedLabel })
          : t("toast.whitelistFailed", { err: String(err) }),
      );
    }
  };

  const handleAddWhitelistPathFromProject = async (
    displayPath: string,
    label: string,
  ) => {
    const maskedLabel =
      maskFileSystemPath(displayPath).split("\\").filter(Boolean).pop() ??
      "Item";
    try {
      await addWhitelistEntry(displayPath, label);
      setWhitelist(await listWhitelist());
      const safeLabel = privacyMaskRef.current ? maskedLabel : label;
      notify("ok", t("toast.whitelistAdded", { label: safeLabel }));
      await loadSnapshot();
      const curSel = selectionRef.current;
      if (
        curSel?.kind === "project" &&
        selection?.kind === "project" &&
        curSel.projectId === selection.projectId
      ) {
        await refreshProjectDetail(selection.projectId, deepClean);
      }
    } catch (err) {
      notify(
        "err",
        privacyMaskRef.current
          ? t("toast.whitelistMaskedErr", { label: maskedLabel })
          : t("toast.whitelistFailed", { err: String(err) }),
      );
    }
  };

  const handleAddWhitelistDir = async () => {
    const picked = await pickDirectory(t("dialog.pickWhitelist"));
    if (!picked) return;
    const label = picked.split(/[\\/]/).filter(Boolean).pop() ?? picked;
    const maskedLabel =
      maskFileSystemPath(picked).split("\\").filter(Boolean).pop() ?? "Item";
    try {
      await addWhitelistEntry(picked, label);
      setWhitelist(await listWhitelist());
      const safeLabel = privacyMaskRef.current ? maskedLabel : label;
      notify("ok", t("toast.whitelistAdded", { label: safeLabel }));
      const cached = await getCachedDeepClean();
      if (cached) applyDeepCleanSnapshot(cached);
      await loadSnapshot();
    } catch (err) {
      notify(
        "err",
        privacyMaskRef.current
          ? t("toast.whitelistMaskedErr", { label: maskedLabel })
          : t("toast.whitelistFailed", { err: String(err) }),
      );
    }
  };

  const handleRemoveWhitelist = async (pathKey: string) => {
    const maskedLabel =
      maskFileSystemPath(pathKey).split("\\").filter(Boolean).pop() ?? "Item";
    try {
      const nextWl = await removeWhitelistEntry(pathKey);
      setWhitelist(nextWl);
      const safeLabel = privacyMaskRef.current ? maskedLabel : pathKey;
      notify("info", t("toast.whitelistRemoved", { label: safeLabel }));
      const cached = await getCachedDeepClean();
      if (cached) applyDeepCleanSnapshot(cached);
      await loadSnapshot();
    } catch (err) {
      notify(
        "err",
        privacyMaskRef.current
          ? t("toast.whitelistMaskedErr", { label: maskedLabel })
          : t("toast.whitelistFailed", { err: String(err) }),
      );
    }
  };

  const sendAdvisorPrompt = useCallback(
    async (question: string, ctxOverride?: string, resetHistory = false) => {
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
      const baseHistory = resetHistory ? [] : advisorTurnsRef.current;
      const history = [...baseHistory, uTurn]
        .filter((turn) => !turn.error)
        .slice(-8)
        .map((turn) => ({ role: turn.role, content: turn.content }));

      setAdvisorTurns((prev) =>
        resetHistory ? [uTurn, aTurn] : [...prev, uTurn, aTurn],
      );
      setAdvisorBusy(true);

      const patch = (fn: (turn: UiChatTurn) => UiChatTurn) => {
        setAdvisorTurns((prev) =>
          prev.map((turn) => (turn.id === aId ? fn(turn) : turn)),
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
              (isZh
                ? "用户正在深度清理面板审查本机缓存、AI 工具残留、开发包缓存或安装包。"
                : "The user is reviewing local caches, AI tool leftovers, dev caches, or processes."),
            deepClean: false,
            messages: history,
            locale,
          },
          (ev) => {
            if (ev.type === "delta") {
              patch((turn) => ({
                ...turn,
                content: turn.content + ev.text,
              }));
            } else if (ev.type === "error") {
              patch((turn) => ({
                ...turn,
                streaming: false,
                error: ev.message,
              }));
            } else if (ev.type === "done") {
              patch((turn) => ({ ...turn, streaming: false }));
            }
          },
        );
      } catch (err) {
        patch((turn) => ({ ...turn, streaming: false, error: String(err) }));
      } finally {
        patch((turn) => ({ ...turn, streaming: false }));
        setAdvisorBusy(false);
      }
    },
    [advisorBusy, advisorContext, isZh, locale],
  );

  const openAdvisorWithContext = useCallback(
    (label: string, ctx: string, question: string) => {
      setAdvisorOpen(true);
      setAdvisorLabel(label);
      setAdvisorContext(ctx);
      setAdvisorTurns([]);
      void sendAdvisorPrompt(question, ctx, true);
    },
    [sendAdvisorPrompt],
  );

  const handleAskAiDeepCleanItem = (item: DeepCleanItem) => {
    const ctx = [
      `Category: ${item.category} / ${item.group}`,
      `Title: ${item.title}`,
      `Path: ${item.path || "(Windows Recycle Bin)"}`,
      `Size: ${item.bytes} bytes (~${item.file_count} files, idle ${item.stale_days}d)`,
      `Tier: ${item.tier} (${item.reason})`,
    ].join("\n");
    openAdvisorWithContext(
      item.title,
      ctx,
      isZh
        ? `请帮我判断「${item.title}」能不能放心清理？删掉之后有什么影响？`
        : `Is "${item.title}" safe to clean, and what happens after removing it?`,
    );
  };

  const handleAskAiZombie = (item: ZombieProcessItem) => {
    const label = item.mcp_server_name || item.exe_name;
    const ctx = [
      `Module: Zombie MCP Hunter`,
      `Process: ${label} (${item.exe_name}, PID ${item.pid}, PPID ${item.ppid})`,
      `Tier: ${item.tier}`,
      `Host / Project: ${item.host_client ?? "unknown"} / ${item.matched_project_path ?? "unattributed"}`,
      `Tree RSS: ${item.tree_rss_bytes || item.rss_bytes} bytes, Uptime: ${item.uptime_seconds}s`,
      `Ports: ${item.listening_ports.join(", ") || "none"}`,
      `Redacted Cmdline: ${item.cmdline_redacted}`,
      `Evidence: ${item.evidence_tags.join("; ")}`,
    ].join("\n");
    openAdvisorWithContext(
      `${label} (PID ${item.pid})`,
      ctx,
      isZh
        ? `请解释进程「${label}」(PID ${item.pid}) 是什么 MCP/Agent 进程？为什么被判定为 ${item.tier}？终止它会有什么影响？`
        : `Explain what "${label}" (PID ${item.pid}) is, why it was classified as ${item.tier}, and whether terminating it is safe.`,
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
      setAnalyzeSnap(null);
      setMftScanning(false);
      if (!forceRescan) {
        try {
          const cached = await getCachedAnalyze(trimmed);
          if (analyzeReqSeqRef.current !== seq) return;
          if (cached) {
            setAnalyzeScanning(false);
            setAnalyzeSnap(cached);
            return;
          }
        } catch {
          /* fall through */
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
          notify(
            "err",
            privacyMaskRef.current
              ? t("toast.analyzeMaskedErr")
              : t("toast.analyzeFailed", { err: String(err) }),
          );
        }
      } finally {
        if (analyzeReqSeqRef.current === seq) {
          setAnalyzeScanning(false);
        }
      }
    },
    [notify, t],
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
        if (!cancelled) {
          notify(
            "err",
            privacyMaskRef.current
              ? t("toast.analyzeMaskedErr")
              : t("toast.drivesFailed", { err: String(err) }),
          );
        }
      }
    })();
    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selection?.kind]);

  const handlePickAnalyzeDir = async () => {
    const picked = await pickDirectory(t("dialog.pickAnalyzeDir"));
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
        notify(
          "ok",
          t("toast.mftDone", {
            letter: driveLetter,
            ms: res.scan_duration_ms,
          }),
        );
      }
    } catch (err) {
      if (analyzeReqSeqRef.current === seq) {
        notify(
          "err",
          privacyMaskRef.current
            ? t("toast.mftMaskedErr", { letter: driveLetter })
            : t("toast.mftFailed", { err: String(err) }),
        );
      }
    } finally {
      if (analyzeReqSeqRef.current === seq) {
        setMftScanning(false);
      }
    }
  };

  const handleDeleteAnalyzeTarget = async (
    path: string,
    permanent: boolean,
  ) => {
    const opRoot = analyzeRootRef.current;
    const maskedName =
      maskFileSystemPath(path).split("\\").filter(Boolean).pop() ?? "Item";
    setAnalyzeDeleting(true);
    try {
      const msg = await deleteAnalyzeTarget(path, permanent);
      const maskedNow = privacyMaskRef.current;
      notify(
        "ok",
        maskedNow ? t("toast.deleteMaskedOk", { name: maskedName }) : msg,
      );
      // P2-04: Only clear current selection & rescan if user is still viewing the same root!
      if (opRoot && analyzeRootRef.current === opRoot) {
        setAnalyzeTarget(null);
        await loadAnalyzePath(opRoot, true);
      }
    } catch (err) {
      const maskedNow = privacyMaskRef.current;
      notify(
        "err",
        maskedNow
          ? t("toast.deleteMaskedErr", { name: maskedName })
          : t("toast.deleteFailed", { err: String(err) }),
      );
    } finally {
      setAnalyzeDeleting(false);
    }
  };

  const handleWhitelistRawPath = async (path: string, label: string) => {
    const opRoot = analyzeRootRef.current;
    const maskedLabel =
      maskFileSystemPath(path).split("\\").filter(Boolean).pop() ?? "Item";
    try {
      await addWhitelistEntry(path, label);
      setWhitelist(await listWhitelist());
      const maskedNow = privacyMaskRef.current;
      notify(
        "ok",
        t("toast.whitelistAdded", { label: maskedNow ? maskedLabel : label }),
      );
      if (
        opRoot &&
        analyzeRootRef.current === opRoot &&
        selectionRef.current?.kind === "analyze"
      ) {
        await loadAnalyzePath(opRoot, true);
      }
    } catch (err) {
      const maskedNow = privacyMaskRef.current;
      notify(
        "err",
        maskedNow
          ? t("toast.whitelistMaskedErr", { label: maskedLabel })
          : t("toast.whitelistFailed", { err: String(err) }),
      );
    }
  };

  const handleAskAiAnalyzeTarget = (target: AnalyzeSelectedTarget) => {
    const safePath = privacyMask ? maskFileSystemPath(target.path) : target.path;
    const safeName = privacyMask
      ? safePath.split("\\").filter(Boolean).pop() ?? "Item"
      : target.name;
    const ctx = [
      `Module: Space Analyzer`,
      `Name: ${safeName} (${target.isDir ? "directory" : "file"})`,
      `Path: ${safePath}`,
      `Size: ${target.bytes} bytes (~${target.fileCount} files)`,
      `Red-Line Protected: ${target.protected ? "yes" : "no"}`,
    ].join("\n");
    openAdvisorWithContext(
      safeName,
      ctx,
      isZh
        ? `请帮我判断「${safeName}」这个${target.isDir ? "目录" : "文件"}是什么用途？能不能删除？`
        : `What is "${safeName}" (${target.isDir ? "folder" : "file"}) used for, and is it safe to delete?`,
    );
  };

  // --- P2 Live Status + Zombie Hunter handlers ---
  const refreshStatusOnce = useCallback(async () => {
    try {
      const s = await sampleSystemStatus();
      setStatusSnap(s);
      setCpuHistory((prev) => [...prev.slice(-29), s.cpu_usage_pct]);
    } catch (err) {
      notify("err", t("toast.statusFailed", { err: String(err) }));
    }
  }, [notify, t]);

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
    void handleScanZombies();
    const timer = window.setInterval(() => void poll(), 2000);
    return () => {
      alive = false;
      window.clearInterval(timer);
    };
  }, [selection?.kind, handleScanZombies]);

  const handleKillProcess = async (
    pid: number,
    creationFt: string,
    label: string,
  ) => {
    try {
      const msg = await killProcessSafe(pid, creationFt);
      notify("ok", `${label}: ${msg}`);
      await refreshStatusOnce();
    } catch (err) {
      notify("err", t("toast.killFailed", { err: String(err) }));
    }
  };

  const handleJumpAnalyzeDrive = (driveRoot: string) => {
    setSelection({ kind: "analyze" });
    void loadAnalyzePath(driveRoot, false);
  };

  const handleAskAiProcess = (proc: ProcessMetric) => {
    const ctx = [
      `Module: Runtime (Process)`,
      `Process: ${proc.name} (PID ${proc.pid})`,
      `RSS: ${proc.rss_bytes} bytes`,
      `Executable: ${proc.exe_path || "(protected / restricted)"}`,
    ].join("\n");
    openAdvisorWithContext(
      `${proc.name} (${proc.pid})`,
      ctx,
      isZh
        ? `请问进程「${proc.name}」（PID ${proc.pid}）是干什么的？结束它有没有风险？`
        : `What is process "${proc.name}" (PID ${proc.pid}), and is it safe to terminate?`,
    );
  };

  const handleAskAiPort = (port: ListeningPortInfo) => {
    const ctx = [
      `Module: Runtime (Listening Port)`,
      `Port: :${port.port} (${port.local_addr})`,
      `Process: ${port.process_name} (PID ${port.pid})`,
      `Executable: ${port.exe_path || "(unknown)"}`,
    ].join("\n");
    openAdvisorWithContext(
      `:${port.port} ${port.process_name}`,
      ctx,
      isZh
        ? `端口 :${port.port} 被「${port.process_name}」(PID ${port.pid}) 占用了，可以安全释放吗？`
        : `Port :${port.port} is held by "${port.process_name}" (PID ${port.pid}). Is it safe to release?`,
    );
  };

  // --- P3 Apps Uninstaller handlers ---
  const loadInstalledApps = useCallback(async () => {
    setAppsLoading(true);
    try {
      const list = await listInstalledApps();
      setInstalledApps(list);
    } catch (err) {
      notify("err", t("toast.appsFailed", { err: String(err) }));
    } finally {
      setAppsLoadedOnce(true);
      setAppsLoading(false);
    }
  }, [notify, t]);

  useEffect(() => {
    if (selection?.kind === "apps" && !appsLoadedOnce && !appsLoading) {
      void loadInstalledApps();
    }
  }, [selection?.kind, appsLoadedOnce, appsLoading, loadInstalledApps]);

  const handleSelectApp = (app: InstalledAppInfo) => {
    leftoversReqSeqRef.current += 1;
    setSelectedApp(app);
    setAppLeftovers([]);
    setLeftoversScanning(false);
  };

  const handleLaunchUninstaller = async (app: InstalledAppInfo) => {
    try {
      const msg = await launchOfficialUninstaller(app);
      notify("info", msg);
    } catch (err) {
      notify("err", t("toast.uninstallFailed", { err: String(err) }));
    }
  };

  const handleScanAppLeftovers = async (app: InstalledAppInfo) => {
    const seq = ++leftoversReqSeqRef.current;
    const targetAppId = app.id;
    setLeftoversScanning(true);
    try {
      const items = await scanAppLeftovers(app);
      if (
        leftoversReqSeqRef.current !== seq ||
        selectedAppIdRef.current !== targetAppId
      ) {
        return;
      }
      setAppLeftovers(items);
      notify(
        "info",
        items.length > 0
          ? t("toast.leftoversFound", { count: items.length })
          : t("toast.leftoversNone"),
      );
    } catch (err) {
      if (
        leftoversReqSeqRef.current === seq &&
        selectedAppIdRef.current === targetAppId
      ) {
        notify("err", t("toast.leftoversScanFailed", { err: String(err) }));
      }
    } finally {
      if (leftoversReqSeqRef.current === seq) {
        setLeftoversScanning(false);
      }
    }
  };

  const handleCleanAppLeftovers = async (
    paths: string[],
    permanent: boolean,
  ) => {
    if (paths.length === 0) return;
    const targetApp = selectedApp;
    setLeftoversCleaning(true);
    try {
      const res = await cleanAppLeftovers(paths, permanent);
      const okCount = res.filter(([, ok]) => ok).length;
      const failCount = res.length - okCount;
      notify(
        failCount > 0 ? "err" : "ok",
        failCount > 0
          ? t("toast.execPartial", { ok: okCount, fail: failCount })
          : t("toast.execDone", { ok: okCount }),
      );
      if (targetApp && selectedAppIdRef.current === targetApp.id) {
        await handleScanAppLeftovers(targetApp);
      }
    } catch (err) {
      notify("err", t("toast.leftoversCleanFailed", { err: String(err) }));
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
        .filter((turn) => !turn.error)
        .slice(-8)
        .map((turn) => ({ role: turn.role, content: turn.content }));

      setAppsAdvisorTurns((prev) => [...prev, uTurn, aTurn]);
      setAppsAdvisorBusy(true);

      const patch = (fn: (turn: UiChatTurn) => UiChatTurn) => {
        setAppsAdvisorTurns((prev) =>
          prev.map((turn) => (turn.id === aId ? fn(turn) : turn)),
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
            locale,
          },
          (ev) => {
            if (ev.type === "delta") {
              patch((turn) => ({
                ...turn,
                content: turn.content + ev.text,
              }));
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
                t("toast.aiPickedApps", { count: ev.picks.length }),
              );
            } else if (ev.type === "error") {
              patch((turn) => ({
                ...turn,
                streaming: false,
                error: ev.message,
              }));
            } else if (ev.type === "done") {
              patch((turn) => ({ ...turn, streaming: false }));
            }
          },
        );
      } catch (err) {
        patch((turn) => ({ ...turn, streaming: false, error: String(err) }));
      } finally {
        patch((turn) => ({ ...turn, streaming: false }));
        setAppsAdvisorBusy(false);
      }
    },
    [appsAdvisorBusy, installedApps, notify, t, locale],
  );

  const handleAskAiApp = (app: InstalledAppInfo) => {
    void sendAppsAdvisorPrompt(
      isZh
        ? `请评估软件「${app.name}」（发布者：${app.publisher || "未知"}，版本：${app.version || "-"}，id=${app.id}）是什么用途？如果建议卸载，请帮我自动勾选它。`
        : `Evaluate app "${app.name}" (publisher: ${app.publisher || "unknown"}, version: ${app.version || "-"}, id=${app.id}). If uninstallable, check it automatically.`,
    );
  };

  const handleAskAiLeftover = (item: AppLeftoverItem) => {
    void sendAppsAdvisorPrompt(
      isZh
        ? `关联应用「${selectedApp?.name ?? "未知"}」的残留目录 ${item.location_kind}（${item.path}，${item.bytes} 字节）可以安全删除吗？`
        : `Is leftover folder ${item.location_kind} (${item.path}, ${item.bytes} bytes) for "${selectedApp?.name ?? "unknown"}" safe to delete?`,
    );
  };

  // --- P3 System Optimize handlers ---
  const loadOptimizeOverview = useCallback(async () => {
    setOptimizeLoading(true);
    try {
      const ov = await getOptimizeOverview();
      setOptimizeOverview(ov);
    } catch (err) {
      notify("err", t("toast.optLoadFailed", { err: String(err) }));
    } finally {
      setOptimizeAttempted(true);
      setOptimizeLoading(false);
    }
  }, [notify, t]);

  useEffect(() => {
    if (
      selection?.kind === "optimize" &&
      !optimizeOverview &&
      !optimizeAttempted &&
      !optimizeLoading
    ) {
      void loadOptimizeOverview();
    }
  }, [
    selection?.kind,
    optimizeOverview,
    optimizeAttempted,
    optimizeLoading,
    loadOptimizeOverview,
  ]);

  const handleRunOptimizeTask = async (taskId: string) => {
    setRunningTaskId(taskId);
    try {
      const res = await runOptimizeTask(taskId);
      setOptimizeRunLog((prev) => [res, ...prev.slice(0, 14)]);
      notify(res.ok ? "ok" : "err", res.message);
      await loadOptimizeOverview();
    } catch (err) {
      notify("err", t("toast.optRunFailed", { err: String(err) }));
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
      notify(
        "ok",
        t("toast.startupToggled", {
          name: item.name,
          state: nextEnabled ? t("opt.enabled") : t("opt.disabled"),
        }),
      );
      await loadOptimizeOverview();
    } catch (err) {
      notify("err", t("toast.startupFailed", { err: String(err) }));
    } finally {
      setTogglingStartupId(null);
    }
  };

  const handleAskAiStartup = (item: StartupItemInfo) => {
    const exeOnly = item.command
      .trim()
      .replace(/^"([^"]+)".*$/, "$1")
      .split(/\s+/)[0]
      .split(/[\\/]/)
      .pop() ?? item.name;
    const ctx = [
      `Module: Optimize (Startup Item)`,
      `Name: ${item.name}`,
      `Scope: ${item.scope}`,
      `State: ${item.enabled ? "enabled" : "disabled"}`,
      `Executable: ${exeOnly}`,
    ].join("\n");
    openAdvisorWithContext(
      item.name,
      ctx,
      isZh
        ? `开机启动项「${item.name}」是做什么的？禁用它会不会影响正常使用？`
        : `What does startup entry "${item.name}" do, and is it safe to disable?`,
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

  // Project -> listening ports micro-badge mapping keyed by normalized full path via Map (UI-P0-3 / UI-P2-14)
  const projectPortsByPath = useMemo(() => {
    const map = new Map<string, number[]>();
    for (const z of zombieSnap?.items ?? []) {
      const rawPath = z.matched_project_path?.trim();
      if (rawPath && z.listening_ports.length > 0) {
        const key = rawPath.replace(/\//g, "\\").replace(/\\+$/, "").toLowerCase();
        const prev = map.get(key) ?? [];
        map.set(key, [...new Set([...prev, ...z.listening_ports])]);
      }
    }
    return map;
  }, [zombieSnap]);

  // Build redacted receipt payload strictly from actual session outcomes (UI-P1-18 / UI-P1-21)
  const receiptInput = useMemo<
    Omit<BuildRedactedReceiptInput, "locale">
  >(() => {
    const topCategories: ReceiptCategoryStat[] = Object.entries(
      sessionCategoryBytes,
    )
      .filter(([, bytes]) => bytes > 0)
      .sort((a, b) => b[1] - a[1])
      .slice(0, 3)
      .map(([catKey, bytes]) => ({
        category: catKey,
        bytes,
      }));

    return {
      reclaimedBytes: sessionReclaimedBytes,
      zombiesKilled: sessionZombiesKilled,
      projectsCount: snapshot?.projects.length ?? 0,
      topCategories,
      elapsedMs:
        deepCleanSnap?.scan_duration_ms ??
        analyzeSnap?.scan_duration_ms ??
        zombieSnap?.scan_duration_ms ??
        0,
    };
  }, [
    sessionCategoryBytes,
    sessionReclaimedBytes,
    sessionZombiesKilled,
    snapshot,
    deepCleanSnap,
    analyzeSnap,
    zombieSnap,
  ]);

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
          zombieL1Count={zombieSnap?.confirmed_count ?? 0}
          projectPortsByPath={projectPortsByPath}
          privacyMask={privacyMask}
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
          ariaLabel={t("splitter.left")}
        />

        {maintenanceMode === "deep_clean" ? (
          <DeepCleanCenterPane
            snapshot={deepCleanSnap}
            scanning={deepCleanScanning}
            checkedIds={deepCleanCheckedIds}
            aiStorageSnap={aiStorageSnap}
            aiStorageScanning={aiStorageScanning}
            compactingDbPath={compactingDbPath}
            lastCompactOutcome={lastCompactOutcome}
            zombieSnap={zombieSnap}
            onToggleItem={handleToggleDeepCleanItem}
            onToggleCategorySafe={handleToggleCategorySafe}
            onRescan={() => void handleRunDeepCleanScan()}
            onRescanAiStorage={() => void handleScanAiStorage()}
            onCompactVscdb={(dbPath, tempDir) =>
              void handleCompactVscdb(dbPath, tempDir)
            }
            onPickVscdbTempDir={async () =>
              pickDirectory(t("dialog.pickVscdbTemp"))
            }
            onCleanAiStoragePaths={(items) =>
              void handleExecuteDeepClean(items, false)
            }
            onJumpRuntimeZombies={() => setSelection({ kind: "status" })}
            onOpenReceipt={() => setReceiptOpen(true)}
            onOpenPath={(p) =>
              void openRawPath(p).catch((e) => notify("err", String(e)))
            }
            onToggleWhitelist={(it) => void handleToggleDeepCleanWhitelist(it)}
            onAskAiItem={handleAskAiDeepCleanItem}
            onNotify={notify}
          />
        ) : maintenanceMode === "analyze" ? (
          <AnalyzeCenterPane
            drives={drives}
            userHome={userHome}
            currentRoot={analyzeRoot}
            snapshot={analyzeSnap}
            scanning={analyzeScanning}
            mftScanning={mftScanning}
            privacyMask={privacyMask}
            selectedTarget={analyzeTarget}
            onTogglePrivacyMask={handleTogglePrivacyMask}
            onSelectRoot={(p) => void loadAnalyzePath(p, false)}
            onPickCustomDir={() => void handlePickAnalyzeDir()}
            onRescan={() => void loadAnalyzePath(analyzeRoot, true)}
            onRunMftTurbo={(letter) => void handleRunMftTurbo(letter)}
            onSelectTarget={setAnalyzeTarget}
            onOpenReceipt={() => setReceiptOpen(true)}
            onOpenPath={(p) =>
              void openRawPath(p).catch((e) =>
                notify(
                  "err",
                  privacyMaskRef.current
                    ? t("toast.analyzeMaskedErr")
                    : String(e),
                ),
              )
            }
            onAskAiTarget={handleAskAiAnalyzeTarget}
            onWhitelistPath={(p, lbl) => void handleWhitelistRawPath(p, lbl)}
          />
        ) : maintenanceMode === "status" ? (
          <StatusCenterPane
            snapshot={statusSnap}
            cpuHistory={cpuHistory}
            zombieSnap={zombieSnap}
            zombieScanning={zombieScanning}
            zombieKilling={zombieKilling}
            zombieOutcomes={zombieOutcomes}
            onRefresh={() => void refreshStatusOnce()}
            onScanZombies={() => void handleScanZombies()}
            onKillZombies={(targets) => void handleKillZombies(targets)}
            onAskAiZombie={handleAskAiZombie}
            onOpenReceipt={() => setReceiptOpen(true)}
            onJumpAnalyzeDrive={handleJumpAnalyzeDrive}
            onKillPid={(pid, ct, lbl) => void handleKillProcess(pid, ct, lbl)}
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
            onConfirmGhProposal={(turnId, visibility, repoName) => {
              if (selection?.kind !== "project") return;
              const targetProjectId = selection.projectId;
              const key = scopeKey;
              setChatsByKey((prev) => ({
                ...prev,
                [key]: (prev[key] ?? []).map((turn) =>
                  turn.id === turnId
                    ? { ...turn, ghProposal: null, ghUploading: true }
                    : turn,
                ),
              }));
              void ghUploadProject(
                targetProjectId,
                visibility,
                repoName ?? undefined,
                false,
              )
                .then((res) => {
                  setChatsByKey((prev) => ({
                    ...prev,
                    [key]: (prev[key] ?? []).map((turn) =>
                      turn.id === turnId
                        ? { ...turn, ghUploading: false, ghResult: res }
                        : turn,
                    ),
                  }));
                  notify(res.ok ? "ok" : "err", res.message);
                  const curSel = selectionRef.current;
                  if (
                    res.ok &&
                    curSel?.kind === "project" &&
                    curSel.projectId === targetProjectId
                  ) {
                    void refreshProjectDetail(targetProjectId, deepClean);
                  }
                })
                .catch((err) => {
                  setChatsByKey((prev) => ({
                    ...prev,
                    [key]: (prev[key] ?? []).map((turn) =>
                      turn.id === turnId
                        ? {
                            ...turn,
                            ghUploading: false,
                            error: String(err),
                          }
                        : turn,
                    ),
                  }));
                });
            }}
            onDismissGhProposal={(turnId) => {
              const key = scopeKey;
              setChatsByKey((prev) => ({
                ...prev,
                [key]: (prev[key] ?? []).map((turn) =>
                  turn.id === turnId ? { ...turn, ghProposal: null } : turn,
                ),
              }));
            }}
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
          ariaLabel={t("splitter.right")}
        />

        {maintenanceMode === "deep_clean" ? (
          <MaintenanceActionPane
            ref={rightStudioRef}
            width={rightWidth}
            selectedItems={selectedDeepCleanItems}
            executing={deepCleanExecuting}
            outcomes={deepCleanOutcomes}
            onExecute={(items, perm) =>
              void handleExecuteDeepClean(items, perm)
            }
            onUnselectItem={handleToggleDeepCleanItem}
            onOpenReceipt={() => setReceiptOpen(true)}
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
            privacyMask={privacyMask}
            deleting={analyzeDeleting}
            onDrillIn={(p) => void loadAnalyzePath(p, false)}
            onOpenPath={(p) =>
              void openRawPath(p).catch((e) =>
                notify(
                  "err",
                  privacyMaskRef.current
                    ? t("toast.analyzeMaskedErr")
                    : String(e),
                ),
              )
            }
            onDeleteTarget={(p, perm) =>
              void handleDeleteAnalyzeTarget(p, perm)
            }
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
            onKillPid={(pid, ct, lbl) => void handleKillProcess(pid, ct, lbl)}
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
            onSelectApp={handleSelectApp}
            onToggleCheckApp={handleToggleCheckApp}
            onClearCheckedApps={handleClearCheckedApps}
            onLaunchUninstaller={(app) => void handleLaunchUninstaller(app)}
            onScanLeftovers={(app) => void handleScanAppLeftovers(app)}
            onCleanLeftovers={(paths, perm) =>
              void handleCleanAppLeftovers(paths, perm)
            }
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
            executing={executing}
            lastOutcomes={lastOutcomes}
            onExecuteItems={(items, perm) => void handleExecuteItems(items, perm)}
            onRetryItemPermanent={(item) => void handleExecuteItems([item], true)}
            onOpenReceipt={() => setReceiptOpen(true)}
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
          const safeNext = { ...next, permanent_delete: false };
          await saveLlmSettings(safeNext);
          const refreshed = await getLlmSettings().catch(() => ({
            ...safeNext,
            api_key: "",
          }));
          setSettings({ ...refreshed, api_key: "", permanent_delete: false });
          notify("ok", t("toast.settingsSaved"));
        }}
        onAddRoot={handleAddRoot}
        onRemoveRoot={handleRemoveRoot}
        onAddWhitelistDir={() => void handleAddWhitelistDir()}
        onRemoveWhitelist={(pk) => void handleRemoveWhitelist(pk)}
      />

      <DeleteProjectDialog
        target={deleteTarget}
        detail={deleteTargetDetail}
        deleting={deletingProject}
        onClose={() => {
          if (!deletingProject) setDeleteTarget(null);
        }}
        onConfirm={handleConfirmDeleteProject}
      />

      <ReceiptDialog
        open={receiptOpen}
        input={receiptInput}
        defaultTheme={renderedScheme}
        onClose={() => setReceiptOpen(false)}
        onNotify={notify}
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
