import { Channel, invoke } from "@tauri-apps/api/core";
import { getCurrentLocale } from "../i18n";
import type {
  ActionExecOptions,
  ActionItem,
  ActionItemOutcome,
  AiStorageSnapshot,
  AnalyzeSnapshot,
  AppBootstrapInfo,
  AppLeftoverItem,
  AtlasEvent,
  BuildRedactedReceiptInput,
  ChatMessage,
  ChatStreamEvent,
  DeepCleanItem,
  DeepCleanOutcome,
  DeepCleanSnapshot,
  DeleteProjectOptions,
  DeleteProjectResult,
  DriveInfo,
  GhUploadResult,
  InstalledAppInfo,
  LlmSettings,
  OpenTarget,
  OptimizeOverview,
  OptimizeRunResult,
  ProjectWorkspaceDetail,
  RedactedReceipt,
  ScanRoot,
  ScanSummary,
  SystemStatusSnapshot,
  VscdbCompactOutcome,
  WhitelistEntry,
  WorkspaceSnapshot,
  ZombieKillOutcome,
  ZombieKillTarget,
  ZombieScanSnapshot,
} from "../types/atlas";
import { formatBytes } from "../utils/format";

export function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

/* ---------- Bilingual Preview Fallback (active only outside Tauri) ---------- */
const NOW_S = Math.floor(Date.now() / 1000);

function isZhPreview(): boolean {
  return getCurrentLocale() === "zh-CN";
}

function buildPreviewSnapshot(zh: boolean): WorkspaceSnapshot {
  return {
    db_revision: "185",
    active_scan: null,
    total_raw_rows: 148,
    global_safe_actions: [
      {
        id: "global:cache:atlas-target",
        tier: "safe",
        action_type: "clean_cache_dir",
        title: "target/",
        reason: zh
          ? "可再生 Rust 构建缓存（4,200 文件），非 Git 跟踪"
          : "Regenerable Rust build cache (4,200 files), untracked by Git",
        bytes: 1_420_000_000,
        capped: false,
        risk_note: null,
        target_path: "C:\\Users\\Dev\\Projects\\RepoAstra\\target",
        branch_ref: null,
        branch_oid: null,
        conversation_ids: [],
        source: "rule",
        default_checked: true,
        active_protected: true,
        project_id: "preview-atlas",
        project_name: "RepoAstra",
      },
      {
        id: "global:cache:nc-next",
        tier: "safe",
        action_type: "clean_cache_dir",
        title: ".next/ & node_modules/",
        reason: zh
          ? "可再生前端构建缓存与依赖目录，非 Git 跟踪"
          : "Regenerable Next.js build cache & dependencies, untracked by Git",
        bytes: 1_940_000_000,
        capped: false,
        risk_note: null,
        target_path: "C:\\Users\\Dev\\Projects\\next-commerce\\.next",
        branch_ref: null,
        branch_oid: null,
        conversation_ids: [],
        source: "rule",
        default_checked: true,
        active_protected: false,
        project_id: "preview-next-commerce",
        project_name: "next-commerce",
      },
      {
        id: "global:cache:worker-target",
        tier: "safe",
        action_type: "clean_cache_dir",
        title: "target/",
        reason: zh
          ? "已休眠 16 天的 Rust 构建目录，可安全释放"
          : "Dormant 16-day Rust build artifacts, safe to reclaim",
        bytes: 2_200_000_000,
        capped: false,
        risk_note: null,
        target_path: "C:\\Users\\Dev\\Projects\\rust-stream-worker\\target",
        branch_ref: null,
        branch_oid: null,
        conversation_ids: [],
        source: "rule",
        default_checked: true,
        active_protected: false,
        project_id: "preview-rust-worker",
        project_name: "rust-stream-worker",
      },
    ],
    global_reclaimable_bytes: 5_840_000_000,
    global_reclaimable_capped: false,
    projects: [
      {
        project: {
          id: "preview-atlas",
          name: "RepoAstra",
          kind: "git",
          git_detected: true,
          git_trust: "verified",
          location_id: 1,
          location_state: "present",
          display_path: "C:\\Users\\Dev\\Projects\\RepoAstra",
          repo_id: 1,
          checkout_id: 1,
          is_worktree: false,
          is_submodule: false,
          origin_url_norm: "https://github.com/repoastra/RepoAstra",
          sources: ["agy", "codex", "ide", "disk"],
          distinct_evidence_count: 14,
          last_seen_s: NOW_S - 180,
          triage: { bucket: null, note: "", tags: [], user_revision: 0 },
          candidate_edge_count: 0,
        },
        project_signal: "agy_project",
        top_conversation_count: 4,
        subagent_count: 2,
        attached_clone_count: 0,
        attached_clones: [],
        reclaimable_bytes: 1_700_000_000,
        reclaimable_capped: false,
        branch_count: 3,
        dirty_count: 2,
        safe_action_count: 2,
        top_conversations: [
          {
            id: "demo-conv-1",
            source: "agy",
            title: zh
              ? "NtQueryDirectoryFileEx 并行空间分析与 Treemap 实现"
              : "NtQueryDirectoryFileEx parallel scanner & Squarified Treemap",
            preview: zh
              ? "16 线程动态工作捐赠遍历 + 4 层内存目录树秒开缓存"
              : "16-thread work-stealing walk + 4-level instant memory tree cache",
            seen_s: NOW_S - 180,
            step_count: 42,
            subagent_count: 2,
            workspace_path: "C:\\Users\\Dev\\Projects\\RepoAstra",
            project_id_native: "proj-atlas",
            archived: false,
            is_active_recent: true,
            stale_days: 0,
            stale_candidate: false,
          },
          {
            id: "demo-conv-2",
            source: "codex",
            title: zh
              ? "自动寻觅本机项目与 IDE 近期工作区嗅探"
              : "Zero-config local project discovery & IDE workspace sniffing",
            preview: zh
              ? "只读快照解析 VS Code / Cursor state.vscdb"
              : "Read-only SQLite snapshot parser for VS Code / Cursor state.vscdb",
            seen_s: NOW_S - 86400 * 2,
            step_count: 18,
            subagent_count: 0,
            workspace_path: "C:\\Users\\Dev\\Projects\\RepoAstra",
            project_id_native: "proj-atlas",
            archived: false,
            is_active_recent: false,
            stale_days: 2,
            stale_candidate: false,
          },
        ],
        agy_project_ids: ["proj-atlas"],
        codex_project_ids: ["codex-atlas"],
      },
      {
        project: {
          id: "preview-next-commerce",
          name: "next-commerce",
          kind: "git",
          git_detected: true,
          git_trust: "verified",
          location_id: 2,
          location_state: "present",
          display_path: "C:\\Users\\Dev\\Projects\\next-commerce",
          repo_id: 2,
          checkout_id: 2,
          is_worktree: false,
          is_submodule: false,
          origin_url_norm: "https://github.com/acme/next-commerce",
          sources: ["claude", "ide", "disk"],
          distinct_evidence_count: 22,
          last_seen_s: NOW_S - 86400 * 11,
          triage: { bucket: null, note: "", tags: [], user_revision: 0 },
          candidate_edge_count: 2,
        },
        project_signal: "git_repo",
        top_conversation_count: 6,
        subagent_count: 4,
        attached_clone_count: 2,
        reclaimable_bytes: 1_940_000_000,
        reclaimable_capped: false,
        branch_count: 5,
        dirty_count: 0,
        safe_action_count: 3,
        attached_clones: [
          {
            project_row_id: "clone-1",
            name: "next-commerce-wt",
            display_path:
              "C:\\Users\\Dev\\.gemini\\antigravity\\scratch\\swarm-work\\ui-review\\next-commerce",
            clone_kind: "swarm_clone",
            location_state: "present",
            origin_url_norm: "https://github.com/acme/next-commerce",
            last_seen_s: NOW_S - 86400 * 11,
            bytes: 420_000_000,
            is_clean_git: true,
            safe_to_auto_select: true,
          },
        ],
        top_conversations: [
          {
            id: "conv-nc-1",
            source: "claude",
            title: "Checkout flow refactor & Stripe webhook tests",
            preview: "Migrated payment intents to edge handlers",
            seen_s: NOW_S - 86400 * 11,
            step_count: 28,
            subagent_count: 4,
            workspace_path: "C:\\Users\\Dev\\Projects\\next-commerce",
            project_id_native: "proj-nc",
            archived: false,
            is_active_recent: false,
            stale_days: 11,
            stale_candidate: false,
          },
        ],
        agy_project_ids: [],
        codex_project_ids: [],
      },
      {
        project: {
          id: "preview-rust-worker",
          name: "rust-stream-worker",
          kind: "git",
          git_detected: true,
          git_trust: "verified",
          location_id: 3,
          location_state: "present",
          display_path: "C:\\Users\\Dev\\Projects\\rust-stream-worker",
          repo_id: 3,
          checkout_id: 3,
          is_worktree: false,
          is_submodule: false,
          origin_url_norm: "https://github.com/acme/rust-stream-worker",
          sources: ["disk", "ide"],
          distinct_evidence_count: 4,
          last_seen_s: NOW_S - 86400 * 16,
          triage: { bucket: null, note: "", tags: [], user_revision: 0 },
          candidate_edge_count: 0,
        },
        project_signal: "git_repo",
        top_conversation_count: 0,
        subagent_count: 0,
        attached_clone_count: 0,
        attached_clones: [],
        reclaimable_bytes: 2_200_000_000,
        reclaimable_capped: false,
        branch_count: 2,
        dirty_count: 0,
        safe_action_count: 1,
        top_conversations: [],
        agy_project_ids: [],
        codex_project_ids: [],
      },
      {
        project: {
          id: "preview-ml-sandbox",
          name: "ml-eval-sandbox",
          kind: "directory",
          git_detected: false,
          git_trust: "na",
          location_id: 4,
          location_state: "present",
          display_path: "C:\\Users\\Dev\\Projects\\ml-eval-sandbox",
          repo_id: null,
          checkout_id: null,
          is_worktree: false,
          is_submodule: false,
          origin_url_norm: null,
          sources: ["disk"],
          distinct_evidence_count: 1,
          last_seen_s: NOW_S - 86400 * 19,
          triage: { bucket: null, note: "", tags: [], user_revision: 0 },
          candidate_edge_count: 0,
        },
        project_signal: "manifest_dir",
        top_conversation_count: 0,
        subagent_count: 0,
        attached_clone_count: 0,
        attached_clones: [],
        reclaimable_bytes: 480_000_000,
        reclaimable_capped: false,
        branch_count: 0,
        dirty_count: 0,
        safe_action_count: 1,
        top_conversations: [],
        agy_project_ids: [],
        codex_project_ids: [],
      },
    ],
    standalone_conversations: [
      {
        id: "outside-1",
        source: "agy",
        title: "Quick regex benchmark & UTF-16 profiling",
        preview: "One-off scratch conversation outside project roots",
        seen_s: NOW_S - 86400 * 5,
        step_count: 2,
        subagent_count: 0,
        workspace_path: null,
        project_id_native: "outside-of-project",
        archived: false,
        is_active_recent: false,
        stale_days: 5,
        stale_candidate: true,
      },
    ],
    orphan_clones: [],
  };
}

let previewSettings: LlmSettings = {
  provider: "openai_compat",
  base_url: "https://api.openai.com/v1",
  api_key: "",
  model: "gpt-4.1-mini",
  compact_model: "",
  permanent_delete: false,
  auto_discover_projects: true,
};

let previewZombiesKilledPids = new Set<number>();
let previewVscdbCompactedIds = new Set<string>();

export async function subscribeEvents(
  onEvent: (ev: AtlasEvent) => void,
): Promise<AppBootstrapInfo> {
  if (!isTauriRuntime()) {
    return {
      db_path: "%LOCALAPPDATA%\\RepoAstra\\atlas.sqlite",
      db_revision: "185",
      git_available: true,
      git_version: "git version 2.56.0",
    };
  }
  const ch = new Channel<AtlasEvent>();
  ch.onmessage = onEvent;
  return invoke<AppBootstrapInfo>("subscribe_events", { onEvent: ch });
}

export async function startScan(): Promise<ScanSummary> {
  if (!isTauriRuntime()) {
    return { scan_id: "preview", state: "complete", db_revision: "186" };
  }
  return invoke<ScanSummary>("start_scan", { scope: null });
}

export async function cancelScan(scanId?: string): Promise<boolean> {
  if (!isTauriRuntime()) return false;
  return invoke<boolean>("cancel_scan", { scanId: scanId ?? null });
}

export async function getWorkspaceSnapshot(): Promise<WorkspaceSnapshot> {
  if (!isTauriRuntime()) {
    return buildPreviewSnapshot(isZhPreview());
  }
  return invoke<WorkspaceSnapshot>("get_workspace_snapshot");
}

export async function inspectProjectWorkspace(
  projectId: string,
  deepClean: boolean,
): Promise<ProjectWorkspaceDetail> {
  if (!isTauriRuntime()) {
    const zh = isZhPreview();
    const snap = buildPreviewSnapshot(zh);
    const summary =
      snap.projects.find((p) => p.project.id === projectId) ?? snap.projects[0];
    return {
      summary,
      readme_excerpt:
        "# " +
        summary.project.name +
        (zh
          ? "\n面向 Windows AI 编程工作流的原生项目工作台、极速空间块图与运行时卫生工具。"
          : "\nNative Windows AI developer workbench, fast Squarified Treemap analyzer, and runtime hygiene tool."),
      manifests: ["Cargo.toml", "package.json", "README.md"],
      top_entries: [
        { name: "target", is_dir: true, bytes: 1_420_000_000 },
        { name: "crates", is_dir: true, bytes: 0 },
        { name: "apps", is_dir: true, bytes: 0 },
      ],
      health: {
        project_id: summary.project.id,
        repo_health: {
          git_status: "ok",
          observed_at: NOW_S,
          is_shallow: false,
          object_format: "sha1",
          base_ref: "refs/heads/main",
          base_oid: "abc1234",
          worktrees_complete: true,
          remotes_complete: true,
          refs_complete: true,
          remotes: [],
          origin_url: summary.project.origin_url_norm,
          origin_url_norm: summary.project.origin_url_norm,
          worktrees: [],
          active_worktree_count: 1,
          branches: [
            {
              refname: "refs/heads/main",
              short_name: "main",
              tip_oid: "abc1234",
              base_oid: "abc1234",
              is_head: true,
              is_protected: true,
              protected_reasons: ["head_branch"],
              reachable_from_base: "yes",
              upstream: null,
              upstream_missing: "unknown",
              upstream_ahead: null,
              upstream_behind: null,
              last_commit_s: NOW_S - 600,
              unknown_reason: null,
            },
            {
              refname: "refs/heads/feat/old-ui",
              short_name: "feat/old-ui",
              tip_oid: "def5678",
              base_oid: "abc1234",
              is_head: false,
              is_protected: false,
              protected_reasons: [],
              reachable_from_base: "no",
              upstream: null,
              upstream_missing: "unknown",
              upstream_ahead: null,
              upstream_behind: null,
              last_commit_s: NOW_S - 86400 * 10,
              unknown_reason: null,
            },
          ],
          remote_ref_count: 0,
          tag_count: 0,
          latest_commit_s: NOW_S - 600,
        },
        checkout_health: {
          git_status: "ok",
          observed_at: NOW_S,
          status_complete: true,
          head_oid: "abc1234",
          head_branch: "main",
          upstream: null,
          ahead: null,
          behind: null,
          dirty_tracked_count: 2,
          untracked_count: 1,
          untracked_mode: "all",
          submodule_dirty_count: 0,
          recent_commits: [
            {
              oid: "abc1234567",
              timestamp_s: NOW_S - 600,
              author: "dev",
              subject: "feat: auto-discover local projects & Squarified Treemap",
            },
          ],
          readme_excerpt: null,
          untracked_paths_sample: [],
        },
      },
      caches: [
        {
          rel_path: "target",
          abs_path: `${summary.project.display_path}\\target`,
          kind: "target",
          bytes: 1_420_000_000,
          file_count: 4200,
          tracked_by_git: false,
          safe_to_auto_select: true,
        },
        {
          rel_path: "apps/desktop-ui/node_modules",
          abs_path: `${summary.project.display_path}\\apps\\desktop-ui\\node_modules`,
          kind: "node_modules",
          bytes: 280_000_000,
          file_count: 9100,
          tracked_by_git: false,
          safe_to_auto_select: true,
        },
      ],
      clones: [],
      conversations: summary.top_conversations,
      gh_status: {
        gh_installed: true,
        gh_authenticated: true,
        gh_account: "dev",
        has_origin: Boolean(summary.project.origin_url_norm),
        origin_url: summary.project.origin_url_norm,
        sensitive_files: [],
      },
      actions: [
        {
          id: "cache:target",
          tier: "safe",
          action_type: "clean_cache_dir",
          title: "target/",
          reason: zh
            ? "可再生 Rust 构建缓存（4,200 个文件），非 Git 跟踪"
            : "Regenerable Rust build cache (4,200 files), untracked by Git",
          bytes: 1_420_000_000,
          risk_note: null,
          target_path: `${summary.project.display_path}\\target`,
          branch_ref: null,
          branch_oid: null,
          conversation_ids: [],
          source: "rule",
          default_checked: true,
        },
        {
          id: "branch:refs/heads/feat/old-ui",
          tier: "review",
          action_type: "delete_branch",
          title: zh ? "分支 feat/old-ui" : "Branch feat/old-ui",
          reason: zh
            ? "尚未合入基线，可先点右侧问 AI 确认用途"
            : "Not merged into default base; click Ask AI to verify before deleting",
          bytes: null,
          risk_note: zh ? "未合入默认基线" : "Unmerged into base branch",
          target_path: null,
          branch_ref: "refs/heads/feat/old-ui",
          branch_oid: "def5678",
          conversation_ids: [],
          source: "rule",
          default_checked: false,
        },
      ],
      deep_clean: deepClean,
    };
  }
  return invoke<ProjectWorkspaceDetail>("inspect_project_workspace", {
    projectId,
    deepClean,
  });
}

export async function executeActionItems(
  projectId: string | null,
  items: ActionItem[],
  options?: ActionExecOptions,
): Promise<ActionItemOutcome[]> {
  if (!isTauriRuntime()) {
    const zh = isZhPreview();
    return items.map((it) => ({
      id: it.id,
      action_type: it.action_type,
      title: it.title,
      ok: true,
      message: zh
        ? `预览模式：已模拟清理 ${it.title}`
        : `Preview: simulated cleanup of ${it.title}`,
      freed_bytes: it.bytes ?? 0,
      url: null,
    }));
  }
  return invoke<ActionItemOutcome[]>("execute_action_items", {
    projectId,
    items,
    options: options ?? null,
  });
}

export async function deleteProject(
  projectId: string,
  options: DeleteProjectOptions,
): Promise<DeleteProjectResult> {
  if (!isTauriRuntime()) {
    const zh = isZhPreview();
    return {
      ok: false,
      project_id: projectId,
      project_name: "",
      deleted_dir: false,
      deleted_clones: 0,
      deleted_conversations: 0,
      removed_from_db: false,
      db_revision: 0,
      message: zh
        ? "预览模式无法执行删除，请在桌面应用中操作。"
        : "Project deletion is disabled in browser preview; run in the desktop app.",
      warnings: [],
    };
  }
  return invoke<DeleteProjectResult>("delete_project", {
    projectId,
    options,
  });
}

export async function ghUploadProject(
  projectId: string,
  visibility: "private" | "public",
  repoName?: string,
  allowSensitive = false,
): Promise<GhUploadResult> {
  if (!isTauriRuntime()) {
    const zh = isZhPreview();
    return {
      ok: true,
      repo_url: `https://github.com/repoastra/${repoName || "RepoAstra"}`,
      message: zh
        ? "预览模式：已模拟推送至 GitHub"
        : "Preview: simulated push to GitHub",
      command_output: "",
    };
  }
  return invoke<GhUploadResult>("gh_upload_project", {
    projectId,
    visibility,
    repoName: repoName?.trim() || null,
    allowSensitive,
  });
}

export async function getLlmSettings(): Promise<LlmSettings> {
  if (!isTauriRuntime()) return { ...previewSettings };
  return invoke<LlmSettings>("get_llm_settings");
}

export async function saveLlmSettings(settings: LlmSettings): Promise<void> {
  if (!isTauriRuntime()) {
    const action = settings.api_key_action ?? (settings.api_key ? "replace" : "keep");
    let hasKey = Boolean(previewSettings.has_stored_api_key);
    if (action === "clear") {
      hasKey = false;
    } else if (action === "replace") {
      if (!settings.api_key.trim()) {
        throw new Error("API key cannot be empty or whitespace.");
      }
      hasKey = true;
    }
    previewSettings = {
      ...settings,
      api_key: "",
      has_stored_api_key: hasKey,
      api_key_action: undefined,
      permanent_delete: false,
    };
    return;
  }
  return invoke<void>("save_llm_settings", {
    settings: { ...settings, permanent_delete: false },
  });
}

export async function cancelChat(): Promise<boolean> {
  if (!isTauriRuntime()) return false;
  return invoke<boolean>("cancel_chat");
}

export async function chatAgentTurn(
  params: {
    projectId: string | null;
    standaloneMode: boolean;
    globalMode?: boolean;
    maintenanceContext?: string | null;
    appsContext?: InstalledAppInfo[] | null;
    deepClean: boolean;
    messages: ChatMessage[];
    locale?: "en-US" | "zh-CN";
  },
  onEvent: (ev: ChatStreamEvent) => void,
): Promise<void> {
  if (!isTauriRuntime()) {
    const zh = isZhPreview();
    if (params.appsContext) {
      onEvent({
        type: "delta",
        text: zh
          ? "已分析 6 款已安装应用，自动避开驱动、运行库与主力开发工具，为你勾选 3 款体积偏大或功能重复的候选项供审阅："
          : "Screened 6 installed apps while protecting drivers, runtimes, and core dev tools. Checked 3 oversized or duplicate candidates for your review:",
      });
      onEvent({
        type: "app_picks_proposed",
        picks: [
          {
            app_id: "demo:adobe-media",
            tier: "review",
            reason: zh
              ? "体积 6.4 GB，如无近期剪辑需求可释放"
              : "6.4 GB footprint; safe to remove if video editing is unused",
          },
          {
            app_id: "demo:legacy-player",
            tier: "safe",
            reason: zh
              ? "重复的本地媒体播放器工具"
              : "Duplicate local media player utility",
          },
          {
            app_id: "demo:cloud-drive-dup",
            tier: "safe",
            reason: zh
              ? "与主力云盘功能重复的客户端"
              : "Redundant cloud sync client alongside primary drive",
          },
        ],
      });
      onEvent({ type: "done" });
      return;
    }
    const reply = params.maintenanceContext
      ? zh
        ? "这是 **Preview 模式** 下的清理建议：\n\n- 该目标属于可重建缓存或已脱离宿主的孤立进程，清理后不影响核心源码与配置。\n- **结论：建议清理**（如需长期保留，也可点击行内按钮加入白名单）。"
        : "**Preview mode advisory:**\n\n- This target is a regenerable runtime cache or detached process with no impact on source code or protected credentials.\n- **Verdict: Safe to clean** (or whitelist inline if you prefer to keep it)."
      : zh
        ? "已结合 Git 状态、对话历史与缓存扫描完成项目体检：\n\n- 检测到 `target/` 构建缓存（1.4 GB），非 Git 跟踪，已打标为**可信一键清理**。\n- 分支 `feat/old-ui` 尚未合入 `main` 且距今 10 天，已归入**需逐项勾选**区待确认。\n- 如需备份或发布到 GitHub，可使用右栏 GitHub 面板确认后通过 `gh` 推送。"
        : "Project audit complete across Git state, conversations, and build caches:\n\n- Detected `target/` build cache (1.4 GB), untracked by Git — tagged under **Safe 1-Click Cleanup**.\n- Branch `feat/old-ui` is unmerged into `main` (10d old) — placed in **Manual Review**.\n- To back up or publish, review remote status in the right **GitHub** section and push via `gh`.";
    onEvent({ type: "delta", text: reply });
    onEvent({ type: "done" });
    return;
  }
  const ch = new Channel<ChatStreamEvent>();
  ch.onmessage = onEvent;
  return invoke<void>("chat_agent_turn", {
    projectId: params.projectId,
    standaloneMode: params.standaloneMode,
    globalMode: params.globalMode ?? false,
    maintenanceContext: params.maintenanceContext ?? null,
    appsContext: params.appsContext ?? null,
    deepClean: params.deepClean,
    messages: params.messages,
    locale: params.locale ?? getCurrentLocale(),
    onEvent: ch,
  });
}

export async function listScanRoots(): Promise<ScanRoot[]> {
  if (!isTauriRuntime()) return [];
  return invoke<ScanRoot[]>("list_scan_roots");
}

export async function listAutoScanRoots(): Promise<string[]> {
  if (!isTauriRuntime()) {
    return [
      "C:\\Users\\Dev\\Projects",
      "C:\\Users\\Dev\\Documents",
      "C:\\Users\\Dev\\Desktop",
    ];
  }
  return invoke<string[]>("list_auto_scan_roots");
}

export async function addScanRoot(
  path: string,
  label?: string,
): Promise<ScanRoot[]> {
  if (!isTauriRuntime()) return [];
  return invoke<ScanRoot[]>("add_scan_root", {
    path,
    label: label ?? null,
    followSymlinks: false,
    maxDepth: 4,
  });
}

export async function removeScanRoot(id: number): Promise<ScanRoot[]> {
  if (!isTauriRuntime()) return [];
  return invoke<ScanRoot[]>("remove_scan_root", { id });
}

export async function pickDirectory(title?: string): Promise<string | null> {
  if (!isTauriRuntime()) return null;
  return invoke<string | null>("pick_directory", { title: title ?? null });
}

export async function openProjectTarget(
  projectId: string,
  target: OpenTarget,
): Promise<{ launched: string; path: string }> {
  if (!isTauriRuntime()) return { launched: target, path: "" };
  return invoke<{ launched: string; path: string }>("open_project_target", {
    projectId,
    target,
  });
}

export async function getCachedDeepClean(): Promise<DeepCleanSnapshot | null> {
  if (!isTauriRuntime()) return null;
  return invoke<DeepCleanSnapshot | null>("get_cached_deep_clean");
}

export async function scanDeepClean(): Promise<DeepCleanSnapshot> {
  if (!isTauriRuntime()) {
    const zh = isZhPreview();
    return {
      scanned_at_s: NOW_S,
      scan_duration_ms: 842,
      from_cache: false,
      total_bytes: 21_480_000_000,
      safe_bytes: 13_820_000_000,
      categories: [
        {
          category: "ai_care",
          label: zh ? "AI 工具清理" : "AI Care",
          total_bytes: 1_240_000_000,
          safe_bytes: 1_240_000_000,
          item_count: 3,
          safe_count: 3,
        },
        {
          category: "dev_caches",
          label: zh ? "全局开发缓存" : "Dev Caches",
          total_bytes: 10_640_000_000,
          safe_bytes: 9_540_000_000,
          item_count: 5,
          safe_count: 4,
        },
        {
          category: "system_junk",
          label: zh ? "系统与应用垃圾" : "System Junk",
          total_bytes: 7_420_000_000,
          safe_bytes: 3_040_000_000,
          item_count: 3,
          safe_count: 2,
        },
        {
          category: "installers",
          label: zh ? "残余安装包" : "Installers",
          total_bytes: 2_180_000_000,
          safe_bytes: 0,
          item_count: 2,
          safe_count: 0,
        },
      ],
      items: [
        {
          id: "ai:agy:cache",
          category: "ai_care",
          group: "Antigravity",
          title: zh ? "Antigravity 运行缓存" : "Antigravity Runtime Cache",
          path: "C:\\Users\\Dev\\.gemini\\antigravity\\cache",
          bytes: 460_000_000,
          file_count: 680,
          capped: false,
          tier: "safe",
          default_checked: true,
          action_kind: "delete_dir_contents",
          reason: zh
            ? "可重建运行缓存，不影响配置、记忆与知识库"
            : "Regenerable runtime cache; configs, memory, and skills stay protected",
          risk_note: null,
          last_modified_s: NOW_S - 86400 * 2,
          stale_days: 2,
          is_stale_highlight: false,
          whitelisted: false,
        },
        {
          id: "ai:claude:debug",
          category: "ai_care",
          group: "Claude Code",
          title: zh ? "Claude Code 调试日志" : "Claude Code Debug Logs",
          path: "C:\\Users\\Dev\\.claude\\debug",
          bytes: 520_000_000,
          file_count: 142,
          capped: false,
          tier: "safe",
          default_checked: true,
          action_kind: "delete_dir_contents",
          reason: zh
            ? "运行时调试日志，保留 settings.json 与 skills"
            : "Runtime debug logs; preserves settings.json, CLAUDE.md, and skills",
          risk_note: null,
          last_modified_s: NOW_S - 86400 * 5,
          stale_days: 5,
          is_stale_highlight: false,
          whitelisted: false,
        },
        {
          id: "ai:codex:cache",
          category: "ai_care",
          group: "Codex",
          title: zh ? "Codex 运行缓存" : "Codex Runtime Cache",
          path: "C:\\Users\\Dev\\.codex\\cache",
          bytes: 260_000_000,
          file_count: 94,
          capped: false,
          tier: "safe",
          default_checked: true,
          action_kind: "delete_dir_contents",
          reason: zh
            ? "可重建缓存，保留 config.toml 与 auth.json"
            : "Regenerable cache; preserves config.toml and auth.json",
          risk_note: null,
          last_modified_s: NOW_S - 86400 * 4,
          stale_days: 4,
          is_stale_highlight: false,
          whitelisted: false,
        },
        {
          id: "dev:bun:cache",
          category: "dev_caches",
          group: "Node / JS",
          title: zh ? "Bun 全局包缓存" : "Bun Global Package Cache",
          path: "C:\\Users\\Dev\\.bun\\install\\cache",
          bytes: 3_120_000_000,
          file_count: 28_400,
          capped: false,
          tier: "safe",
          default_checked: true,
          action_kind: "delete_dir_contents",
          reason: zh
            ? "全局包下载缓存，下次安装按需重新拉取"
            : "Global package download cache; re-fetched on demand",
          risk_note: null,
          last_modified_s: NOW_S - 86400 * 9,
          stale_days: 9,
          is_stale_highlight: false,
          whitelisted: false,
        },
        {
          id: "dev:npm:cache",
          category: "dev_caches",
          group: "Node / JS",
          title: zh ? "npm 全局缓存 (npm-cache)" : "npm Global Cache (npm-cache)",
          path: "C:\\Users\\Dev\\AppData\\Local\\npm-cache",
          bytes: 2_680_000_000,
          file_count: 19_200,
          capped: false,
          tier: "safe",
          default_checked: true,
          action_kind: "delete_dir_contents",
          reason: zh
            ? "可再生 npm tarball 缓存"
            : "Regenerable npm tarball cache",
          risk_note: null,
          last_modified_s: NOW_S - 86400 * 12,
          stale_days: 12,
          is_stale_highlight: false,
          whitelisted: false,
        },
        {
          id: "dev:go:build",
          category: "dev_caches",
          group: "Go",
          title: zh ? "Go 编译缓存 (go-build)" : "Go Build Cache (go-build)",
          path: "C:\\Users\\Dev\\AppData\\Local\\go-build",
          bytes: 2_340_000_000,
          file_count: 14_100,
          capped: false,
          tier: "safe",
          default_checked: true,
          action_kind: "delete_dir_contents",
          reason: zh
            ? "Go 构建对象缓存，可安全重建"
            : "Compiled Go object cache; safely rebuilt on next build",
          risk_note: null,
          last_modified_s: NOW_S - 86400 * 14,
          stale_days: 14,
          is_stale_highlight: false,
          whitelisted: false,
        },
        {
          id: "dev:cargo:src",
          category: "dev_caches",
          group: "Rust / Cargo",
          title: zh
            ? "Cargo 解压源码缓存 (registry/src)"
            : "Cargo Extracted Sources (registry/src)",
          path: "C:\\Users\\Dev\\.cargo\\registry\\src",
          bytes: 1_400_000_000,
          file_count: 16_800,
          capped: false,
          tier: "safe",
          default_checked: true,
          action_kind: "delete_dir_contents",
          reason: zh
            ? "已解压的 crate 源码缓存，下次编译自动恢复"
            : "Unpacked crate sources; automatically restored on next cargo build",
          risk_note: null,
          last_modified_s: NOW_S - 86400 * 10,
          stale_days: 10,
          is_stale_highlight: false,
          whitelisted: false,
        },
        {
          id: "dev:pnpm:store",
          category: "dev_caches",
          group: "Node / JS",
          title: zh
            ? "pnpm 内容寻址仓库 (pnpm/store)"
            : "pnpm Content-Addressable Store",
          path: "C:\\Users\\Dev\\AppData\\Local\\pnpm\\store",
          bytes: 1_100_000_000,
          file_count: 32_000,
          capped: false,
          tier: "review",
          default_checked: false,
          action_kind: "delete_dir_contents",
          reason: zh
            ? "全局硬链包仓库，清理后下次 install 需重下"
            : "Global hard-linked store; packages re-download on next install",
          risk_note: zh ? "需人工确认" : "Requires confirmation",
          last_modified_s: NOW_S - 86400 * 6,
          stale_days: 6,
          is_stale_highlight: false,
          whitelisted: false,
        },
        {
          id: "sys:temp",
          category: "system_junk",
          group: zh ? "Windows 系统" : "Windows System",
          title: zh ? "当前用户临时目录 (%TEMP%)" : "User Temp Directory (%TEMP%)",
          path: "C:\\Users\\Dev\\AppData\\Local\\Temp",
          bytes: 2_420_000_000,
          file_count: 4_120,
          capped: false,
          tier: "safe",
          default_checked: true,
          action_kind: "delete_dir_contents",
          reason: zh
            ? "应用运行遗留临时文件，占用中文件自动跳过"
            : "Temporary runtime files; locked in-use files are skipped automatically",
          risk_note: null,
          last_modified_s: NOW_S - 3600,
          stale_days: 0,
          is_stale_highlight: false,
          whitelisted: false,
        },
        {
          id: "sys:edge:cache",
          category: "system_junk",
          group: zh ? "浏览器缓存" : "Browser Cache",
          title: zh
            ? "Microsoft Edge 页面与代码缓存"
            : "Microsoft Edge HTTP & Code Cache",
          path: "C:\\Users\\Dev\\AppData\\Local\\Microsoft\\Edge\\User Data\\Default\\Cache",
          bytes: 620_000_000,
          file_count: 2_310,
          capped: false,
          tier: "safe",
          default_checked: true,
          action_kind: "delete_dir_contents",
          reason: zh
            ? "不影响 Cookie、密码、书签与登录态"
            : "Leaves cookies, passwords, bookmarks, and login sessions untouched",
          risk_note: null,
          last_modified_s: NOW_S - 7200,
          stale_days: 0,
          is_stale_highlight: false,
          whitelisted: false,
        },
        {
          id: "sys:recycle",
          category: "system_junk",
          group: zh ? "Windows 系统" : "Windows System",
          title: zh ? "Windows 回收站（64 项）" : "Windows Recycle Bin (64 items)",
          path: "",
          bytes: 4_380_000_000,
          file_count: 64,
          capped: false,
          tier: "review",
          default_checked: false,
          action_kind: "empty_recycle_bin",
          reason: zh
            ? "清空后无法还原，默认不勾选"
            : "Irreversible once emptied; unchecked by default",
          risk_note: zh ? "清空后不可恢复" : "Cannot be restored",
          last_modified_s: NOW_S - 86400,
          stale_days: 1,
          is_stale_highlight: false,
          whitelisted: false,
        },
        {
          id: "inst:1",
          category: "installers",
          group: zh ? "下载目录安装包" : "Downloads Installers",
          title: "DockerDesktopInstaller-4.38.exe",
          path: "C:\\Users\\Dev\\Downloads\\DockerDesktopInstaller-4.38.exe",
          bytes: 1_240_000_000,
          file_count: 1,
          capped: false,
          tier: "review",
          default_checked: false,
          action_kind: "delete_path",
          reason: zh
            ? "安装完成后可清理的残余安装镜像（默认不勾选）"
            : "Residual setup binary after installation (unchecked by default)",
          risk_note: null,
          last_modified_s: NOW_S - 86400 * 32,
          stale_days: 32,
          is_stale_highlight: true,
          whitelisted: false,
        },
        {
          id: "inst:2",
          category: "installers",
          group: zh ? "下载目录安装包" : "Downloads Installers",
          title: "LLVM-20.1.0-win64.exe",
          path: "C:\\Users\\Dev\\Downloads\\LLVM-20.1.0-win64.exe",
          bytes: 940_000_000,
          file_count: 1,
          capped: false,
          tier: "review",
          default_checked: false,
          action_kind: "delete_path",
          reason: zh
            ? "闲置超过 14 天的下载安装包"
            : "Idle installer binary untouched for >14 days",
          risk_note: null,
          last_modified_s: NOW_S - 86400 * 24,
          stale_days: 24,
          is_stale_highlight: true,
          whitelisted: false,
        },
      ],
      protected_summary: zh
        ? [
            "~/.ssh、~/.aws、~/.kube、~/.gnupg（密钥与凭据目录）",
            "~/.claude/settings.json、CLAUDE.md、skills、projects/*/memory",
            "~/.codex/config.toml、auth.json、skills",
            "~/.gemini/config、antigravity/knowledge、skills、rules",
            "Cursor / VS Code state.vscdb、WSL2 *.vhdx、LM Studio backends/",
          ]
        : [
            "~/.ssh, ~/.aws, ~/.kube, ~/.gnupg (credentials & keys)",
            "~/.claude/settings.json, CLAUDE.md, skills, projects/*/memory",
            "~/.codex/config.toml, auth.json, skills",
            "~/.gemini/config, antigravity/knowledge, skills, rules",
            "Cursor / VS Code state.vscdb, WSL2 *.vhdx, LM Studio backends/",
          ],
    };
  }
  return invoke<DeepCleanSnapshot>("scan_deep_clean");
}

export async function executeDeepCleanItems(
  items: DeepCleanItem[],
  permanent = false,
): Promise<DeepCleanOutcome[]> {
  if (!isTauriRuntime()) {
    const zh = isZhPreview();
    return items.map((it) => ({
      id: it.id,
      title: it.title,
      ok: true,
      message: zh
        ? permanent
          ? "预览模式：模拟单次永久删除完成"
          : "预览模式：模拟移入回收站完成"
        : permanent
          ? "Preview: simulated one-time permanent delete"
          : "Preview: simulated move to Recycle Bin",
      freed_bytes: it.bytes,
      retry_permanent_eligible: false,
    }));
  }
  return invoke<DeepCleanOutcome[]>("execute_deep_clean_items", {
    items,
    permanent,
  });
}

export async function listWhitelist(): Promise<WhitelistEntry[]> {
  if (!isTauriRuntime()) return [];
  return invoke<WhitelistEntry[]>("list_whitelist");
}

export async function addWhitelistEntry(
  displayPath: string,
  label?: string,
): Promise<WhitelistEntry> {
  if (!isTauriRuntime()) {
    return {
      path_key: displayPath.toLowerCase(),
      display_path: displayPath,
      label: label || displayPath,
      added_s: NOW_S,
    };
  }
  return invoke<WhitelistEntry>("add_whitelist_entry", {
    displayPath,
    label: label ?? null,
  });
}

export async function removeWhitelistEntry(
  pathKey: string,
): Promise<WhitelistEntry[]> {
  if (!isTauriRuntime()) return [];
  return invoke<WhitelistEntry[]>("remove_whitelist_entry", { pathKey });
}

export async function getProtectedZones(): Promise<string[]> {
  if (!isTauriRuntime()) {
    const zh = isZhPreview();
    return zh
      ? [
          "~/.ssh、~/.aws、~/.kube、~/.gnupg（密钥与凭据）",
          "~/.claude/settings.json、CLAUDE.md、skills、memory",
          "~/.codex/config.toml、auth.json、skills",
          "Cursor / VS Code state.vscdb（仅允许无损 VACUUM INTO）",
          "WSL2 / Docker *.vhdx 虚拟盘镜像与 LM Studio backends/",
        ]
      : [
          "~/.ssh, ~/.aws, ~/.kube, ~/.gnupg (credentials & keys)",
          "~/.claude/settings.json, CLAUDE.md, skills, memory",
          "~/.codex/config.toml, auth.json, skills",
          "Cursor / VS Code state.vscdb (lossless VACUUM INTO only)",
          "WSL2 / Docker *.vhdx virtual disks & LM Studio backends/",
        ];
  }
  return invoke<string[]>("get_protected_zones");
}

export async function openRawPath(
  path: string,
): Promise<{ launched: string; path: string }> {
  if (!isTauriRuntime()) return { launched: "explorer", path };
  return invoke<{ launched: string; path: string }>("open_raw_path", { path });
}

export async function getDefaultUserHome(): Promise<string> {
  if (!isTauriRuntime()) return "C:\\Users\\Dev";
  return invoke<string>("get_default_user_home");
}

export async function listLocalDrives(): Promise<DriveInfo[]> {
  if (!isTauriRuntime()) {
    return [
      {
        root: "C:\\",
        letter: "C",
        label: "Windows",
        fs_name: "NTFS",
        total_bytes: 2_000_000_000_000,
        free_bytes: 640_000_000_000,
        used_bytes: 1_360_000_000_000,
        is_ntfs: true,
      },
      {
        root: "D:\\",
        letter: "D",
        label: "Data",
        fs_name: "NTFS",
        total_bytes: 2_000_000_000_000,
        free_bytes: 1_420_000_000_000,
        used_bytes: 580_000_000_000,
        is_ntfs: true,
      },
    ];
  }
  return invoke<DriveInfo[]>("list_local_drives");
}

export async function getCachedAnalyze(
  rootPath: string,
): Promise<AnalyzeSnapshot | null> {
  if (!isTauriRuntime()) return null;
  return invoke<AnalyzeSnapshot | null>("get_cached_analyze", { rootPath });
}

export async function analyzeDirectory(
  rootPath: string,
): Promise<AnalyzeSnapshot> {
  if (!isTauriRuntime()) {
    return {
      root_path: rootPath,
      scanned_at_s: NOW_S,
      scan_duration_ms: 486,
      engine_mode: "nt_fast",
      from_cache: false,
      total_bytes: 162_400_000_000,
      total_files: 684_200,
      total_dirs: 92_400,
      capped: false,
      entries: [
        {
          name: "AppData",
          path: `${rootPath}\\AppData`,
          is_dir: true,
          bytes: 51_800_000_000,
          share_pct: 31.9,
          file_count: 248_000,
          dir_count: 34_100,
          latest_mtime_s: NOW_S - 120,
          capped: false,
          protected: true,
        },
        {
          name: "Projects",
          path: `${rootPath}\\Projects`,
          is_dir: true,
          bytes: 46_200_000_000,
          share_pct: 28.4,
          file_count: 210_400,
          dir_count: 29_800,
          latest_mtime_s: NOW_S - 300,
          capped: false,
          protected: false,
        },
        {
          name: ".ollama",
          path: `${rootPath}\\.ollama`,
          is_dir: true,
          bytes: 28_600_000_000,
          share_pct: 17.6,
          file_count: 142,
          dir_count: 18,
          latest_mtime_s: NOW_S - 60,
          capped: false,
          protected: false,
        },
        {
          name: "acme-internal-api",
          path: `${rootPath}\\acme-internal-api`,
          is_dir: true,
          bytes: 18_400_000_000,
          share_pct: 11.3,
          file_count: 42_120,
          dir_count: 4_138,
          latest_mtime_s: NOW_S - 86400 * 2,
          capped: false,
          protected: false,
        },
        {
          name: ".cargo",
          path: `${rootPath}\\.cargo`,
          is_dir: true,
          bytes: 6_800_000_000,
          share_pct: 4.2,
          file_count: 42_600,
          dir_count: 6_200,
          latest_mtime_s: NOW_S - 86400 * 4,
          capped: false,
          protected: false,
        },
        {
          name: ".rustup",
          path: `${rootPath}\\.rustup`,
          is_dir: true,
          bytes: 4_900_000_000,
          share_pct: 3.0,
          file_count: 38_100,
          dir_count: 4_800,
          latest_mtime_s: NOW_S - 86400 * 12,
          capped: false,
          protected: false,
        },
        {
          name: ".bun",
          path: `${rootPath}\\.bun`,
          is_dir: true,
          bytes: 3_120_000_000,
          share_pct: 1.9,
          file_count: 28_400,
          dir_count: 3_900,
          latest_mtime_s: NOW_S - 86400 * 8,
          capped: false,
          protected: false,
        },
        {
          name: "client-billing-app",
          path: `${rootPath}\\client-billing-app`,
          is_dir: true,
          bytes: 1_580_000_000,
          share_pct: 1.0,
          file_count: 5_200,
          dir_count: 420,
          latest_mtime_s: NOW_S - 1800,
          capped: false,
          protected: false,
        },
        {
          name: ".vscode",
          path: `${rootPath}\\.vscode`,
          is_dir: true,
          bytes: 1_000_000_000,
          share_pct: 0.6,
          file_count: 26_800,
          dir_count: 4_040,
          latest_mtime_s: NOW_S - 86400 * 3,
          capped: false,
          protected: false,
        },
      ],
      large_files: [
        {
          name: "ext4.vhdx",
          path: `${rootPath}\\AppData\\Local\\Docker\\wsl\\disk\\ext4.vhdx`,
          bytes: 24_600_000_000,
          mtime_s: NOW_S - 3600,
          protected: true,
        },
        {
          name: "DockerDesktopInstaller-4.38.exe",
          path: `${rootPath}\\Downloads\\DockerDesktopInstaller-4.38.exe`,
          bytes: 1_240_000_000,
          mtime_s: NOW_S - 86400 * 32,
          protected: false,
        },
      ],
    };
  }
  return invoke<AnalyzeSnapshot>("analyze_directory", { rootPath });
}

export async function analyzeDriveMftTurbo(
  driveLetter: string,
  targetPath?: string,
): Promise<AnalyzeSnapshot> {
  if (!isTauriRuntime()) {
    const snap = await analyzeDirectory(targetPath ?? `${driveLetter}:\\`);
    return { ...snap, engine_mode: "mft_turbo", scan_duration_ms: 194 };
  }
  return invoke<AnalyzeSnapshot>("analyze_drive_mft_turbo", {
    driveLetter,
    targetPath: targetPath ?? null,
  });
}

export async function deleteAnalyzeTarget(
  path: string,
  permanent = false,
): Promise<string> {
  if (!isTauriRuntime()) {
    const zh = isZhPreview();
    return zh
      ? `预览模式：模拟${permanent ? "永久删除" : "移入回收站"} ${path}`
      : `Preview: simulated ${permanent ? "permanent delete" : "move to Recycle Bin"} of ${path}`;
  }
  return invoke<string>("delete_analyze_target", { path, permanent });
}

export async function sampleSystemStatus(): Promise<SystemStatusSnapshot> {
  if (!isTauriRuntime()) {
    return {
      sampled_at_s: NOW_S,
      cpu_usage_pct: 12.4,
      cpu_cores: 16,
      mem_total_bytes: 64 * 1024 ** 3,
      mem_used_bytes: 28.4 * 1024 ** 3,
      mem_avail_bytes: 35.6 * 1024 ** 3,
      mem_load_pct: 44,
      net_rx_bytes_per_s: 1_420_000,
      net_tx_bytes_per_s: 318_000,
      drives: await listLocalDrives(),
      top_processes: [
        {
          pid: 9208,
          creation_ft: "134162893123450000",
          name: "rust-analyzer.exe",
          rss_bytes: 2_840 * 1024 * 1024,
          exe_path: "C:\\Users\\Dev\\.cargo\\bin\\rust-analyzer.exe",
          protected: false,
        },
        {
          pid: 14120,
          creation_ft: "134162893123450001",
          name: "Code.exe",
          rss_bytes: 1_420 * 1024 * 1024,
          exe_path:
            "C:\\Users\\Dev\\AppData\\Local\\Programs\\Microsoft VS Code\\Code.exe",
          protected: false,
        },
        {
          pid: 18440,
          creation_ft: "134162893123450002",
          name: "node.exe",
          rss_bytes: 680 * 1024 * 1024,
          exe_path: "C:\\Program Files\\nodejs\\node.exe",
          protected: false,
        },
        {
          pid: 22104,
          creation_ft: "134162893123450003",
          name: "postgres.exe",
          rss_bytes: 410 * 1024 * 1024,
          exe_path: "C:\\Program Files\\PostgreSQL\\17\\bin\\postgres.exe",
          protected: false,
        },
        {
          pid: 8820,
          creation_ft: "134162893123450004",
          name: "python.exe",
          rss_bytes: 320 * 1024 * 1024,
          exe_path:
            "C:\\Users\\Dev\\AppData\\Local\\Programs\\Python\\Python312\\python.exe",
          protected: false,
        },
      ],
      listening_ports: [
        {
          port: 3000,
          local_addr: "127.0.0.1",
          pid: 18440,
          creation_ft: "134162893123450002",
          process_name: "node.exe",
          exe_path: "C:\\Program Files\\nodejs\\node.exe",
          is_dev_port: true,
          protected: false,
        },
        {
          port: 5173,
          local_addr: "127.0.0.1",
          pid: 18442,
          creation_ft: "134162893123450005",
          process_name: "vite.exe",
          exe_path: "C:\\Program Files\\nodejs\\node.exe",
          is_dev_port: true,
          protected: false,
        },
        {
          port: 5432,
          local_addr: "127.0.0.1",
          pid: 22104,
          creation_ft: "134162893123450003",
          process_name: "postgres.exe",
          exe_path: "C:\\Program Files\\PostgreSQL\\17\\bin\\postgres.exe",
          is_dev_port: true,
          protected: false,
        },
        {
          port: 8080,
          local_addr: "127.0.0.1",
          pid: 8820,
          creation_ft: "134162893123450004",
          process_name: "python.exe",
          exe_path:
            "C:\\Users\\Dev\\AppData\\Local\\Programs\\Python\\Python312\\python.exe",
          is_dev_port: true,
          protected: false,
        },
        {
          port: 5040,
          local_addr: "0.0.0.0",
          pid: 5340,
          creation_ft: "134162893123450006",
          process_name: "svchost.exe",
          exe_path: "C:\\Windows\\System32\\svchost.exe",
          is_dev_port: true,
          protected: true,
        },
      ],
    };
  }
  return invoke<SystemStatusSnapshot>("sample_system_status");
}

export async function killProcessSafe(
  pid: number,
  expectedCreationFt: string,
): Promise<string> {
  if (!expectedCreationFt || !/^[1-9]\d*$/.test(expectedCreationFt.trim())) {
    throw new Error(
      isZhPreview()
        ? "安全拒绝：缺少有效的进程创建时间（creation_ft），请刷新后重试。"
        : "Refused: missing valid process creation_ft; refresh and try again.",
    );
  }
  if (!isTauriRuntime()) {
    return isZhPreview()
      ? `预览模式：模拟结束 PID ${pid}`
      : `Preview: simulated termination of PID ${pid}`;
  }
  return invoke<string>("kill_process_safe", {
    pid,
    expectedCreationFt: expectedCreationFt.trim(),
  });
}

export async function listInstalledApps(): Promise<InstalledAppInfo[]> {
  if (!isTauriRuntime()) {
    return [
      {
        id: "demo:adobe-media",
        name: "Studio Video Editor 2025",
        publisher: "Creative Suite Labs",
        version: "25.4",
        install_location: "C:\\Program Files\\StudioVideo",
        uninstall_string: "msiexec /x {demo}",
        quiet_uninstall_string: "",
        estimated_bytes: 6_400_000_000,
        scope: "machine",
        install_date: "20260412",
        registry_key: "HKLM\\demo:adobe-media",
      },
      {
        id: "demo:docker",
        name: "Docker Desktop",
        publisher: "Docker Inc.",
        version: "4.38.0",
        install_location: "C:\\Program Files\\Docker\\Docker",
        uninstall_string: "DockerDesktopUninstall.exe",
        quiet_uninstall_string: "",
        estimated_bytes: 2_350_000_000,
        scope: "machine",
        install_date: "20260602",
        registry_key: "HKLM\\demo:docker",
      },
      {
        id: "demo:vscode",
        name: "Microsoft Visual Studio Code (User)",
        publisher: "Microsoft Corporation",
        version: "1.99.0",
        install_location:
          "C:\\Users\\Dev\\AppData\\Local\\Programs\\Microsoft VS Code",
        uninstall_string: "unins000.exe",
        quiet_uninstall_string: "",
        estimated_bytes: 1_120_000_000,
        scope: "user",
        install_date: "20260918",
        registry_key: "HKCU\\demo:vscode",
      },
      {
        id: "demo:cloud-drive-dup",
        name: "CloudSync Drive Client",
        publisher: "CloudSync Co.",
        version: "6.4.2",
        install_location: "C:\\Program Files\\CloudSync",
        uninstall_string: "unins000.exe",
        quiet_uninstall_string: "",
        estimated_bytes: 890_000_000,
        scope: "machine",
        install_date: "20260310",
        registry_key: "HKLM\\demo:cloud-drive-dup",
      },
      {
        id: "demo:legacy-player",
        name: "Legacy Media Player Pro",
        publisher: "MediaSoft",
        version: "3.1.8",
        install_location: "C:\\Program Files\\LegacyPlayer",
        uninstall_string: "unins000.exe",
        quiet_uninstall_string: "",
        estimated_bytes: 460_000_000,
        scope: "machine",
        install_date: "20251120",
        registry_key: "HKLM\\demo:legacy-player",
      },
      {
        id: "demo:git",
        name: "Git 2.56.0",
        publisher: "The Git Development Community",
        version: "2.56.0",
        install_location: "C:\\Program Files\\Git",
        uninstall_string: "unins000.exe",
        quiet_uninstall_string: "",
        estimated_bytes: 342_000_000,
        scope: "machine",
        install_date: "20260801",
        registry_key: "HKLM\\demo:git",
      },
    ];
  }
  return invoke<InstalledAppInfo[]>("list_installed_apps");
}

export async function launchOfficialUninstaller(
  app: InstalledAppInfo,
): Promise<string> {
  if (!isTauriRuntime()) {
    return isZhPreview()
      ? `预览模式：启动 ${app.name} 官方卸载程序`
      : `Preview: launched official uninstaller for ${app.name}`;
  }
  return invoke<string>("launch_official_uninstaller", { app });
}

export async function scanAppLeftovers(
  app: InstalledAppInfo,
): Promise<AppLeftoverItem[]> {
  if (!isTauriRuntime()) {
    return [
      {
        path: `C:\\Users\\Dev\\AppData\\Local\\${app.name.replace(/\s+/g, "")}`,
        location_kind: "AppData\\Local",
        name: app.name.replace(/\s+/g, ""),
        is_dir: true,
        bytes: 184_000_000,
        file_count: 214,
        protected: false,
      },
    ];
  }
  return invoke<AppLeftoverItem[]>("scan_app_leftovers", { app });
}

export async function cleanAppLeftovers(
  paths: string[],
  permanent = false,
): Promise<[string, boolean, string][]> {
  if (!isTauriRuntime()) {
    const msg = isZhPreview() ? "预览模式：已清理" : "Preview: cleaned";
    return paths.map((p) => [p, true, msg]);
  }
  return invoke<[string, boolean, string][]>("clean_app_leftovers", {
    paths,
    permanent,
  });
}

export async function getOptimizeOverview(): Promise<OptimizeOverview> {
  if (!isTauriRuntime()) {
    const zh = isZhPreview();
    return {
      tasks: [
        {
          id: "flush_dns",
          title: zh ? "刷新本地 DNS 缓存" : "Flush Local DNS Resolver Cache",
          description: zh
            ? "解决切换代理、Hosts 或域名变更后的解析异常。"
            : "Clears stale local DNS records after VPN, proxy, or hosts changes.",
          metric_label: zh ? "随时可执行" : "Ready",
          bytes: 0,
          reversible_note: zh
            ? "完全安全，系统按需重新解析。"
            : "Fully reversible; Windows re-populates automatically.",
        },
        {
          id: "rebuild_icon_cache",
          title: zh
            ? "清理缩略图与图标缓存"
            : "Clear Thumbnail & Icon Cache",
          description: zh
            ? "修复资源管理器图标空白、错乱并释放过期缩略图库。"
            : "Fixes broken Explorer thumbnails and clears stale icon databases.",
          metric_label: zh ? "约 186 MB" : "~186 MB",
          bytes: 195_000_000,
          reversible_note: zh
            ? "Explorer 自动按需重建缩略图。"
            : "Explorer rebuilds thumbnails transparently on demand.",
        },
        {
          id: "clean_broken_shortcuts",
          title: zh ? "清理失效桌面与开始菜单快捷方式" : "Prune Broken Shortcuts",
          description: zh
            ? "移除指向已卸载或已移动目标的死链 .lnk 文件。"
            : "Removes dangling .lnk shortcuts pointing to uninstalled apps.",
          metric_label: zh ? "2 个失效" : "2 broken",
          bytes: 8_192,
          reversible_note: zh
            ? "移入回收站，仅处理确认失效的快捷方式。"
            : "Moved to Recycle Bin; only verified broken links are touched.",
        },
      ],
      startup_items: [
        {
          id: "hkcu:OneDrive",
          name: "Microsoft OneDrive",
          command: '"C:\\Users\\Dev\\AppData\\Local\\Microsoft\\OneDrive\\OneDrive.exe" /background',
          scope: "hkcu_run",
          enabled: true,
          editable: true,
        },
        {
          id: "hkcu:Discord",
          name: "Discord Update",
          command: '"C:\\Users\\Dev\\AppData\\Local\\Discord\\Update.exe" --processStart Discord.exe',
          scope: "hkcu_run",
          enabled: false,
          editable: true,
        },
        {
          id: "hklm:SecurityHealth",
          name: "Windows Security Notification",
          command: "%windir%\\system32\\SecurityHealthSystray.exe",
          scope: "hklm_run",
          enabled: true,
          editable: false,
        },
      ],
      broken_shortcuts: [
        "C:\\Users\\Dev\\Desktop\\Old-Tool.lnk",
        "C:\\Users\\Dev\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\LegacyApp.lnk",
      ],
    };
  }
  return invoke<OptimizeOverview>("get_optimize_overview");
}

export async function runOptimizeTask(
  taskId: string,
): Promise<OptimizeRunResult> {
  if (!isTauriRuntime()) {
    return {
      task_id: taskId,
      ok: true,
      message: isZhPreview()
        ? `预览模式：已完成维护任务 ${taskId}`
        : `Preview: completed maintenance task ${taskId}`,
      freed_bytes: taskId === "rebuild_icon_cache" ? 195_000_000 : 0,
    };
  }
  return invoke<OptimizeRunResult>("run_optimize_task", { taskId });
}

export async function setStartupItemEnabled(
  scope: string,
  name: string,
  enabled: boolean,
): Promise<void> {
  if (!isTauriRuntime()) return;
  return invoke<void>("set_startup_item_enabled", { scope, name, enabled });
}

/* ---------- v0.2.0 IPC Wrappers + Bilingual Preview Mocks ---------- */

export async function scanZombieProcesses(): Promise<ZombieScanSnapshot> {
  if (!isTauriRuntime()) {
    const rawItems: ZombieScanSnapshot["items"] = [
      {
        pid: 18420,
        ppid: 14820,
        creation_ft: "133794120000000000",
        exe_name: "node.exe",
        exe_path: "C:\\Program Files\\nodejs\\node.exe",
        cmdline_redacted:
          "node C:\\Users\\Dev\\AppData\\Local\\npm-cache\\_npx\\playwright\\mcp.js --headless --api-key ***REDACTED***",
        tier: "L1_confirmed",
        fingerprint_tier: "tier_a_mcp",
        parent_state: "parent_missing",
        host_client: "Cursor",
        mcp_server_name: "@playwright/mcp",
        matched_project_path: "C:\\Users\\Dev\\Projects\\RepoAstra",
        rss_bytes: 118_407_168,
        tree_rss_bytes: 641_728_512,
        handle_count: 342,
        uptime_seconds: 11_520,
        dual_sampled: true,
        delta_io_ops: 0,
        delta_io_bytes: 0,
        delta_cpu_pct: 0,
        has_visible_window: false,
        has_established_tcp: false,
        listening_ports: [9222],
        descendant_pids: [19012, 19048],
        descendant_names: ["chrome-headless-shell.exe"],
        default_selected: true,
        killable: true,
        evidence_tags: [
          "parent_broken:Cursor.exe(pid=14820)",
          "registry:~/.cursor/mcp.json[playwright]",
          "zero_io:dual_sample",
          "no_visible_window",
        ],
        reason_code: "orphan_mcp_zero_io",
        reason_en:
          "Parent Cursor.exe (PID 14820) exited; 0 I/O on dual-sample, no visible window, no active TCP",
        reason_zh:
          "父进程 Cursor.exe (PID 14820) 已退出；双采样零 I/O、无可见窗口、无活跃 TCP",
      },
      {
        pid: 21304,
        ppid: 16210,
        creation_ft: "133794184000000000",
        exe_name: "node.exe",
        exe_path: "C:\\Program Files\\nodejs\\node.exe",
        cmdline_redacted:
          "node .../@modelcontextprotocol/server-filesystem C:\\Users\\Dev\\Projects\\next-commerce --token ***REDACTED***",
        tier: "L1_confirmed",
        fingerprint_tier: "tier_a_mcp",
        parent_state: "parent_pid_recycled",
        host_client: "Claude Code",
        mcp_server_name: "@modelcontextprotocol/server-filesystem",
        matched_project_path: "C:\\Users\\Dev\\Projects\\next-commerce",
        rss_bytes: 364_904_448,
        tree_rss_bytes: 364_904_448,
        handle_count: 186,
        uptime_seconds: 8_940,
        dual_sampled: true,
        delta_io_ops: 0,
        delta_io_bytes: 0,
        delta_cpu_pct: 0,
        has_visible_window: false,
        has_established_tcp: false,
        listening_ports: [],
        descendant_pids: [],
        descendant_names: [],
        default_selected: true,
        killable: true,
        evidence_tags: [
          "parent_broken:claude.exe(recycled)",
          "registry:~/.claude.json[filesystem]",
          "zero_io:dual_sample",
          "no_visible_window",
        ],
        reason_code: "orphan_mcp_zero_io",
        reason_en:
          "Parent claude.exe (PID 16210) missing (PID recycled); 0 I/O, stdio detached",
        reason_zh:
          "父进程 claude.exe (PID 16210) 已失效（PID 复用校验）；双采样零 I/O，stdio 已断链",
      },
      {
        pid: 24912,
        ppid: 19840,
        creation_ft: "133794210000000000",
        exe_name: "python.exe",
        exe_path:
          "C:\\Users\\Dev\\AppData\\Local\\Programs\\Python\\Python312\\python.exe",
        cmdline_redacted:
          "uvx mcp-server-sqlite --db-path C:\\Users\\Dev\\Projects\\rust-stream-worker\\dev.db",
        tier: "L1_confirmed",
        fingerprint_tier: "tier_a_mcp",
        parent_state: "parent_missing",
        host_client: "Windsurf",
        mcp_server_name: "uvx mcp-server-sqlite",
        matched_project_path: "C:\\Users\\Dev\\Projects\\rust-stream-worker",
        rss_bytes: 290_000_000,
        tree_rss_bytes: 440_401_920,
        handle_count: 214,
        uptime_seconds: 6_420,
        dual_sampled: true,
        delta_io_ops: 0,
        delta_io_bytes: 0,
        delta_cpu_pct: 0,
        has_visible_window: false,
        has_established_tcp: false,
        listening_ports: [3845],
        descendant_pids: [24980],
        descendant_names: ["python.exe"],
        default_selected: true,
        killable: true,
        evidence_tags: [
          "parent_broken:Windsurf.exe",
          "registry:~/.codeium/windsurf/mcp_config.json",
          "listen_only:3845",
        ],
        reason_code: "orphan_mcp_zero_io",
        reason_en:
          "Parent Windsurf.exe exited; holding LISTEN :3845 with 0 ESTABLISHED connections",
        reason_zh:
          "父进程 Windsurf.exe 已退出；双采样零 I/O 且仅占用监听端口 :3845（无活跃连接）",
      },
      {
        pid: 27140,
        ppid: 14120,
        creation_ft: "133794250000000000",
        exe_name: "node.exe",
        exe_path: "C:\\Program Files\\nodejs\\node.exe",
        cmdline_redacted:
          "npx -y @upstash/context7-mcp --api-key ***REDACTED***",
        tier: "L2_review",
        fingerprint_tier: "tier_a_mcp",
        parent_state: "attached_live",
        is_reload_duplicate: true,
        host_client: "Cursor",
        mcp_server_name: "context7-mcp",
        matched_project_path: "C:\\Users\\Dev\\Projects\\RepoAstra",
        rss_bytes: 224_395_264,
        tree_rss_bytes: 224_395_264,
        handle_count: 148,
        uptime_seconds: 4_800,
        dual_sampled: true,
        delta_io_ops: 0,
        delta_io_bytes: 0,
        delta_cpu_pct: 0,
        has_visible_window: false,
        has_established_tcp: false,
        listening_ports: [],
        descendant_pids: [],
        descendant_names: [],
        default_selected: false,
        killable: true,
        evidence_tags: [
          "stale_duplicate:newer_pid=31044",
          "zero_io:dual_sample",
          "host_alive:Cursor.exe",
        ],
        reason_code: "reload_window_duplicate",
        reason_en:
          "Older duplicate MCP instance under live IDE (likely from Reload Window); review before terminating",
        reason_zh:
          "存活 IDE 下的较旧重复 MCP 实例（疑似 Reload Window 残留），请人工复核后再决定是否终止",
      },
      {
        pid: 30112,
        ppid: 9910,
        creation_ft: "133794290000000000",
        exe_name: "node.exe",
        exe_path: "C:\\Program Files\\nodejs\\node.exe",
        cmdline_redacted: "node scripts/local-dev-proxy.mjs",
        tier: "L3_observe",
        fingerprint_tier: "tier_c_generic",
        parent_state: "parent_missing",
        host_client: null,
        mcp_server_name: null,
        matched_project_path: null,
        rss_bytes: 153_092_096,
        tree_rss_bytes: 153_092_096,
        handle_count: 92,
        uptime_seconds: 1_440,
        dual_sampled: true,
        delta_io_ops: 0,
        delta_io_bytes: 0,
        delta_cpu_pct: 0,
        has_visible_window: false,
        has_established_tcp: false,
        listening_ports: [],
        descendant_pids: [],
        descendant_names: [],
        default_selected: false,
        killable: false,
        evidence_tags: ["tier_c_generic_runtime", "no_mcp_signature"],
        reason_code: "generic_runtime_observe",
        reason_en:
          "Unattributed detached node.exe runtime; read-only observation (never auto-selected)",
        reason_zh:
          "未命中 MCP/项目归因的通用孤立 node.exe，仅作只读观察（禁止批量清理）",
      },
    ];
    const allItems = rawItems.filter(
      (it) => !previewZombiesKilledPids.has(it.pid),
    );

    const l1 = allItems.filter((i) => i.tier === "L1_confirmed");
    const l2 = allItems.filter((i) => i.tier === "L2_review");
    const l3 = allItems.filter((i) => i.tier === "L3_observe");
    return {
      scanned_at_s: NOW_S,
      scan_duration_ms: 11,
      total_processes_scanned: 418,
      immune_processes_skipped: 204,
      mcp_configs_loaded: 4,
      confirmed_count: l1.length,
      review_count: l2.length,
      observe_count: l3.length,
      confirmed_reclaimable_rss_bytes: l1.reduce(
        (acc, i) => acc + i.tree_rss_bytes,
        0,
      ),
      review_reclaimable_rss_bytes: l2.reduce(
        (acc, i) => acc + i.tree_rss_bytes,
        0,
      ),
      reclaimable_ports: l1.flatMap((i) => i.listening_ports),
      items: allItems,
    };
  }
  return invoke<ZombieScanSnapshot>("scan_zombie_processes");
}

export async function killZombieProcesses(
  targets: ZombieKillTarget[],
): Promise<ZombieKillOutcome[]> {
  if (!isTauriRuntime()) {
    const snap = await scanZombieProcesses();
    const byPid = new Map(snap.items.map((i) => [i.pid, i]));
    return targets.map((t) => {
      const item = byPid.get(t.pid);
      previewZombiesKilledPids.add(t.pid);
      return {
        pid: t.pid,
        expected_creation_ft: t.expected_creation_ft,
        exe_name: item?.mcp_server_name || item?.exe_name || `PID ${t.pid}`,
        killed: true,
        terminated_pids: [t.pid, ...(item?.descendant_pids ?? [])],
        skipped_pids: [],
        reclaimed_rss_bytes: item?.tree_rss_bytes ?? 0,
        reason_code: "terminated_verified",
        reason_en: `Preview: verified CreationTime & terminated PID ${t.pid} tree`,
        reason_zh: `预览模式：已核验 CreationTime 并终止 PID ${t.pid} 进程树`,
      };
    });
  }
  return invoke<ZombieKillOutcome[]>("kill_zombie_processes", { targets });
}

export async function scanAiStorage(): Promise<AiStorageSnapshot> {
  if (!isTauriRuntime()) {
    const cursorCompacted = previewVscdbCompactedIds.has("vscdb:cursor");
    const cursorTotal = cursorCompacted ? 9_600_000_000 : 24_800_000_000;
    const cursorFreelist = cursorCompacted ? 280_000_000 : 14_200_000_000;
    const cursorWal = cursorCompacted ? 42_000_000 : 1_040_000_000;
    const cursorBloatPct = Math.round(
      ((cursorFreelist + cursorWal) / cursorTotal) * 100,
    );

    return {
      scanned_at_s: NOW_S,
      scan_duration_ms: 138,
      total_bytes: 79_420_000_000 - (cursorCompacted ? 15_200_000_000 : 0),
      safe_reclaimable_bytes: 27_980_000_000 - (cursorCompacted ? 14_920_000_000 : 0),
      review_reclaimable_bytes: 16_840_000_000,
      vhdx_total_bytes: 94_200_000_000,
      entries: [
        {
          id: "ai-storage:ollama",
          kind: "ollama",
          label_en: "Ollama Models & Blobs",
          label_zh: "Ollama 模型与 Blob 库",
          summary_en: "3 models · 2 interrupted *-partial* blobs · 1 orphan blob",
          summary_zh: "3 个模型 · 2 个中断 *-partial* 残片 · 1 个孤儿 Blob",
          bytes: 28_600_000_000,
          reclaimable_bytes: 5_420_000_000,
          tier: "safe",
          warnings: [],
        },
        {
          id: "ai-storage:huggingface",
          kind: "huggingface",
          label_en: "Hugging Face Hub & Xet",
          label_zh: "Hugging Face Hub 与 Xet",
          summary_en: "Windows 2× symlink degradation detected (+9.8 GB waste)",
          summary_zh: "检测到 Windows 软链退化 2× 物理拷贝膨胀（+9.8 GB 冗余）",
          bytes: 21_400_000_000,
          reclaimable_bytes: 3_180_000_000,
          tier: "review",
          warnings: ["windows_symlink_degradation"],
        },
        {
          id: "ai-storage:vscdb",
          kind: "vscdb",
          label_en: "Cursor / VS Code state.vscdb",
          label_zh: "Cursor / VS Code state.vscdb",
          summary_en: `Cursor DB ${formatBytes(cursorTotal)} (${cursorBloatPct}% freelist void)`,
          summary_zh: `Cursor 数据库 ${formatBytes(cursorTotal)}（空洞占比 ${cursorBloatPct}%）`,
          bytes: cursorTotal + 2_140_000_000,
          reclaimable_bytes: cursorFreelist + cursorWal + 6_240_000_000,
          tier: "safe",
          warnings: [],
        },
      ],
      ollama: {
        root_path: "C:\\Users\\Dev\\.ollama\\models",
        dag_complete: true,
        dag_warning_en: null,
        dag_warning_zh: null,
        total_bytes: 28_600_000_000,
        partial_count: 2,
        partial_bytes: 3_140_000_000,
        partial_paths: [
          "C:\\Users\\Dev\\.ollama\\models\\blobs\\sha256-9a81f2c3-partial",
          "C:\\Users\\Dev\\.ollama\\models\\blobs\\sha256-4d0e71ab-partial-0",
        ],
        orphan_count: 1,
        orphan_bytes: 2_280_000_000,
        orphan_paths: [
          "C:\\Users\\Dev\\.ollama\\models\\blobs\\sha256-77c0918aa4e9f2",
        ],
        models: [
          {
            name: "qwen2.5-coder",
            tag: "32b-instruct-q4_K_M",
            total_bytes: 19_800_000_000,
            exclusive_bytes: 19_400_000_000,
            shared_bytes: 400_000_000,
            modified_s: NOW_S - 86400 * 3,
          },
          {
            name: "deepseek-r1",
            tag: "8b",
            total_bytes: 4_920_000_000,
            exclusive_bytes: 4_520_000_000,
            shared_bytes: 400_000_000,
            modified_s: NOW_S - 86400 * 14,
          },
          {
            name: "nomic-embed-text",
            tag: "latest",
            total_bytes: 274_000_000,
            exclusive_bytes: 274_000_000,
            shared_bytes: 0,
            modified_s: NOW_S - 86400 * 28,
          },
        ],
      },
      huggingface: {
        hub_path: "C:\\Users\\Dev\\.cache\\huggingface\\hub",
        xet_path: "C:\\Users\\Dev\\.cache\\huggingface\\xet",
        total_bytes: 21_400_000_000,
        incomplete_count: 3,
        incomplete_bytes: 1_920_000_000,
        incomplete_paths: [
          "C:\\Users\\Dev\\.cache\\huggingface\\hub\\models--Qwen--Qwen2.5-Coder-14B\\blobs\\a98bc.incomplete",
        ],
        xet_bytes: 1_260_000_000,
        symlink_degraded: true,
        symlink_duplicate_bytes: 9_840_000_000,
        repo_count: 6,
        top_repos: [
          { repo_id: "Qwen/Qwen2.5-Coder-14B-Instruct", bytes: 12_400_000_000, revisions: 2 },
          { repo_id: "BAAI/bge-m3", bytes: 4_560_000_000, revisions: 2 },
          { repo_id: "openai/whisper-large-v3-turbo", bytes: 3_180_000_000, revisions: 1 },
        ],
      },
      vscdb_ides: [
        {
          id: "vscdb:cursor",
          ide_name: "Cursor",
          db_path:
            "C:\\Users\\Dev\\AppData\\Roaming\\Cursor\\User\\globalStorage\\state.vscdb",
          total_bytes: cursorTotal,
          freelist_bytes: cursorFreelist,
          wal_bytes: cursorWal,
          bloat_ratio_pct: cursorBloatPct,
          backup_path:
            "C:\\Users\\Dev\\AppData\\Roaming\\Cursor\\User\\globalStorage\\state.vscdb.backup",
          backup_bytes: 6_240_000_000,
          editor_running: false,
          top_prefixes: [
            { prefix: "cursorDiskKV:bubbleId:", bytes: 5_820_000_000 },
            { prefix: "cursorDiskKV:composerData:", bytes: 2_410_000_000 },
            { prefix: "cursorDiskKV:checkpointId:", bytes: 1_190_000_000 },
          ],
        },
        {
          id: "vscdb:vscode",
          ide_name: "VS Code",
          db_path:
            "C:\\Users\\Dev\\AppData\\Roaming\\Code\\User\\globalStorage\\state.vscdb",
          total_bytes: 2_140_000_000,
          freelist_bytes: 610_000_000,
          wal_bytes: 120_000_000,
          bloat_ratio_pct: 34,
          backup_path: null,
          backup_bytes: 0,
          editor_running: true,
          top_prefixes: [
            { prefix: "ItemTable:aiService.prompts", bytes: 740_000_000 },
            { prefix: "ItemTable:terminal.history", bytes: 310_000_000 },
          ],
        },
      ],
      shadow_git: [
        {
          id: "shadow:cline",
          client: "Cline",
          path: "C:\\Users\\Dev\\AppData\\Roaming\\Code\\User\\globalStorage\\saoudrizwan.claude-dev\\tasks",
          bytes: 3_840_000_000,
          task_count: 148,
          stale_days: 34,
          tier: "review",
        },
        {
          id: "shadow:roo",
          client: "Roo Code",
          path: "C:\\Users\\Dev\\AppData\\Roaming\\Cursor\\User\\globalStorage\\rooveterinaryinc.roo-cline\\tasks",
          bytes: 1_960_000_000,
          task_count: 72,
          stale_days: 21,
          tier: "review",
        },
      ],
      gemini_nano: [
        {
          id: "nano:chrome",
          browser: "Google Chrome (OptimizationGuideOnDeviceModel)",
          path: "C:\\Users\\Dev\\AppData\\Local\\Google\\Chrome\\User Data\\OptGuideOnDeviceModel",
          bytes: 4_120_000_000,
          tier: "review",
        },
      ],
      lmstudio: {
        root_path: "C:\\Users\\Dev\\.lmstudio\\models",
        models_bytes: 9_800_000_000,
        partial_bytes: 420_000_000,
        model_count: 2,
        backends_protected_bytes: 3_650_000_000,
      },
      wsl_vhdx: [
        {
          id: "vhdx:ubuntu",
          distro_name: "Ubuntu-24.04 (WSL2)",
          vhdx_path:
            "C:\\Users\\Dev\\AppData\\Local\\Packages\\CanonicalGroupLimited.Ubuntu24.04LTS\\LocalState\\ext4.vhdx",
          host_bytes: 62_400_000_000,
          logical_bytes: 1_099_511_627_776,
          sparse_enabled: false,
          is_running: false,
          home_script: [
            "wsl --shutdown",
            "$dp = @'",
            'select vdisk file="C:\\Users\\Dev\\AppData\\Local\\Packages\\CanonicalGroupLimited.Ubuntu24.04LTS\\LocalState\\ext4.vhdx"',
            "attach vdisk readonly",
            "compact vdisk",
            "detach vdisk",
            "exit",
            "'@",
            "$dp | diskpart",
          ].join("\n"),
          pro_script: [
            "wsl --shutdown",
            "$vhdxPath = 'C:\\Users\\Dev\\AppData\\Local\\Packages\\CanonicalGroupLimited.Ubuntu24.04LTS\\LocalState\\ext4.vhdx'",
            "Optimize-VHD -Path $vhdxPath -Mode Full",
          ].join("\n"),
        },
        {
          id: "vhdx:docker",
          distro_name: "Docker Desktop (docker_data.vhdx)",
          vhdx_path:
            "C:\\Users\\Dev\\AppData\\Local\\Docker\\wsl\\disk\\docker_data.vhdx",
          host_bytes: 31_800_000_000,
          logical_bytes: 1_099_511_627_776,
          sparse_enabled: false,
          is_running: true,
          home_script: [
            "# Review and stop Docker Desktop / WSL before compacting (never runs docker system prune automatically)",
            "wsl --shutdown",
            "$dp = @'",
            'select vdisk file="C:\\Users\\Dev\\AppData\\Local\\Docker\\wsl\\disk\\docker_data.vhdx"',
            "attach vdisk readonly",
            "compact vdisk",
            "detach vdisk",
            "exit",
            "'@",
            "$dp | diskpart",
          ].join("\n"),
          pro_script: [
            "# Review and stop Docker Desktop / WSL before compacting (never runs docker system prune automatically)",
            "wsl --shutdown",
            "$vhdxPath = 'C:\\Users\\Dev\\AppData\\Local\\Docker\\wsl\\disk\\docker_data.vhdx'",
            "Optimize-VHD -Path $vhdxPath -Mode Full",
          ].join("\n"),
        },
      ],
    };
  }
  return invoke<AiStorageSnapshot>("scan_ai_storage");
}

export async function compactStateVscdbSafe(
  dbPath: string,
  tempDir?: string | null,
): Promise<VscdbCompactOutcome> {
  if (!isTauriRuntime()) {
    previewVscdbCompactedIds.add("vscdb:cursor");
    const usedDir =
      tempDir?.trim() || "C:\\Users\\Dev\\AppData\\Roaming\\Cursor\\User\\globalStorage";
    return {
      ok: true,
      db_path: dbPath,
      before_bytes: 24_800_000_000,
      after_bytes: 9_600_000_000,
      freed_bytes: 15_200_000_000,
      temp_dir_used: usedDir,
      rollback_path: `${dbPath}.atlas-rollback`,
      integrity_ok: true,
      elapsed_ms: 4_280,
      message_en: `Preview: lossless VACUUM INTO compacted 24.8 GB → 9.6 GB via ${usedDir} (0 rows deleted, integrity_check=ok)`,
      message_zh: `预览模式：已通过 ${usedDir} 无损 VACUUM INTO 压缩 24.8 GB → 9.6 GB（0 数据行删除，integrity_check=ok）`,
    };
  }
  return invoke<VscdbCompactOutcome>("compact_state_vscdb_safe", {
    dbPath,
    tempDir: tempDir?.trim() || null,
  });
}

const PREVIEW_RECEIPT_CATALOG: Record<
  string,
  { key: string; en: string; zh: string }
> = {
  ai_storage: {
    key: "ai_storage",
    en: "AI Storage & state.vscdb",
    zh: "AI 模型与 state.vscdb 空洞",
  },
  ai_care: {
    key: "ai_care",
    en: "AI Tool Caches",
    zh: "AI 工具运行缓存",
  },
  dev_caches: {
    key: "dev_caches",
    en: "Global Dev Build Caches",
    zh: "全局开发构建缓存",
  },
  system_junk: {
    key: "system_junk",
    en: "System & Browser Caches",
    zh: "系统与浏览器缓存",
  },
  installers: {
    key: "installers",
    en: "Residual Installers",
    zh: "残余安装包",
  },
  project_caches: {
    key: "project_caches",
    en: "Project Build Caches",
    zh: "项目构建缓存",
  },
  other: {
    key: "other",
    en: "Developer & System Caches",
    zh: "开发与系统缓存",
  },
};

function canonicalizePreviewReceiptCategory(raw: string): {
  key: string;
  en: string;
  zh: string;
} {
  const norm = raw.trim().toLowerCase();
  if (norm in PREVIEW_RECEIPT_CATALOG) {
    return PREVIEW_RECEIPT_CATALOG[norm];
  }
  if (norm.includes("vscdb") || norm.includes("ollama") || norm.includes("storage") || norm.includes("模型")) {
    return PREVIEW_RECEIPT_CATALOG.ai_storage;
  }
  if (norm.includes("ai_care") || norm.includes("ai tool") || norm.includes("ai 工具")) {
    return PREVIEW_RECEIPT_CATALOG.ai_care;
  }
  if (norm.includes("dev") || norm.includes("cargo") || norm.includes("npm") || norm.includes("开发构建")) {
    return PREVIEW_RECEIPT_CATALOG.dev_caches;
  }
  if (norm.includes("system") || norm.includes("browser") || norm.includes("系统")) {
    return PREVIEW_RECEIPT_CATALOG.system_junk;
  }
  if (norm.includes("installer") || norm.includes("安装包")) {
    return PREVIEW_RECEIPT_CATALOG.installers;
  }
  if (norm.includes("project") || norm.includes("项目")) {
    return PREVIEW_RECEIPT_CATALOG.project_caches;
  }
  return PREVIEW_RECEIPT_CATALOG.other;
}

function buildLocalPreviewReceipt(
  input: BuildRedactedReceiptInput,
): RedactedReceipt {
  const agg = new Map<string, { key: string; en: string; zh: string; bytes: number }>();
  for (const c of input.topCategories ?? []) {
    if (!Number.isFinite(c.bytes) || c.bytes <= 0) continue;
    const bucket = canonicalizePreviewReceiptCategory(c.category);
    const prev = agg.get(bucket.key);
    if (prev) {
      prev.bytes += Math.max(0, Math.floor(c.bytes));
    } else {
      agg.set(bucket.key, {
        ...bucket,
        bytes: Math.max(0, Math.floor(c.bytes)),
      });
    }
  }
  const safeCats = [...agg.values()]
    .sort((a, b) => b.bytes - a.bytes)
    .slice(0, 3)
    .map((c) => ({
      category: input.locale === "zh-CN" ? c.zh : c.en,
      key: c.key,
      label_en: c.en,
      label_zh: c.zh,
      bytes: c.bytes,
    }));

  const reclaimedText = formatBytes(Math.max(0, input.reclaimedBytes));
  const topLineEn =
    safeCats.length > 0
      ? safeCats.map((c) => `${c.label_en} (${formatBytes(c.bytes)})`).join(" · ")
      : "None recorded yet";
  const topLineZh =
    safeCats.length > 0
      ? safeCats.map((c) => `${c.label_zh} (${formatBytes(c.bytes)})`).join(" · ")
      : "尚无记录";

  const text_en = [
    `> RepoAstra v0.2.0 · Redacted Hygiene Receipt (Zero UAC · Recycle Bin)`,
    `> Reclaimed: ${reclaimedText} | Zombie MCPs cleared: ${input.zombiesKilled} | Projects: ${input.projectsCount}`,
    `> Top Categories: ${topLineEn}`,
    `> Scan time: ${input.elapsedMs}ms | 0 credentials touched | 0 paths leaked`,
    `> github.com/repoastra/RepoAstra`,
  ].join("\n");

  const text_zh = [
    `> RepoAstra v0.2.0 脱敏体检战绩（零 UAC · 默认进回收站）`,
    `> 安全释放：${reclaimedText} | 清理僵尸 MCP：${input.zombiesKilled} 个 | 纳管项目：${input.projectsCount} 个`,
    `> 主要来源：${topLineZh}`,
    `> 引擎耗时：${input.elapsedMs}ms | 0 密钥触碰 | 0 隐私路径泄露`,
    `> github.com/repoastra/RepoAstra`,
  ].join("\n");

  return {
    app_version: "v0.2.0",
    locale: input.locale,
    reclaimed_bytes: Math.max(0, input.reclaimedBytes),
    zombies_killed: Math.max(0, input.zombiesKilled),
    projects_count: Math.max(0, input.projectsCount),
    elapsed_ms: Math.max(0, input.elapsedMs),
    top_categories: safeCats,
    text_zh,
    text_en,
    redaction_verified: true,
  };
}

export async function buildRedactedReceipt(
  input: BuildRedactedReceiptInput,
): Promise<RedactedReceipt> {
  if (!isTauriRuntime()) {
    return buildLocalPreviewReceipt(input);
  }
  // Fail-closed in Tauri runtime: NEVER fall back to an unverified local string builder!
  const res = await invoke<RedactedReceipt>("build_redacted_receipt", {
    locale: input.locale,
    reclaimedBytes: input.reclaimedBytes,
    zombiesKilled: input.zombiesKilled,
    projectsCount: input.projectsCount,
    topCategories: input.topCategories,
    elapsedMs: input.elapsedMs,
  });
  if (!res.redaction_verified) {
    throw new Error("Redacted receipt failed backend privacy verification.");
  }
  return res;
}
