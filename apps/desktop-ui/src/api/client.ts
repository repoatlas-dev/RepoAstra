import { Channel, invoke } from "@tauri-apps/api/core";
import type {
  ActionExecOptions,
  ActionItem,
  ActionItemOutcome,
  AnalyzeSnapshot,
  AppBootstrapInfo,
  AppLeftoverItem,
  AtlasEvent,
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
  ScanRoot,
  ScanSummary,
  SystemStatusSnapshot,
  WhitelistEntry,
  WorkspaceSnapshot,
} from "../types/atlas";

export function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

/* ---------- Preview fallback (only active when opened in a browser outside Tauri) ---------- */
const NOW_S = Math.floor(Date.now() / 1000);

const PREVIEW_SNAPSHOT: WorkspaceSnapshot = {
  db_revision: "185",
  active_scan: null,
  total_raw_rows: 148,
  global_safe_actions: [],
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
          title: "NtQueryDirectoryFileEx 并行空间分析与 Treemap 实现",
          preview: "16 线程动态工作捐赠遍历 + 4 层内存目录树秒开缓存",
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
          title: "自动寻觅本机项目与 IDE 近期工作区嗅探",
          preview: "只读快照解析 VS Code / Cursor state.vscdb",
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
          display_path: "C:\\Users\\Dev\\.gemini\\antigravity\\scratch\\swarm-work\\ui-review\\next-commerce",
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

let previewSettings: LlmSettings = {
  provider: "openai_compat",
  base_url: "https://api.openai.com/v1",
  api_key: "",
  model: "gpt-4.1-mini",
  compact_model: "",
  permanent_delete: false,
  auto_discover_projects: true,
};

export async function subscribeEvents(
  onEvent: (ev: AtlasEvent) => void,
): Promise<AppBootstrapInfo> {
  if (!isTauriRuntime()) {
    return {
      db_path: "%LOCALAPPDATA%\\Atlas\\atlas.sqlite",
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
    return PREVIEW_SNAPSHOT;
  }
  return invoke<WorkspaceSnapshot>("get_workspace_snapshot");
}

export async function inspectProjectWorkspace(
  projectId: string,
  deepClean: boolean,
): Promise<ProjectWorkspaceDetail> {
  if (!isTauriRuntime()) {
    const summary =
      PREVIEW_SNAPSHOT.projects.find((p) => p.project.id === projectId) ??
      PREVIEW_SNAPSHOT.projects[0];
    return {
      summary,
      readme_excerpt:
        "# " +
        summary.project.name +
        "\n面向本地 AI 编程工作流的轻量项目整理与 Git 分支清理工具。",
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
          reason: "可再生 Rust 构建缓存（4200 个文件），非 Git 跟踪",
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
          title: "分支 feat/old-ui",
          reason: "尚未合入基线，可先点右侧问 AI 确认用途",
          bytes: null,
          risk_note: "未合入默认基线",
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
    return items.map((it) => ({
      id: it.id,
      action_type: it.action_type,
      title: it.title,
      ok: true,
      message: `预览模式：模拟执行 ${it.title}`,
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
    return {
      ok: false,
      project_id: projectId,
      project_name: "",
      deleted_dir: false,
      deleted_clones: 0,
      deleted_conversations: 0,
      removed_from_db: false,
      db_revision: 0,
      message: "预览模式无法执行删除，请在桌面应用中操作。",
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
    return {
      ok: true,
      repo_url: `https://github.com/kaiserunix/${repoName || "RepoAstra"}`,
      message: "预览模式：已模拟推送至 GitHub",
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
    previewSettings = { ...settings };
    return;
  }
  return invoke<void>("save_llm_settings", { settings });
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
  },
  onEvent: (ev: ChatStreamEvent) => void,
): Promise<void> {
  if (!isTauriRuntime()) {
    if (params.appsContext) {
      onEvent({
        type: "delta",
        text: "已分析 6 款已安装应用，自动避开驱动、运行库与主力开发工具，为你勾选 3 款体积偏大或功能重复的候选项供审阅：",
      });
      onEvent({
        type: "app_picks_proposed",
        picks: [
          {
            app_id: "demo:adobe-media",
            tier: "review",
            reason: "体积 6.4 GB，如无近期剪辑需求可释放",
          },
          {
            app_id: "demo:legacy-player",
            tier: "safe",
            reason: "重复的本地媒体播放器工具",
          },
          {
            app_id: "demo:cloud-drive-dup",
            tier: "safe",
            reason: "与主力云盘功能重复的客户端",
          },
        ],
      });
      onEvent({ type: "done" });
      return;
    }
    const reply = params.maintenanceContext
      ? "这是 **Preview 模式** 下的清理建议：\n\n- 该目录属于可重建的运行缓存/依赖包，清理后不会影响核心配置与源代码。\n- **结论：建议清理**（如果近期频繁使用，也可点击行内按钮加入白名单）。"
      : "已结合 Git 状态、对话历史与缓存扫描完成项目体检：\n\n- 检测到 `target/` 构建缓存（1.3 GB），非 Git 跟踪，已打标为**可信一键清理**。\n- 分支 `feat/old-ui` 尚未合入 `main` 且距今 10 天，已归入**需逐项勾选**区待确认。\n- 如需备份或发布到 GitHub，直接说「帮我建私仓上传到 GitHub」即可调用 `gh` 推送。";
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

export async function addScanRoot(path: string, label?: string): Promise<ScanRoot[]> {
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
    return {
      scanned_at_s: NOW_S,
      scan_duration_ms: 842,
      from_cache: false,
      total_bytes: 21_480_000_000,
      safe_bytes: 13_820_000_000,
      categories: [
        {
          category: "ai_care",
          label: "AI 工具清理",
          total_bytes: 1_240_000_000,
          safe_bytes: 1_240_000_000,
          item_count: 3,
          safe_count: 3,
        },
        {
          category: "dev_caches",
          label: "全局开发缓存",
          total_bytes: 10_640_000_000,
          safe_bytes: 9_540_000_000,
          item_count: 5,
          safe_count: 4,
        },
        {
          category: "system_junk",
          label: "系统与应用垃圾",
          total_bytes: 7_420_000_000,
          safe_bytes: 3_040_000_000,
          item_count: 3,
          safe_count: 2,
        },
        {
          category: "installers",
          label: "残余安装包",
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
          title: "Antigravity 运行缓存",
          path: "C:\\Users\\Dev\\.gemini\\antigravity\\cache",
          bytes: 460_000_000,
          file_count: 680,
          capped: false,
          tier: "safe",
          default_checked: true,
          action_kind: "delete_dir_contents",
          reason: "可重建运行缓存，不影响配置、记忆与知识库",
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
          title: "Claude Code 调试日志",
          path: "C:\\Users\\Dev\\.claude\\debug",
          bytes: 520_000_000,
          file_count: 142,
          capped: false,
          tier: "safe",
          default_checked: true,
          action_kind: "delete_dir_contents",
          reason: "运行时调试日志，保留 settings.json 与 skills",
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
          title: "Codex 运行缓存",
          path: "C:\\Users\\Dev\\.codex\\cache",
          bytes: 260_000_000,
          file_count: 94,
          capped: false,
          tier: "safe",
          default_checked: true,
          action_kind: "delete_dir_contents",
          reason: "可重建缓存，保留 config.toml 与 auth.json",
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
          title: "Bun 全局包缓存",
          path: "C:\\Users\\Dev\\.bun\\install\\cache",
          bytes: 3_120_000_000,
          file_count: 28_400,
          capped: false,
          tier: "safe",
          default_checked: true,
          action_kind: "delete_dir_contents",
          reason: "全局包下载缓存，下次安装按需重新拉取",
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
          title: "npm 全局缓存 (npm-cache)",
          path: "C:\\Users\\Dev\\AppData\\Local\\npm-cache",
          bytes: 2_680_000_000,
          file_count: 19_200,
          capped: false,
          tier: "safe",
          default_checked: true,
          action_kind: "delete_dir_contents",
          reason: "可再生 npm tarball 缓存",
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
          title: "Go 编译缓存 (go-build)",
          path: "C:\\Users\\Dev\\AppData\\Local\\go-build",
          bytes: 2_340_000_000,
          file_count: 14_100,
          capped: false,
          tier: "safe",
          default_checked: true,
          action_kind: "delete_dir_contents",
          reason: "Go 构建对象缓存，可安全重建",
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
          title: "Cargo 解压源码缓存 (registry/src)",
          path: "C:\\Users\\Dev\\.cargo\\registry\\src",
          bytes: 1_400_000_000,
          file_count: 16_800,
          capped: false,
          tier: "safe",
          default_checked: true,
          action_kind: "delete_dir_contents",
          reason: "已解压的 crate 源码缓存，下次编译自动恢复",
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
          title: "pnpm 内容寻址仓库 (pnpm/store)",
          path: "C:\\Users\\Dev\\AppData\\Local\\pnpm\\store",
          bytes: 1_100_000_000,
          file_count: 32_000,
          capped: false,
          tier: "review",
          default_checked: false,
          action_kind: "delete_dir_contents",
          reason: "全局硬链包仓库，清理后下次 install 需重下",
          risk_note: "需人工确认",
          last_modified_s: NOW_S - 86400 * 6,
          stale_days: 6,
          is_stale_highlight: false,
          whitelisted: false,
        },
        {
          id: "sys:temp",
          category: "system_junk",
          group: "Windows 系统",
          title: "当前用户临时目录 (%TEMP%)",
          path: "C:\\Users\\Dev\\AppData\\Local\\Temp",
          bytes: 2_420_000_000,
          file_count: 4_120,
          capped: false,
          tier: "safe",
          default_checked: true,
          action_kind: "delete_dir_contents",
          reason: "应用运行遗留临时文件，占用中文件自动跳过",
          risk_note: null,
          last_modified_s: NOW_S - 3600,
          stale_days: 0,
          is_stale_highlight: false,
          whitelisted: false,
        },
        {
          id: "sys:edge:cache",
          category: "system_junk",
          group: "浏览器缓存",
          title: "Microsoft Edge 页面与代码缓存",
          path: "C:\\Users\\Dev\\AppData\\Local\\Microsoft\\Edge\\User Data\\Default\\Cache",
          bytes: 620_000_000,
          file_count: 2_310,
          capped: false,
          tier: "safe",
          default_checked: true,
          action_kind: "delete_dir_contents",
          reason: "不影响 Cookie、密码、书签与登录态",
          risk_note: null,
          last_modified_s: NOW_S - 7200,
          stale_days: 0,
          is_stale_highlight: false,
          whitelisted: false,
        },
        {
          id: "sys:recycle",
          category: "system_junk",
          group: "Windows 系统",
          title: "Windows 回收站（64 项）",
          path: "",
          bytes: 4_380_000_000,
          file_count: 64,
          capped: false,
          tier: "review",
          default_checked: false,
          action_kind: "empty_recycle_bin",
          reason: "清空后无法还原，默认不勾选",
          risk_note: "清空后不可恢复",
          last_modified_s: NOW_S - 86400,
          stale_days: 1,
          is_stale_highlight: false,
          whitelisted: false,
        },
        {
          id: "inst:1",
          category: "installers",
          group: "下载目录安装包",
          title: "DockerDesktopInstaller-4.38.exe",
          path: "C:\\Users\\Dev\\Downloads\\DockerDesktopInstaller-4.38.exe",
          bytes: 1_240_000_000,
          file_count: 1,
          capped: false,
          tier: "review",
          default_checked: false,
          action_kind: "delete_path",
          reason: "安装完成后可清理的残余安装镜像（默认不勾选）",
          risk_note: null,
          last_modified_s: NOW_S - 86400 * 32,
          stale_days: 32,
          is_stale_highlight: true,
          whitelisted: false,
        },
        {
          id: "inst:2",
          category: "installers",
          group: "下载目录安装包",
          title: "LLVM-20.1.0-win64.exe",
          path: "C:\\Users\\Dev\\Downloads\\LLVM-20.1.0-win64.exe",
          bytes: 940_000_000,
          file_count: 1,
          capped: false,
          tier: "review",
          default_checked: false,
          action_kind: "delete_path",
          reason: "闲置超过 14 天的下载安装包",
          risk_note: null,
          last_modified_s: NOW_S - 86400 * 24,
          stale_days: 24,
          is_stale_highlight: true,
          whitelisted: false,
        },
      ],
      protected_summary: [
        "~/.ssh、~/.aws、~/.kube、~/.gnupg（密钥与凭据目录）",
        "~/.claude/settings.json、CLAUDE.md、skills、projects/*/memory",
        "~/.codex/config.toml、auth.json、skills",
        "~/.gemini/config、antigravity/knowledge、skills、rules",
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
    return items.map((it) => ({
      id: it.id,
      title: it.title,
      ok: true,
      message: "预览模式：模拟清理完成",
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
  if (!isTauriRuntime()) return [];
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
          name: ".gemini",
          path: `${rootPath}\\.gemini`,
          is_dir: true,
          bytes: 28_600_000_000,
          share_pct: 17.6,
          file_count: 84_200,
          dir_count: 9_100,
          latest_mtime_s: NOW_S - 60,
          capped: false,
          protected: true,
        },
        {
          name: "Downloads",
          path: `${rootPath}\\Downloads`,
          is_dir: true,
          bytes: 18_400_000_000,
          share_pct: 11.3,
          file_count: 412,
          dir_count: 38,
          latest_mtime_s: NOW_S - 86400 * 2,
          capped: false,
          protected: true,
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
          name: ".codex",
          path: `${rootPath}\\.codex`,
          is_dir: true,
          bytes: 1_580_000_000,
          share_pct: 1.0,
          file_count: 5_200,
          dir_count: 420,
          latest_mtime_s: NOW_S - 1800,
          capped: false,
          protected: true,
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
          protected: false,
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
    return analyzeDirectory(targetPath ?? `${driveLetter}:\\`);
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
  if (!isTauriRuntime()) return `预览模式：模拟删除 ${path}`;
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
          name: "rust-analyzer.exe",
          rss_bytes: 2_840 * 1024 * 1024,
          exe_path: "C:\\Users\\Dev\\.cargo\\bin\\rust-analyzer.exe",
          protected: false,
        },
        {
          pid: 14120,
          name: "Code.exe",
          rss_bytes: 1_420 * 1024 * 1024,
          exe_path: "C:\\Users\\Dev\\AppData\\Local\\Programs\\Microsoft VS Code\\Code.exe",
          protected: false,
        },
        {
          pid: 18440,
          name: "node.exe",
          rss_bytes: 680 * 1024 * 1024,
          exe_path: "C:\\Program Files\\nodejs\\node.exe",
          protected: false,
        },
        {
          pid: 22104,
          name: "postgres.exe",
          rss_bytes: 410 * 1024 * 1024,
          exe_path: "C:\\Program Files\\PostgreSQL\\17\\bin\\postgres.exe",
          protected: false,
        },
        {
          pid: 8820,
          name: "python.exe",
          rss_bytes: 320 * 1024 * 1024,
          exe_path: "C:\\Users\\Dev\\AppData\\Local\\Programs\\Python\\Python312\\python.exe",
          protected: false,
        },
      ],
      listening_ports: [
        {
          port: 3000,
          local_addr: "127.0.0.1",
          pid: 18440,
          process_name: "node.exe",
          exe_path: "C:\\Program Files\\nodejs\\node.exe",
          is_dev_port: true,
          protected: false,
        },
        {
          port: 5173,
          local_addr: "127.0.0.1",
          pid: 18442,
          process_name: "vite.exe",
          exe_path: "C:\\Program Files\\nodejs\\node.exe",
          is_dev_port: true,
          protected: false,
        },
        {
          port: 5432,
          local_addr: "127.0.0.1",
          pid: 22104,
          process_name: "postgres.exe",
          exe_path: "C:\\Program Files\\PostgreSQL\\17\\bin\\postgres.exe",
          is_dev_port: true,
          protected: false,
        },
        {
          port: 8080,
          local_addr: "127.0.0.1",
          pid: 8820,
          process_name: "python.exe",
          exe_path: "C:\\Users\\Dev\\AppData\\Local\\Programs\\Python\\Python312\\python.exe",
          is_dev_port: true,
          protected: false,
        },
        {
          port: 5040,
          local_addr: "0.0.0.0",
          pid: 5340,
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

export async function killProcessSafe(pid: number): Promise<string> {
  if (!isTauriRuntime()) return `预览模式：模拟结束 PID ${pid}`;
  return invoke<string>("kill_process_safe", { pid });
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
        install_location: "C:\\Users\\Dev\\AppData\\Local\\Programs\\Microsoft VS Code",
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
  if (!isTauriRuntime()) return `预览模式：启动 ${app.name} 卸载程序`;
  return invoke<string>("launch_official_uninstaller", { app });
}

export async function scanAppLeftovers(
  app: InstalledAppInfo,
): Promise<AppLeftoverItem[]> {
  if (!isTauriRuntime()) return [];
  return invoke<AppLeftoverItem[]>("scan_app_leftovers", { app });
}

export async function cleanAppLeftovers(
  paths: string[],
  permanent = false,
): Promise<[string, boolean, string][]> {
  if (!isTauriRuntime()) return paths.map((p) => [p, true, "预览模式"]);
  return invoke<[string, boolean, string][]>("clean_app_leftovers", {
    paths,
    permanent,
  });
}

export async function getOptimizeOverview(): Promise<OptimizeOverview> {
  if (!isTauriRuntime()) {
    return { tasks: [], startup_items: [], broken_shortcuts: [] };
  }
  return invoke<OptimizeOverview>("get_optimize_overview");
}

export async function runOptimizeTask(
  taskId: string,
): Promise<OptimizeRunResult> {
  if (!isTauriRuntime()) {
    return { task_id: taskId, ok: true, message: "预览模式", freed_bytes: 0 };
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
