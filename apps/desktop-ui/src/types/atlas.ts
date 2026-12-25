export type LocationState =
  | "present"
  | "missing"
  | "offline"
  | "inaccessible"
  | "unresolved";

export type ProjectKind = "git" | "bare" | "directory" | "ghost";
export type OpenTarget = "explorer" | "terminal" | "editor";
export type TriState = "yes" | "no" | "unknown";

export interface TriageState {
  bucket: number | null;
  note: string;
  tags: string[];
  user_revision: number;
}

export interface ProjectRow {
  id: string;
  name: string;
  kind: ProjectKind;
  git_detected: boolean;
  git_trust: string;
  location_id: number | null;
  location_state: LocationState | null;
  display_path: string;
  repo_id: number | null;
  checkout_id: number | null;
  is_worktree: boolean;
  is_submodule: boolean;
  origin_url_norm: string | null;
  sources: string[];
  distinct_evidence_count: number;
  last_seen_s: number | null;
  triage: TriageState;
  candidate_edge_count: number;
}

export interface ConversationSummary {
  id: string;
  source: string; // "agy" | "codex" | "claude"
  title: string;
  preview: string;
  seen_s: number;
  step_count: number;
  subagent_count: number;
  workspace_path: string | null;
  project_id_native: string | null;
  archived: boolean;
  is_active_recent: boolean;
  stale_days: number;
  stale_candidate: boolean;
}

export interface AttachedCloneInfo {
  project_row_id: string;
  name: string;
  display_path: string;
  clone_kind: string;
  location_state: LocationState | null;
  origin_url_norm: string | null;
  last_seen_s: number | null;
  bytes?: number | null;
  capped?: boolean;
  is_clean_git?: boolean | null;
  dirty_count?: number;
  untracked_count?: number;
  safe_to_auto_select?: boolean;
}

export interface WorkspaceProjectSummary {
  project: ProjectRow;
  project_signal: string;
  top_conversation_count: number;
  subagent_count: number;
  attached_clone_count: number;
  attached_clones: AttachedCloneInfo[];
  top_conversations: ConversationSummary[];
  agy_project_ids: string[];
  codex_project_ids: string[];
  reclaimable_bytes?: number | null;
  reclaimable_capped?: boolean;
  branch_count?: number | null;
  dirty_count?: number | null;
  safe_action_count?: number;
  warmup_updated_s?: number | null;
}

export interface WorkspaceSnapshot {
  db_revision: string;
  active_scan: string | null;
  projects: WorkspaceProjectSummary[];
  standalone_conversations: ConversationSummary[];
  orphan_clones: AttachedCloneInfo[];
  total_raw_rows: number;
  global_safe_actions: ActionItem[];
  global_reclaimable_bytes: number;
  global_reclaimable_capped: boolean;
}

export interface BranchDiagnostic {
  refname: string;
  short_name: string;
  tip_oid: string;
  base_oid: string | null;
  is_head: boolean;
  is_protected: boolean;
  protected_reasons: string[];
  reachable_from_base: TriState;
  upstream: string | null;
  upstream_missing: TriState;
  upstream_ahead: number | null;
  upstream_behind: number | null;
  last_commit_s: number | null;
  unknown_reason: string | null;
}

export interface WorktreeEntry {
  path: string;
  head_oid: string | null;
  branch: string | null;
  detached: boolean;
  bare: boolean;
  locked: boolean;
  prunable: boolean;
}

export interface RepoHealthReport {
  git_status: string;
  observed_at: number;
  is_shallow: boolean;
  object_format: string;
  base_ref: string | null;
  base_oid: string | null;
  worktrees_complete: boolean;
  remotes_complete: boolean;
  refs_complete: boolean;
  remotes: { name: string; url_sanitized: string; url_norm: string | null }[];
  origin_url: string | null;
  origin_url_norm: string | null;
  worktrees: WorktreeEntry[];
  active_worktree_count: number;
  branches: BranchDiagnostic[];
  remote_ref_count: number;
  tag_count: number;
  latest_commit_s: number | null;
}

export interface RecentCommit {
  oid: string;
  timestamp_s: number;
  author: string;
  subject: string;
}

export interface CheckoutHealthReport {
  git_status: string;
  observed_at: number;
  status_complete: boolean;
  head_oid: string | null;
  head_branch: string | null;
  upstream: string | null;
  ahead: number | null;
  behind: number | null;
  dirty_tracked_count: number;
  untracked_count: number;
  untracked_mode: string;
  submodule_dirty_count: number;
  recent_commits: RecentCommit[];
  readme_excerpt: string | null;
  untracked_paths_sample: string[];
}

export interface ProjectHealthBundle {
  project_id: string;
  repo_health: RepoHealthReport | null;
  checkout_health: CheckoutHealthReport | null;
}

export interface CacheCandidate {
  rel_path: string;
  abs_path: string;
  kind: string;
  bytes: number;
  file_count: number;
  capped?: boolean;
  tracked_by_git: boolean;
  safe_to_auto_select: boolean;
  active_protected?: boolean;
  stale_days?: number;
}

export interface CloneCandidate {
  project_row_id: string;
  name: string;
  display_path: string;
  clone_kind: string;
  bytes: number;
  capped?: boolean;
  is_linked_worktree: boolean;
  is_clean_git: boolean | null;
  dirty_count: number;
  untracked_count: number;
  safe_to_auto_select: boolean;
}

export interface TopEntryInfo {
  name: string;
  is_dir: boolean;
  bytes: number;
}

export interface GhRepoStatus {
  gh_installed: boolean;
  gh_authenticated: boolean;
  gh_account: string | null;
  has_origin: boolean;
  origin_url: string | null;
  sensitive_files: string[];
}

export interface ConversationRef {
  source: string;
  id: string;
  title: string;
  workspace_path: string | null;
}

export interface ActionItem {
  id: string;
  tier: "safe" | "review";
  action_type:
    | "clean_cache_dir"
    | "clean_ephemeral_clone"
    | "delete_branch"
    | "delete_conversations"
    | "push_github";
  title: string;
  reason: string;
  bytes: number | null;
  capped?: boolean;
  risk_note: string | null;
  target_path: string | null;
  branch_ref: string | null;
  branch_oid: string | null;
  conversation_ids: ConversationRef[];
  source: "rule" | "llm";
  default_checked: boolean;
  active_protected?: boolean;
  project_id?: string | null;
  project_name?: string | null;
}

export interface ProjectWorkspaceDetail {
  summary: WorkspaceProjectSummary;
  readme_excerpt: string | null;
  manifests: string[];
  top_entries: TopEntryInfo[];
  health: ProjectHealthBundle;
  caches: CacheCandidate[];
  clones: CloneCandidate[];
  conversations: ConversationSummary[];
  gh_status: GhRepoStatus;
  actions: ActionItem[];
  deep_clean: boolean;
}

export interface ActionExecOptions {
  permanent_delete?: boolean;
  github_visibility?: "private" | "public";
  github_repo_name?: string | null;
  allow_sensitive_push?: boolean;
}

export interface ActionItemOutcome {
  id: string;
  action_type: string;
  title: string;
  ok: boolean;
  message: string;
  freed_bytes: number;
  url: string | null;
  retry_permanent_eligible?: boolean;
}

export interface GhUploadResult {
  ok: boolean;
  repo_url: string | null;
  message: string;
  command_output: string;
}

export interface DeleteProjectOptions {
  delete_directory: boolean;
  delete_attached_clones: boolean;
  delete_conversations: boolean;
  permanent_delete: boolean;
}

export interface DeleteProjectResult {
  ok: boolean;
  project_id: string;
  project_name: string;
  deleted_dir: boolean;
  deleted_clones: number;
  deleted_conversations: number;
  removed_from_db: boolean;
  db_revision: number;
  message: string;
  warnings: string[];
}

export interface LlmSettings {
  provider: "openai_compat" | "codex_cli";
  base_url: string;
  api_key: string;
  model: string;
  compact_model: string;
  permanent_delete: boolean;
  minimize_to_tray?: boolean;
  auto_discover_projects?: boolean;
}

export interface ChatMessage {
  role: "user" | "assistant";
  content: string;
}

export interface AiTagProposal {
  id: string;
  tier: "safe" | "review";
  action_type: ActionItem["action_type"];
  title: string;
  reason: string;
  conversation_ids: ConversationRef[];
}

export interface AiAppPick {
  app_id: string;
  tier: "safe" | "review";
  reason: string;
}

export type ChatStreamEvent =
  | { type: "delta"; text: string }
  | { type: "tags_proposed"; tags: AiTagProposal[] }
  | { type: "app_picks_proposed"; picks: AiAppPick[] }
  | { type: "gh_upload_started"; visibility: string; repo_name: string | null }
  | { type: "gh_upload_finished"; result: GhUploadResult }
  | { type: "done" }
  | { type: "error"; message: string };

export interface ScanRoot {
  id: number;
  path_display: string;
  label: string;
  enabled: boolean;
  follow_symlinks: boolean;
  max_depth: number;
}

export interface ScanSummary {
  scan_id: string;
  state: string;
  db_revision: string;
}

export interface AppBootstrapInfo {
  db_path: string;
  db_revision: string;
  git_available: boolean;
  git_version: string | null;
}

export type AtlasEvent =
  | { type: "db_revision_changed"; db_revision: string }
  | { type: "scan_started" }
  | { type: "scan_finished"; summary: ScanSummary }
  | { type: "scan_failed"; error: string }
  | {
      type: "warmup_progress";
      active: boolean;
      stage: string;
      completed: number;
      total: number;
    };

export interface DroppedContext {
  id: string;
  kind: "project" | "branch" | "conversation" | "cache" | "clone";
  label: string;
  promptHint: string;
}

export interface WhitelistEntry {
  path_key: string;
  display_path: string;
  label: string;
  added_s: number;
}

export type DeepCleanCategoryId =
  | "ai_care"
  | "dev_caches"
  | "system_junk"
  | "installers";

export interface DeepCleanItem {
  id: string;
  category: DeepCleanCategoryId;
  group: string;
  title: string;
  path: string;
  bytes: number;
  file_count: number;
  capped: boolean;
  tier: "safe" | "review" | "advisory";
  default_checked: boolean;
  action_kind:
    | "delete_path"
    | "delete_dir_contents"
    | "empty_recycle_bin"
    | "advisory_only";
  reason: string;
  risk_note: string | null;
  last_modified_s: number;
  stale_days: number;
  is_stale_highlight: boolean;
  whitelisted: boolean;
}

export interface DeepCleanCategorySummary {
  category: DeepCleanCategoryId;
  label: string;
  total_bytes: number;
  safe_bytes: number;
  item_count: number;
  safe_count: number;
}

export interface DeepCleanSnapshot {
  scanned_at_s: number;
  scan_duration_ms: number;
  from_cache: boolean;
  total_bytes: number;
  safe_bytes: number;
  categories: DeepCleanCategorySummary[];
  items: DeepCleanItem[];
  protected_summary: string[];
}

export interface DeepCleanOutcome {
  id: string;
  title: string;
  ok: boolean;
  message: string;
  freed_bytes: number;
  retry_permanent_eligible: boolean;
}

export interface DriveInfo {
  root: string;
  letter: string;
  label: string;
  fs_name: string;
  total_bytes: number;
  free_bytes: number;
  used_bytes: number;
  is_ntfs: boolean;
}

export interface AnalyzeEntry {
  name: string;
  path: string;
  is_dir: boolean;
  bytes: number;
  share_pct: number;
  file_count: number;
  dir_count: number;
  latest_mtime_s: number;
  capped: boolean;
  protected: boolean;
}

export interface AnalyzeLargeFile {
  name: string;
  path: string;
  bytes: number;
  mtime_s: number;
  protected: boolean;
}

export interface AnalyzeSnapshot {
  root_path: string;
  scanned_at_s: number;
  scan_duration_ms: number;
  engine_mode: "nt_fast" | "mft_turbo" | string;
  from_cache: boolean;
  total_bytes: number;
  total_files: number;
  total_dirs: number;
  capped: boolean;
  entries: AnalyzeEntry[];
  large_files: AnalyzeLargeFile[];
}

export interface ProcessMetric {
  pid: number;
  name: string;
  rss_bytes: number;
  exe_path: string;
  protected: boolean;
}

export interface ListeningPortInfo {
  port: number;
  local_addr: string;
  pid: number;
  process_name: string;
  exe_path: string;
  is_dev_port: boolean;
  protected: boolean;
}

export interface SystemStatusSnapshot {
  sampled_at_s: number;
  cpu_usage_pct: number;
  cpu_cores: number;
  mem_total_bytes: number;
  mem_used_bytes: number;
  mem_avail_bytes: number;
  mem_load_pct: number;
  net_rx_bytes_per_s: number;
  net_tx_bytes_per_s: number;
  drives: DriveInfo[];
  top_processes: ProcessMetric[];
  listening_ports: ListeningPortInfo[];
}

export interface InstalledAppInfo {
  id: string;
  name: string;
  publisher: string;
  version: string;
  install_location: string;
  uninstall_string: string;
  quiet_uninstall_string: string;
  estimated_bytes: number;
  install_date: string;
  scope: "user" | "machine" | string;
  registry_key: string;
}

export interface AppLeftoverItem {
  path: string;
  location_kind: string;
  name: string;
  is_dir: boolean;
  bytes: number;
  file_count: number;
  protected: boolean;
}

export interface OptimizeTaskInfo {
  id: string;
  title: string;
  description: string;
  metric_label: string;
  bytes: number;
  reversible_note: string;
}

export interface StartupItemInfo {
  id: string;
  name: string;
  command: string;
  scope: "hkcu_run" | "hklm_run" | "startup_folder" | string;
  enabled: boolean;
  editable: boolean;
}

export interface OptimizeOverview {
  tasks: OptimizeTaskInfo[];
  startup_items: StartupItemInfo[];
  broken_shortcuts: string[];
}

export interface OptimizeRunResult {
  task_id: string;
  ok: boolean;
  message: string;
  freed_bytes: number;
}
