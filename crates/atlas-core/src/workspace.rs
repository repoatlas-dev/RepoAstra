use crate::error::Result;
use crate::git::fast::{is_rel_prefix_tracked_in_git_index, project_mtime_fingerprint};
use crate::git::health::{BranchDiagnostic, TriState};
use crate::git::probe::push_safe_readonly_git_flags;
use crate::git::scheduler::{GitJobRequest, GitOpKey, GitScheduler};
use crate::maintenance::whitelist::is_whitelisted_in_slice;
use crate::model::{LocationState, ProjectFilter, ProjectKind, ProjectRow};
use crate::platform::{
    CrossProcessQuota, ProcessSpec, QuotaPriority, QuotaWeight, enumerate_dir, fast_dir_stats,
    is_current_exe_inside, probe_location, run_process_in_job,
};
use crate::sniff::agy::read_agy_outside_conversations;
use crate::state::db::{now_unix_s, open_reader_db};
use crate::state::repo::{get_project_detail, list_projects};
use crate::warmup_cache::{
    CloneWarmupRecord, ProjectWarmupRecord, list_whitelist_entries, load_warmup_cache,
    norm_cache_path_key, save_clone_warmup, save_project_warmup,
};
use crate::ProjectHealthBundle;
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio_util::sync::CancellationToken;

/// Active project grace period (Q4): projects modified within 7 days still show cache bytes,
/// but default to unchecked (`active_protected = true`) so warm build caches aren't wiped by mistake.
const ACTIVE_PROJECT_GRACE_DAYS: i64 = 7;

pub const ALLOWLIST_CACHE_DIRS: &[&str] = &[
    "target",
    "node_modules",
    "dist",
    ".next",
    ".nuxt",
    ".turbo",
    ".parcel-cache",
    ".vite",
    ".cache",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "build",
    ".gradle",
    "out",
    "obj",
];

fn has_dotnet_sibling_project(dir: &Path) -> bool {
    let Ok(entries) = enumerate_dir(dir) else {
        return false;
    };
    entries.iter().any(|e| {
        if e.is_dir {
            return false;
        }
        let low = e.name.to_string_lossy().to_ascii_lowercase();
        low.ends_with(".csproj") || low.ends_with(".fsproj") || low.ends_with(".sln")
    })
}

fn is_allowlisted_cache_dir(parent_dir: &Path, lower_name: &str) -> bool {
    if ALLOWLIST_CACHE_DIRS.iter().any(|c| *c == lower_name) {
        return true;
    }
    // Only treat `bin/` as regenerable build cache when sibling .NET project files exist!
    lower_name == "bin" && has_dotnet_sibling_project(parent_dir)
}

/// Fast (<0.3ms) freshness check against `warmup_cache.sqlite` using mtime fingerprinting.
pub fn is_project_warmup_fresh(
    db_path: &Path,
    project_id: &str,
    display_path: &str,
    ttl_secs: i64,
) -> bool {
    let wcache = load_warmup_cache(db_path);
    let Some(rec) = wcache.projects.get(project_id) else {
        return false;
    };
    if rec.fingerprint.is_empty() {
        return false;
    }
    if now_unix_s().saturating_sub(rec.updated_s) > ttl_secs {
        return false;
    }
    let current_fp = project_mtime_fingerprint(Path::new(display_path), ALLOWLIST_CACHE_DIRS);
    current_fp == rec.fingerprint
}

const PROJECT_MANIFEST_FILES: &[&str] = &[
    "Cargo.toml",
    "package.json",
    "pyproject.toml",
    "go.mod",
    "CMakeLists.txt",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "composer.json",
    "Gemfile",
    "Makefile",
    "setup.py",
    "flake.nix",
    "deno.json",
    "bunfig.toml",
    "project.godot",
    "pubspec.yaml",
    "README.md",
    "readme.md",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConversationSummary {
    pub id: String,
    pub source: String, // "agy" | "codex" | "claude"
    pub title: String,
    pub preview: String,
    pub seen_s: i64,
    pub step_count: i64,
    pub subagent_count: usize,
    pub workspace_path: Option<String>,
    pub project_id_native: Option<String>,
    pub archived: bool,
    pub is_active_recent: bool,
    pub stale_days: i64,
    pub stale_candidate: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttachedCloneInfo {
    pub project_row_id: String,
    pub name: String,
    pub display_path: String,
    pub clone_kind: String, // "swarm_clone" | "worktree" | "brain_scratch" | "scratch_dir"
    pub location_state: Option<LocationState>,
    pub origin_url_norm: Option<String>,
    pub last_seen_s: Option<i64>,
    #[serde(default)]
    pub bytes: Option<u64>,
    #[serde(default)]
    pub capped: bool,
    #[serde(default)]
    pub is_clean_git: Option<bool>,
    #[serde(default)]
    pub dirty_count: usize,
    #[serde(default)]
    pub untracked_count: usize,
    #[serde(default)]
    pub safe_to_auto_select: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceProjectSummary {
    pub project: ProjectRow,
    pub project_signal: String, // "agy_project" | "codex_project" | "git_repo" | "manifest_dir"
    pub top_conversation_count: usize,
    pub subagent_count: usize,
    pub attached_clone_count: usize,
    pub attached_clones: Vec<AttachedCloneInfo>,
    pub top_conversations: Vec<ConversationSummary>,
    pub agy_project_ids: Vec<String>,
    pub codex_project_ids: Vec<String>,
    #[serde(default)]
    pub reclaimable_bytes: Option<u64>,
    #[serde(default)]
    pub reclaimable_capped: bool,
    #[serde(default)]
    pub branch_count: Option<usize>,
    #[serde(default)]
    pub dirty_count: Option<usize>,
    #[serde(default)]
    pub safe_action_count: usize,
    #[serde(default)]
    pub warmup_updated_s: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceSnapshot {
    pub db_revision: String,
    pub active_scan: Option<String>,
    pub projects: Vec<WorkspaceProjectSummary>,
    pub standalone_conversations: Vec<ConversationSummary>,
    pub orphan_clones: Vec<AttachedCloneInfo>,
    pub total_raw_rows: usize,
    #[serde(default)]
    pub global_safe_actions: Vec<ActionItem>,
    #[serde(default)]
    pub global_reclaimable_bytes: u64,
    #[serde(default)]
    pub global_reclaimable_capped: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheCandidate {
    pub rel_path: String,
    pub abs_path: String,
    pub kind: String,
    pub bytes: u64,
    pub file_count: usize,
    #[serde(default)]
    pub capped: bool,
    pub tracked_by_git: bool,
    pub safe_to_auto_select: bool,
    #[serde(default)]
    pub active_protected: bool,
    #[serde(default)]
    pub stale_days: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloneCandidate {
    pub project_row_id: String,
    pub name: String,
    pub display_path: String,
    pub clone_kind: String,
    pub bytes: u64,
    #[serde(default)]
    pub capped: bool,
    pub is_linked_worktree: bool,
    pub is_clean_git: Option<bool>,
    pub dirty_count: usize,
    pub untracked_count: usize,
    pub safe_to_auto_select: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TopEntryInfo {
    pub name: String,
    pub is_dir: bool,
    pub bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GhRepoStatus {
    pub gh_installed: bool,
    pub gh_authenticated: bool,
    pub gh_account: Option<String>,
    pub has_origin: bool,
    pub origin_url: Option<String>,
    pub sensitive_files: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActionItem {
    pub id: String,
    pub tier: String,        // "safe" | "review"
    pub action_type: String, // "clean_cache_dir" | "clean_ephemeral_clone" | "delete_branch" | "delete_conversations" | "push_github"
    pub title: String,
    pub reason: String,
    pub bytes: Option<u64>,
    #[serde(default)]
    pub capped: bool,
    pub risk_note: Option<String>,
    pub target_path: Option<String>,
    pub branch_ref: Option<String>,
    pub branch_oid: Option<String>,
    pub conversation_ids: Vec<ConversationRef>,
    pub source: String, // "rule" | "llm"
    pub default_checked: bool,
    #[serde(default)]
    pub active_protected: bool,
    #[serde(default)]
    pub project_id: Option<String>,
    #[serde(default)]
    pub project_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConversationRef {
    pub source: String,
    pub id: String,
    pub title: String,
    pub workspace_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectWorkspaceDetail {
    pub summary: WorkspaceProjectSummary,
    pub readme_excerpt: Option<String>,
    pub manifests: Vec<String>,
    pub top_entries: Vec<TopEntryInfo>,
    pub health: ProjectHealthBundle,
    pub caches: Vec<CacheCandidate>,
    pub clones: Vec<CloneCandidate>,
    pub conversations: Vec<ConversationSummary>,
    pub gh_status: GhRepoStatus,
    pub actions: Vec<ActionItem>,
    pub deep_clean: bool,
}

/// Classify a path as an ephemeral/agent/chat working directory (`Some(kind)`) or a regular user path (`None`).
pub fn classify_ephemeral_path(display_path: &str) -> Option<&'static str> {
    let norm = display_path.replace('\\', "/").to_ascii_lowercase();
    if norm.contains("/.gemini/antigravity/scratch/swarm-work/")
        || norm.ends_with("/.gemini/antigravity/scratch/swarm-work")
    {
        return Some("swarm_clone");
    }
    if norm.contains("/.gemini/antigravity/worktrees/")
        || norm.contains("/.claude/worktrees/")
        || norm.contains("/.codex/worktrees/")
    {
        return Some("worktree");
    }
    if norm.contains("/.gemini/antigravity/brain/") && norm.contains("/scratch") {
        return Some("brain_scratch");
    }
    if norm.contains("/appdata/local/temp/") {
        return Some("temp_dir");
    }
    // Codex auto-generated per-chat date folders (`.../Documents/Codex/2026-11-20/<slug>`)
    if let Some(idx) = norm.find("/documents/codex/") {
        let rest = &norm[idx + "/documents/codex/".len()..];
        let b = rest.as_bytes();
        if b.len() >= 10
            && b[0..4].iter().all(|c| c.is_ascii_digit())
            && b[4] == b'-'
            && b[5..7].iter().all(|c| c.is_ascii_digit())
            && b[7] == b'-'
            && b[8..10].iter().all(|c| c.is_ascii_digit())
        {
            return Some("codex_chat_dir");
        }
    }
    if norm.contains("/.gemini/antigravity/scratch/") {
        return Some("scratch_dir");
    }
    None
}

fn has_project_manifest(dir: &Path) -> Vec<String> {
    let mut found = Vec::new();
    let Ok(entries) = enumerate_dir(dir) else {
        return found;
    };
    for e in entries {
        if e.is_dir {
            continue;
        }
        let name = e.name.to_string_lossy();
        let lower = name.to_ascii_lowercase();
        if PROJECT_MANIFEST_FILES
            .iter()
            .any(|m| m.eq_ignore_ascii_case(&name))
            || lower.ends_with(".sln")
            || lower.ends_with(".csproj")
            || lower.ends_with(".vcxproj")
            || lower.ends_with(".uproject")
        {
            found.push(name.into_owned());
        }
    }
    found.sort();
    found
}

fn read_readme_excerpt(dir: &Path) -> Option<String> {
    for fname in ["README.md", "readme.md", "README.txt", "README"] {
        let p = dir.join(fname);
        let probe = probe_location(&p, false);
        if probe.state == LocationState::Present && !probe.is_dir && !probe.is_cloud_placeholder {
            if let Ok(bytes) = std::fs::read(&p) {
                let slice = if bytes.len() > 6144 {
                    &bytes[..6144]
                } else {
                    &bytes
                };
                let text = String::from_utf8_lossy(slice).trim().to_string();
                if !text.is_empty() {
                    return Some(text);
                }
            }
        }
    }
    None
}

struct EvidenceRowMeta {
    source: String,
    native_id: String,
    seen_s: i64,
    meta: serde_json::Value,
    raw_locator: String,
}

fn load_active_evidence_by_project(conn: &Connection) -> Result<HashMap<String, Vec<EvidenceRowMeta>>> {
    let mut stmt = conn.prepare(
        "SELECT ep.p, e.source, e.native_id, e.seen_s, e.meta, COALESCE(ep.raw_locator, e.raw_locator, X'')
         FROM evidence_project ep
         JOIN evidence e ON e.id = ep.e
         WHERE e.absent_since_s IS NULL AND ep.absent_since_s IS NULL
         ORDER BY e.seen_s DESC",
    )?;
    let rows = stmt.query_map([], |r| {
        let pid: String = r.get(0)?;
        let source: String = r.get(1)?;
        let nid_bytes: Vec<u8> = r.get(2)?;
        let seen_s: i64 = r.get(3)?;
        let meta_s: String = r.get(4)?;
        let raw_bytes: Vec<u8> = r.get(5)?;
        Ok((pid, source, nid_bytes, seen_s, meta_s, raw_bytes))
    })?;

    let mut map: HashMap<String, Vec<EvidenceRowMeta>> = HashMap::new();
    for row in rows {
        let (pid, source, nid_bytes, seen_s, meta_s, raw_bytes) = row?;
        let native_id = String::from_utf8_lossy(&nid_bytes).into_owned();
        let meta: serde_json::Value =
            serde_json::from_str(&meta_s).unwrap_or_else(|_| serde_json::json!({}));
        let raw_locator = String::from_utf8_lossy(&raw_bytes).into_owned();
        map.entry(pid).or_default().push(EvidenceRowMeta {
            source,
            native_id,
            seen_s,
            meta,
            raw_locator,
        });
    }
    Ok(map)
}

/// Build the clean, human-oriented `WorkspaceSnapshot`:
/// - `projects`: ONLY genuine top-level projects (~20 on a typical developer workstation)
/// - `attached_clones`: swarm clones / worktrees / brain scratches folded under their parent project
/// - `standalone_conversations`: `outside-of-project` agy chats + `projectless` Codex chats + chat temp folders
/// - `orphan_clones`: ephemeral clones with no matching live parent project
pub fn build_workspace_snapshot(
    db_path: &Path,
    agy_root: Option<&Path>,
    cancel: &CancellationToken,
) -> Result<WorkspaceSnapshot> {
    let conn = open_reader_db(db_path)?;
    let list = list_projects(&conn, &ProjectFilter::default())?;
    let total_raw_rows = list.rows.len();
    let ev_by_proj = load_active_evidence_by_project(&conn)?;
    let now_s = now_unix_s();

    // Pass 1: Separate real top-level projects from ephemeral clones & standalone chat folders/ghosts.
    let mut top_projects: Vec<WorkspaceProjectSummary> = Vec::new();
    let mut ephemeral_rows: Vec<(ProjectRow, &'static str)> = Vec::new();
    let mut standalone_conversations: Vec<ConversationSummary> = Vec::new();
    let mut seen_standalone_ids: HashSet<(String, String)> = HashSet::new();

    // Also track agy_project_id -> top_project index so worktree-based conversations attach back to their true project!
    let mut agy_pid_to_idx: HashMap<String, usize> = HashMap::new();
    let mut codex_pid_to_idx: HashMap<String, usize> = HashMap::new();
    let mut repo_id_to_idx: HashMap<i64, usize> = HashMap::new();
    let mut origin_to_idx: HashMap<String, usize> = HashMap::new();
    let mut name_lower_to_idx: HashMap<String, usize> = HashMap::new();

    for row in list.rows {
        let evs = ev_by_proj.get(&row.id);
        let eph = classify_ephemeral_path(&row.display_path);

        // Identify explicit Antigravity / Codex / IDE / Disk-manifest signals from evidence metadata
        let mut agy_pids: Vec<String> = Vec::new();
        let mut codex_pids: Vec<String> = Vec::new();
        let mut has_codex_local_project = false;
        let mut has_ide_evidence = false;
        let mut has_disk_manifest = false;
        let mut all_threads_projectless = true;
        let mut has_any_thread = false;

        if let Some(ev_list) = evs {
            for ev in ev_list {
                if ev.source == "agy" {
                    if let Some(apid) = ev.meta.get("agy_project_id").and_then(|v| v.as_str()) {
                        if !apid.is_empty() && apid != "outside-of-project" {
                            if !agy_pids.contains(&apid.to_string()) {
                                agy_pids.push(apid.to_string());
                            }
                        }
                    }
                } else if ev.source == "codex" {
                    let rk = ev.meta.get("record_kind").and_then(|v| v.as_str()).unwrap_or("");
                    if rk == "local_project" || rk == "project_root" {
                        has_codex_local_project = true;
                        if let Some(cpid) = ev.meta.get("codex_project_id").and_then(|v| v.as_str()) {
                            if !codex_pids.contains(&cpid.to_string()) {
                                codex_pids.push(cpid.to_string());
                            }
                        }
                    } else if rk == "thread" {
                        has_any_thread = true;
                        let is_pl = ev
                            .meta
                            .get("is_projectless")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false);
                        if !is_pl {
                            all_threads_projectless = false;
                        }
                        if let Some(cpid) = ev.meta.get("codex_project_id").and_then(|v| v.as_str()) {
                            if !codex_pids.contains(&cpid.to_string()) {
                                codex_pids.push(cpid.to_string());
                            }
                        }
                    }
                } else if ev.source == "ide" {
                    has_ide_evidence = true;
                } else if ev.source == "disk" {
                    let rk = ev.meta.get("record_kind").and_then(|v| v.as_str()).unwrap_or("");
                    if rk == "disk_manifest_project" || rk == "disk_candidate" {
                        has_disk_manifest = true;
                    }
                }
            }
        }

        // Ephemeral agent clone / worktree / scratch / temp folder -> NEVER a top-level Project!
        if let Some(eph_kind) = eph {
            if eph_kind == "codex_chat_dir" {
                // Collect its Codex threads into standalone_conversations
                if let Some(ev_list) = evs {
                    for ev in ev_list {
                        if ev.source == "codex" {
                            let tid = ev.native_id.strip_prefix("thread:").unwrap_or(&ev.native_id).to_string();
                            if seen_standalone_ids.insert(("codex".to_string(), tid.clone())) {
                                let title = ev
                                    .meta
                                    .get("title")
                                    .and_then(|v| v.as_str())
                                    .filter(|s| !s.trim().is_empty())
                                    .unwrap_or(&row.name)
                                    .to_string();
                                let stale_days = ((now_s - ev.seen_s).max(0)) / 86_400;
                                standalone_conversations.push(ConversationSummary {
                                    id: tid,
                                    source: "codex".to_string(),
                                    title,
                                    preview: row.display_path.clone(),
                                    seen_s: ev.seen_s,
                                    step_count: 0,
                                    subagent_count: 0,
                                    workspace_path: Some(row.display_path.clone()),
                                    project_id_native: None,
                                    archived: ev.meta.get("archived").and_then(|v| v.as_bool()).unwrap_or(false),
                                    is_active_recent: (now_s - ev.seen_s).abs() < 120,
                                    stale_days,
                                    stale_candidate: stale_days >= 3,
                                });
                            }
                        }
                    }
                }
                continue;
            }
            ephemeral_rows.push((row, eph_kind));
            continue;
        }

        // Ghosts (deleted dirs) -> fold into standalone_conversations / ghosts rather than polluting Projects
        if row.kind == ProjectKind::Ghost || row.location_state != Some(LocationState::Present) {
            if row.is_worktree {
                ephemeral_rows.push((row, "worktree"));
            }
            continue;
        }

        // Linked worktrees outside main checkout -> treat as attached clone, not separate project
        if row.is_worktree {
            ephemeral_rows.push((row, "worktree"));
            continue;
        }

        // Pure Codex projectless directory with no git & no agy/codex/ide/disk-manifest signal -> standalone chat
        if has_any_thread
            && all_threads_projectless
            && !has_codex_local_project
            && agy_pids.is_empty()
            && !row.git_detected
            && !has_ide_evidence
            && !has_disk_manifest
        {
            if let Some(ev_list) = evs {
                for ev in ev_list {
                    if ev.source == "codex" {
                        let tid = ev.native_id.strip_prefix("thread:").unwrap_or(&ev.native_id).to_string();
                        if seen_standalone_ids.insert(("codex".to_string(), tid.clone())) {
                            let stale_days = ((now_s - ev.seen_s).max(0)) / 86_400;
                            standalone_conversations.push(ConversationSummary {
                                id: tid,
                                source: "codex".to_string(),
                                title: ev
                                    .meta
                                    .get("title")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or(&row.name)
                                    .to_string(),
                                preview: row.display_path.clone(),
                                seen_s: ev.seen_s,
                                step_count: 0,
                                subagent_count: 0,
                                workspace_path: Some(row.display_path.clone()),
                                project_id_native: None,
                                archived: ev.meta.get("archived").and_then(|v| v.as_bool()).unwrap_or(false),
                                is_active_recent: (now_s - ev.seen_s).abs() < 120,
                                stale_days,
                                stale_candidate: stale_days >= 3,
                            });
                        }
                    }
                }
            }
            continue;
        }

        let project_signal = if !agy_pids.is_empty() {
            "agy_project"
        } else if has_codex_local_project {
            "codex_project"
        } else if row.git_detected {
            "git_repo"
        } else if has_ide_evidence {
            "ide_project"
        } else {
            "manifest_dir"
        };

        // Gather top-level conversations directly linked to this project
        let (top_conversations, subagent_count) = extract_project_conversations(evs, now_s);
        let idx = top_projects.len();

        for apid in &agy_pids {
            agy_pid_to_idx.entry(apid.clone()).or_insert(idx);
        }
        for cpid in &codex_pids {
            codex_pid_to_idx.entry(cpid.clone()).or_insert(idx);
        }
        if let Some(rid) = row.repo_id {
            repo_id_to_idx.entry(rid).or_insert(idx);
        }
        if let Some(orig) = &row.origin_url_norm {
            origin_to_idx.entry(orig.to_ascii_lowercase()).or_insert(idx);
        }
        name_lower_to_idx
            .entry(row.name.to_ascii_lowercase())
            .or_insert(idx);

        let top_conversation_count = top_conversations.len();
        top_projects.push(WorkspaceProjectSummary {
            project: row,
            project_signal: project_signal.to_string(),
            top_conversation_count,
            subagent_count,
            attached_clone_count: 0,
            attached_clones: Vec::new(),
            top_conversations,
            agy_project_ids: agy_pids,
            codex_project_ids: codex_pids,
            reclaimable_bytes: None,
            reclaimable_capped: false,
            branch_count: None,
            dirty_count: None,
            safe_action_count: 0,
            warmup_updated_s: None,
        });
    }

    // Pass 2: Attach ephemeral clones (`swarm-work`, `antigravity/worktrees`, `.claude/worktrees`, `brain/scratch`)
    // back to their true parent Project (and fold any top-level conversations they carried back to the parent!).
    let mut orphan_clones: Vec<AttachedCloneInfo> = Vec::new();
    for (erow, eph_kind) in ephemeral_rows {
        let evs = ev_by_proj.get(&erow.id);

        // Try matching parent project by:
        // 1. agy_project_id  2. codex_project_id  3. repo_id  4. origin_url_norm  5. exact lowercase project name
        let mut parent_idx: Option<usize> = None;
        if let Some(ev_list) = evs {
            for ev in ev_list {
                if let Some(apid) = ev.meta.get("agy_project_id").and_then(|v| v.as_str()) {
                    if let Some(&idx) = agy_pid_to_idx.get(apid) {
                        parent_idx = Some(idx);
                        break;
                    }
                }
                if let Some(cpid) = ev.meta.get("codex_project_id").and_then(|v| v.as_str()) {
                    if let Some(&idx) = codex_pid_to_idx.get(cpid) {
                        parent_idx = Some(idx);
                        break;
                    }
                }
            }
        }
        if parent_idx.is_none() {
            if let Some(rid) = erow.repo_id {
                parent_idx = repo_id_to_idx.get(&rid).copied();
            }
        }
        if parent_idx.is_none() {
            if let Some(orig) = &erow.origin_url_norm {
                parent_idx = origin_to_idx.get(&orig.to_ascii_lowercase()).copied();
            }
        }
        if parent_idx.is_none() {
            parent_idx = name_lower_to_idx.get(&erow.name.to_ascii_lowercase()).copied();
        }

        let clone_info = AttachedCloneInfo {
            project_row_id: erow.id.clone(),
            name: erow.name.clone(),
            display_path: erow.display_path.clone(),
            clone_kind: eph_kind.to_string(),
            location_state: erow.location_state,
            origin_url_norm: erow.origin_url_norm.clone(),
            last_seen_s: erow.last_seen_s,
            bytes: None,
            capped: false,
            is_clean_git: None,
            dirty_count: 0,
            untracked_count: 0,
            safe_to_auto_select: false,
        };

        if let Some(pidx) = parent_idx {
            let parent = &mut top_projects[pidx];
            // Only list existing physical clones for cleanup (skip already-deleted ghost worktrees!)
            if erow.location_state == Some(LocationState::Present) {
                parent.attached_clones.push(clone_info);
                parent.attached_clone_count = parent.attached_clones.len();
            }
            // Merge any top-level conversations & subagent counts that pointed at the worktree back onto parent!
            let (mut extra_convs, extra_subs) = extract_project_conversations(evs, now_s);
            parent.subagent_count += extra_subs;
            let existing_ids: HashSet<(String, String)> = parent
                .top_conversations
                .iter()
                .map(|c| (c.source.clone(), c.id.clone()))
                .collect();
            for c in extra_convs.drain(..) {
                if !existing_ids.contains(&(c.source.clone(), c.id.clone())) {
                    parent.top_conversations.push(c);
                }
            }
            parent.top_conversations.sort_by(|a, b| b.seen_s.cmp(&a.seen_s));
            parent.top_conversation_count = parent.top_conversations.len();
            if let Some(ls) = erow.last_seen_s {
                parent.project.last_seen_s = Some(
                    parent
                        .project
                        .last_seen_s
                        .map_or(ls, |prev| prev.max(ls)),
                );
            }
        } else if erow.location_state == Some(LocationState::Present) {
            orphan_clones.push(clone_info);
        }
    }

    // Pass 3: Add Antigravity `outside-of-project` standalone conversations (including empty workspace_uris!).
    for outside in read_agy_outside_conversations(agy_root, cancel) {
        if seen_standalone_ids.insert(("agy".to_string(), outside.conversation_id.clone())) {
            let stale_days = ((now_s - outside.seen_s).max(0)) / 86_400;
            let title = if outside.title.trim().is_empty() {
                if !outside.preview.trim().is_empty() {
                    outside.preview.chars().take(60).collect()
                } else {
                    format!("Untitled ({})", &outside.conversation_id[..outside.conversation_id.len().min(8)])
                }
            } else {
                outside.title
            };
            let empty_or_tiny = outside.step_count <= 4;
            standalone_conversations.push(ConversationSummary {
                id: outside.conversation_id,
                source: "agy".to_string(),
                title,
                preview: outside.preview,
                seen_s: outside.seen_s,
                step_count: outside.step_count,
                subagent_count: outside.subagent_count,
                workspace_path: outside.workspace_uri,
                project_id_native: Some("outside-of-project".to_string()),
                archived: false,
                is_active_recent: (now_s - outside.seen_s).abs() < 120,
                stale_days,
                stale_candidate: stale_days >= 3 || empty_or_tiny,
            });
        }
    }

    // Pass 4: Hydrate persistent warmup cache (0ms cold start!) and build cross-project global_safe_actions
    let wcache = load_warmup_cache(db_path);
    let mut global_safe_actions: Vec<ActionItem> = Vec::new();
    let mut global_reclaimable_bytes: u64 = 0;
    let mut global_reclaimable_capped = false;
    let whitelist = list_whitelist_entries(db_path);

    for proj in &mut top_projects {
        let mut proj_safe_bytes: u64 = 0;
        let mut proj_safe_capped = false;
        let mut proj_has_warmup = false;
        let mut proj_safe_count: usize = 0;

        if let Some(prec) = wcache.projects.get(&proj.project.id) {
            proj_has_warmup = true;
            proj.branch_count = prec.branch_count;
            proj.dirty_count = prec.dirty_count;
            proj.warmup_updated_s = Some(prec.updated_s);

            for act in &prec.safe_actions {
                // Skip any cache/target directory that contains the running Atlas executable or is whitelisted
                if let Some(tp) = &act.target_path {
                    if is_current_exe_inside(Path::new(tp))
                        || is_whitelisted_in_slice(&whitelist, tp)
                    {
                        continue;
                    }
                }
                let b = act.bytes.unwrap_or(0);
                proj_safe_bytes = proj_safe_bytes.saturating_add(b);
                proj_safe_capped |= act.capped;
                proj_safe_count += 1;

                let mut global_act = act.clone();
                global_act.id = format!("global:{}:{}", proj.project.id, act.id);
                global_act.project_id = Some(proj.project.id.clone());
                global_act.project_name = Some(proj.project.name.clone());
                global_safe_actions.push(global_act);
            }
        }

        for cl in &mut proj.attached_clones {
            let ck = norm_cache_path_key(&cl.display_path);
            if let Some(crec) = wcache.clones.get(&ck) {
                proj_has_warmup = true;
                cl.bytes = Some(crec.bytes);
                cl.capped = crec.capped;
                cl.is_clean_git = crec.is_clean_git;
                cl.dirty_count = crec.dirty_count;
                cl.untracked_count = crec.untracked_count;
                cl.safe_to_auto_select = crec.safe_to_auto_select;

                if crec.safe_to_auto_select
                    && !is_current_exe_inside(Path::new(&cl.display_path))
                    && !is_whitelisted_in_slice(&whitelist, &cl.display_path)
                {
                    proj_safe_bytes = proj_safe_bytes.saturating_add(crec.bytes);
                    proj_safe_capped |= crec.capped;
                    proj_safe_count += 1;
                    global_safe_actions.push(clone_to_safe_action(
                        cl,
                        Some(&proj.project.id),
                        Some(&proj.project.name),
                    ));
                }
            }
        }

        if proj_has_warmup {
            proj.reclaimable_bytes = Some(proj_safe_bytes);
            proj.reclaimable_capped = proj_safe_capped;
            proj.safe_action_count = proj_safe_count;
            global_reclaimable_bytes = global_reclaimable_bytes.saturating_add(proj_safe_bytes);
            global_reclaimable_capped |= proj_safe_capped;
        }
    }

    for ocl in &mut orphan_clones {
        let ck = norm_cache_path_key(&ocl.display_path);
        if let Some(crec) = wcache.clones.get(&ck) {
            ocl.bytes = Some(crec.bytes);
            ocl.capped = crec.capped;
            ocl.is_clean_git = crec.is_clean_git;
            ocl.dirty_count = crec.dirty_count;
            ocl.untracked_count = crec.untracked_count;
            ocl.safe_to_auto_select = crec.safe_to_auto_select;

            if crec.safe_to_auto_select
                && !is_current_exe_inside(Path::new(&ocl.display_path))
                && !is_whitelisted_in_slice(&whitelist, &ocl.display_path)
            {
                global_reclaimable_bytes = global_reclaimable_bytes.saturating_add(crec.bytes);
                global_reclaimable_capped |= crec.capped;
                global_safe_actions.push(clone_to_safe_action(ocl, None, Some("孤立临时副本")));
            }
        }
    }

    global_safe_actions.sort_by(|a, b| b.bytes.unwrap_or(0).cmp(&a.bytes.unwrap_or(0)));

    // Sort projects by most recent REAL conversation activity first (matching Antigravity's sidebar!),
    // falling back to project.last_seen_s only when no timestamped conversation exists.
    top_projects.sort_by(|a, b| {
        let a_ts = a
            .top_conversations
            .first()
            .map(|c| c.seen_s)
            .unwrap_or_else(|| a.project.last_seen_s.unwrap_or(0));
        let b_ts = b
            .top_conversations
            .first()
            .map(|c| c.seen_s)
            .unwrap_or_else(|| b.project.last_seen_s.unwrap_or(0));
        b_ts.cmp(&a_ts)
            .then_with(|| a.project.name.to_lowercase().cmp(&b.project.name.to_lowercase()))
    });
    standalone_conversations.sort_by(|a, b| b.seen_s.cmp(&a.seen_s));
    orphan_clones.sort_by(|a, b| {
        b.bytes
            .unwrap_or(0)
            .cmp(&a.bytes.unwrap_or(0))
            .then_with(|| b.last_seen_s.unwrap_or(0).cmp(&a.last_seen_s.unwrap_or(0)))
    });

    Ok(WorkspaceSnapshot {
        db_revision: list.db_revision,
        active_scan: list.active_scan,
        projects: top_projects,
        standalone_conversations,
        orphan_clones,
        total_raw_rows,
        global_safe_actions,
        global_reclaimable_bytes,
        global_reclaimable_capped,
    })
}

fn clone_to_safe_action(
    cl: &AttachedCloneInfo,
    project_id: Option<&str>,
    project_name: Option<&str>,
) -> ActionItem {
    let label = match cl.clone_kind.as_str() {
        "swarm_clone" => "Swarm 临时克隆",
        "worktree" => "临时 Worktree",
        "brain_scratch" => "Brain Scratch 副本",
        _ => "临时副本",
    };
    let short_parent = Path::new(&cl.display_path)
        .parent()
        .and_then(|p| p.file_name())
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| cl.name.clone());
    ActionItem {
        id: format!("global:clone:{}", cl.project_row_id),
        tier: "safe".to_string(),
        action_type: "clean_ephemeral_clone".to_string(),
        title: format!("{label} ({short_parent})"),
        reason: "工作区干净（0 未提交改动），属可清理临时副本".to_string(),
        bytes: cl.bytes,
        capped: cl.capped,
        risk_note: None,
        target_path: Some(cl.display_path.clone()),
        branch_ref: None,
        branch_oid: None,
        conversation_ids: Vec::new(),
        source: "rule".to_string(),
        default_checked: true,
        active_protected: false,
        project_id: project_id.map(ToOwned::to_owned),
        project_name: project_name.map(ToOwned::to_owned),
    }
}

fn extract_project_conversations(
    evs: Option<&Vec<EvidenceRowMeta>>,
    now_s: i64,
) -> (Vec<ConversationSummary>, usize) {
    let Some(list) = evs else {
        return (Vec::new(), 0);
    };
    let mut subagent_count = 0usize;
    let mut sub_by_parent: HashMap<String, usize> = HashMap::new();

    for ev in list {
        if ev.source == "agy" {
            let is_sub = ev
                .meta
                .get("is_subagent")
                .and_then(|v| v.as_bool())
                .unwrap_or_else(|| {
                    ev.meta
                        .get("parent_conversation_id")
                        .and_then(|v| v.as_str())
                        .is_some_and(|s| !s.is_empty())
                });
            if is_sub {
                subagent_count += 1;
                if let Some(pid) = ev.meta.get("parent_conversation_id").and_then(|v| v.as_str()) {
                    *sub_by_parent.entry(pid.to_string()).or_insert(0) += 1;
                }
            }
        }
    }

    let mut convs: Vec<ConversationSummary> = Vec::new();
    let mut seen: HashSet<(String, String)> = HashSet::new();

    for ev in list {
        if ev.source == "disk" {
            continue;
        }
        let rk = ev.meta.get("record_kind").and_then(|v| v.as_str()).unwrap_or("");
        if rk == "local_project" || rk == "project_root" {
            continue;
        }
        if ev.source == "agy" {
            let is_sub = ev
                .meta
                .get("is_subagent")
                .and_then(|v| v.as_bool())
                .unwrap_or_else(|| {
                    ev.meta
                        .get("parent_conversation_id")
                        .and_then(|v| v.as_str())
                        .is_some_and(|s| !s.is_empty())
                });
            if is_sub {
                continue;
            }
            let cid = ev.native_id.clone();
            if !seen.insert(("agy".to_string(), cid.clone())) {
                continue;
            }
            let title = ev
                .meta
                .get("title")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            let preview = ev
                .meta
                .get("preview")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            let step_count = ev.meta.get("step_count").and_then(|v| v.as_i64()).unwrap_or(0);
            let subs = sub_by_parent.get(&cid).copied().unwrap_or(0);
            let stale_days = ((now_s - ev.seen_s).max(0)) / 86_400;
            let disp_title = if title.is_empty() {
                if !preview.is_empty() {
                    preview.chars().take(60).collect()
                } else {
                    format!("Session {}", &cid[..cid.len().min(8)])
                }
            } else {
                title
            };
            convs.push(ConversationSummary {
                id: cid,
                source: "agy".to_string(),
                title: disp_title,
                preview,
                seen_s: ev.seen_s,
                step_count,
                subagent_count: subs,
                workspace_path: Some(ev.raw_locator.clone()),
                project_id_native: ev
                    .meta
                    .get("agy_project_id")
                    .and_then(|v| v.as_str())
                    .map(ToOwned::to_owned),
                archived: false,
                is_active_recent: (now_s - ev.seen_s).abs() < 120,
                stale_days,
                stale_candidate: stale_days >= 5 || step_count <= 3,
            });
        } else if ev.source == "codex" && rk == "thread" {
            let tid = ev
                .native_id
                .strip_prefix("thread:")
                .unwrap_or(&ev.native_id)
                .to_string();
            if !seen.insert(("codex".to_string(), tid.clone())) {
                continue;
            }
            let title = ev
                .meta
                .get("title")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            let archived = ev.meta.get("archived").and_then(|v| v.as_bool()).unwrap_or(false);
            let stale_days = ((now_s - ev.seen_s).max(0)) / 86_400;
            convs.push(ConversationSummary {
                id: tid.clone(),
                source: "codex".to_string(),
                title: if title.is_empty() {
                    format!("Codex {}", &tid[..tid.len().min(8)])
                } else {
                    title
                },
                preview: ev
                    .meta
                    .get("git_branch")
                    .and_then(|v| v.as_str())
                    .map(|b| format!("branch: {b}"))
                    .unwrap_or_default(),
                seen_s: ev.seen_s,
                step_count: 0,
                subagent_count: 0,
                workspace_path: Some(ev.raw_locator.clone()),
                project_id_native: ev
                    .meta
                    .get("codex_project_id")
                    .and_then(|v| v.as_str())
                    .map(ToOwned::to_owned),
                archived,
                is_active_recent: (now_s - ev.seen_s).abs() < 120,
                stale_days,
                stale_candidate: archived || stale_days >= 5,
            });
        } else if ev.source == "claude" {
            let cid = ev.native_id.clone();
            if !seen.insert(("claude".to_string(), cid.clone())) {
                continue;
            }
            let title = ev
                .meta
                .get("title")
                .and_then(|v| v.as_str())
                .unwrap_or("Claude session")
                .to_string();
            let stale_days = ((now_s - ev.seen_s).max(0)) / 86_400;
            convs.push(ConversationSummary {
                id: cid,
                source: "claude".to_string(),
                title,
                preview: String::new(),
                seen_s: ev.seen_s,
                step_count: 0,
                subagent_count: 0,
                workspace_path: Some(ev.raw_locator.clone()),
                project_id_native: None,
                archived: false,
                is_active_recent: (now_s - ev.seen_s).abs() < 120,
                stale_days,
                stale_candidate: stale_days >= 5,
            });
        }
    }

    convs.sort_by(|a, b| b.seen_s.cmp(&a.seen_s));
    (convs, subagent_count)
}

/// Ultra-fast parallel non-hydrating Win32 directory size & mtime summation via `NtQueryDirectoryFileEx`
/// (capped at 200,000 entries per Q6; returns `(bytes, files, capped, latest_mtime_s)`).
pub fn fast_dir_bytes_with_mtime(
    dir: &Path,
    cancel: &CancellationToken,
) -> (u64, usize, bool, i64) {
    const MAX_ENTRIES: usize = 200_000;
    let stats = fast_dir_stats(dir, Some(MAX_ENTRIES), false, cancel);
    (
        stats.allocated_bytes.max(stats.logical_bytes),
        stats.file_count,
        stats.capped,
        stats.latest_mtime_s,
    )
}

/// Fast non-hydrating Win32 directory size summation (capped at 200,000 entries per Q6; returns `capped = true` if truncated).
pub fn fast_dir_bytes(dir: &Path, cancel: &CancellationToken) -> (u64, usize, bool) {
    let (bytes, files, capped, _) = fast_dir_bytes_with_mtime(dir, cancel);
    (bytes, files, capped)
}

async fn is_dir_tracked_by_git(
    scheduler: Option<&GitScheduler>,
    project_root: &Path,
    rel_path: &str,
    priority: QuotaPriority,
    cancel: &CancellationToken,
) -> bool {
    // Pure-Rust `.git/index` fast path (<0.3ms, zero `git.exe` spawns!)
    if let Some(tracked) = is_rel_prefix_tracked_in_git_index(project_root, rel_path) {
        return tracked;
    }
    let Some(sched) = scheduler else {
        return false;
    };
    let mut args = Vec::new();
    push_safe_readonly_git_flags(&mut args);
    args.extend([
        "-C".to_string(),
        project_root.to_string_lossy().into_owned(),
        "ls-files".to_string(),
        "-z".to_string(),
        "--".to_string(),
        rel_path.to_string(),
    ]);
    let req = GitJobRequest::simple(
        GitOpKey {
            common_id: project_root.to_string_lossy().into_owned(),
            op: format!("ls_files_cache:{rel_path}"),
            args: args.clone(),
        },
        args,
        CrossProcessQuota::volume_key_for_path(project_root),
        priority,
        QuotaWeight::Light,
        Duration::from_secs(6),
        cancel.clone(),
    );
    match sched.execute(req).await {
        Ok(out) if out.exit_code == 0 => !out.stdout.is_empty(),
        // Fail-closed: if git couldn't verify, mark tracked so it drops to manual review!
        _ => true,
    }
}

async fn quick_clone_clean_check(
    scheduler: Option<&GitScheduler>,
    clone_dir: &Path,
    priority: QuotaPriority,
    cancel: &CancellationToken,
) -> (Option<bool>, usize, usize) {
    let dg = probe_location(&clone_dir.join(".git"), false);
    if dg.state != LocationState::Present {
        return (None, 0, 0);
    }
    let Some(sched) = scheduler else {
        return (None, 0, 0);
    };
    let mut args = Vec::new();
    push_safe_readonly_git_flags(&mut args);
    args.extend([
        "-C".to_string(),
        clone_dir.to_string_lossy().into_owned(),
        "status".to_string(),
        "--porcelain=v1".to_string(),
        "-z".to_string(),
        "--untracked-files=normal".to_string(),
    ]);
    let req = GitJobRequest::simple(
        GitOpKey {
            common_id: clone_dir.to_string_lossy().into_owned(),
            op: "clone_clean_check".to_string(),
            args: args.clone(),
        },
        args,
        CrossProcessQuota::volume_key_for_path(clone_dir),
        priority,
        QuotaWeight::Light,
        Duration::from_secs(8),
        cancel.clone(),
    );
    match sched.execute(req).await {
        Ok(out) if out.exit_code == 0 => {
            let mut dirty = 0usize;
            let mut untracked = 0usize;
            for item in out.stdout.split(|b| *b == 0) {
                if item.len() < 3 {
                    continue;
                }
                if &item[0..2] == b"??" {
                    untracked += 1;
                } else {
                    dirty += 1;
                }
            }
            (Some(dirty == 0 && untracked == 0), dirty, untracked)
        }
        _ => (None, 0, 0),
    }
}

pub fn check_gh_status(
    project_root: Option<&Path>,
    origin_url: Option<String>,
    cancel: &CancellationToken,
) -> GhRepoStatus {
    use std::sync::{Mutex, OnceLock};
    use std::time::Instant;

    static GH_AUTH_CACHE: OnceLock<Mutex<Option<(Instant, bool, bool, Option<String>)>>> =
        OnceLock::new();
    let cache = GH_AUTH_CACHE.get_or_init(|| Mutex::new(None));

    let cached = cache
        .lock()
        .ok()
        .and_then(|g| g.clone())
        .filter(|(ts, _, _, _)| ts.elapsed() < Duration::from_secs(60));

    let (gh_installed, gh_authenticated, gh_account) = if let Some((_, inst, auth, acct)) = cached {
        (inst, auth, acct)
    } else {
        let gh_exe = which_in_path("gh.exe");
        let inst = gh_exe.is_some();
        let mut auth = false;
        let mut acct: Option<String> = None;

        if let Some(exe) = gh_exe {
            let args = vec!["auth".to_string(), "status".to_string()];
            let env: BTreeMap<String, String> = std::env::vars().collect();
            let spec = ProcessSpec {
                exe: &exe,
                args: &args,
                cwd: None,
                env,
                timeout: Duration::from_secs(5),
                max_stdout_bytes: 16 * 1024,
                max_stderr_bytes: 16 * 1024,
            };
            if let Ok(out) = run_process_in_job(&spec, cancel) {
                if out.exit_code == 0 {
                    auth = true;
                    let combined = format!(
                        "{}\n{}",
                        String::from_utf8_lossy(&out.stdout),
                        String::from_utf8_lossy(&out.stderr)
                    );
                    for line in combined.lines() {
                        if let Some(idx) = line.find("account ") {
                            let parsed = line[idx + "account ".len()..]
                                .split_whitespace()
                                .next()
                                .unwrap_or("")
                                .trim_matches(|c: char| !c.is_alphanumeric() && c != '-' && c != '_');
                            if !parsed.is_empty() {
                                acct = Some(parsed.to_string());
                                break;
                            }
                        }
                    }
                }
            }
        }
        if let Ok(mut g) = cache.lock() {
            *g = Some((Instant::now(), inst, auth, acct.clone()));
        }
        (inst, auth, acct)
    };

    let mut status = GhRepoStatus {
        gh_installed,
        gh_authenticated,
        gh_account,
        has_origin: origin_url.is_some(),
        origin_url,
        sensitive_files: Vec::new(),
    };

    if let Some(root) = project_root {
        if let Ok(entries) = enumerate_dir(root) {
            for e in entries {
                if e.is_dir {
                    continue;
                }
                let name = e.name.to_string_lossy().into_owned();
                let lower = name.to_ascii_lowercase();
                if lower == ".env"
                    || lower.starts_with(".env.")
                        && !lower.ends_with(".example")
                        && !lower.ends_with(".sample")
                        && !lower.ends_with(".template")
                    || lower.ends_with(".pem")
                    || lower.ends_with(".key")
                    || lower == "id_rsa"
                    || lower == "credentials.json"
                {
                    status.sensitive_files.push(name);
                }
            }
        }
    }

    status
}

pub fn which_in_path(exe_name: &str) -> Option<PathBuf> {
    let path_env = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_env) {
        let candidate = dir.join(exe_name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

/// Inspect a single top-level project deeply enough to feed BOTH the Center LLM Chat
/// and the Right-Pane Pinkbin-style Studio Cards (safe 1-click vs manual review + Git branches).
pub async fn inspect_project_workspace(
    db_path: &Path,
    scheduler: Option<&GitScheduler>,
    project_id: &str,
    health: ProjectHealthBundle,
    deep_clean: bool,
    cancel: &CancellationToken,
) -> Result<ProjectWorkspaceDetail> {
    let snapshot = build_workspace_snapshot(db_path, None, cancel)?;
    let summary = match snapshot
        .projects
        .into_iter()
        .find(|p| p.project.id == project_id)
    {
        Some(s) => s,
        None => {
            // Fallback if caller selected an orphan/raw row directly
            let conn = open_reader_db(db_path)?;
            let det = get_project_detail(&conn, project_id)?;
            WorkspaceProjectSummary {
                project: det.project,
                project_signal: "raw_row".to_string(),
                top_conversation_count: 0,
                subagent_count: 0,
                attached_clone_count: 0,
                attached_clones: Vec::new(),
                top_conversations: Vec::new(),
                agy_project_ids: Vec::new(),
                codex_project_ids: Vec::new(),
                reclaimable_bytes: None,
                reclaimable_capped: false,
                branch_count: None,
                dirty_count: None,
                safe_action_count: 0,
                warmup_updated_s: None,
            }
        }
    };

    let root_path = PathBuf::from(&summary.project.display_path);
    let present = summary.project.location_state == Some(LocationState::Present)
        && probe_location(&root_path, false).is_dir;

    let (readme_excerpt, manifests, top_entries, raw_caches) = if present {
        let rp = root_path.clone();
        let c_tok = cancel.clone();
        tokio::task::spawn_blocking(move || {
            let readme = read_readme_excerpt(&rp);
            let manifests = has_project_manifest(&rp);
            let mut top_entries = Vec::new();
            let mut caches: Vec<(String, PathBuf, String, u64, usize, bool, i64)> = Vec::new();

            if let Ok(entries) = enumerate_dir(&rp) {
                for ent in entries {
                    let name = ent.name.to_string_lossy().into_owned();
                    if name == ".git" {
                        continue;
                    }
                    let child = rp.join(&ent.name);
                    if ent.is_dir && !ent.is_cloud_placeholder && !ent.is_reparse_point {
                        let lower = name.to_ascii_lowercase();
                        if is_allowlisted_cache_dir(&rp, &lower) {
                            let (bytes, fcnt, capped, mtime_s) =
                                fast_dir_bytes_with_mtime(&child, &c_tok);
                            if bytes > 0 || fcnt > 0 {
                                caches.push((
                                    name.clone(),
                                    child.clone(),
                                    lower,
                                    bytes,
                                    fcnt,
                                    capped,
                                    mtime_s,
                                ));
                            }
                            top_entries.push(TopEntryInfo {
                                name,
                                is_dir: true,
                                bytes,
                            });
                            continue;
                        }
                        // Also check 1-level nested monorepo caches (e.g. apps/desktop-ui/node_modules, frontend/dist)
                        if !name.starts_with('.') {
                            if let Ok(sub_entries) = enumerate_dir(&child) {
                                for sub in sub_entries {
                                    if sub.is_dir
                                        && !sub.is_cloud_placeholder
                                        && !sub.is_reparse_point
                                    {
                                        let sname = sub.name.to_string_lossy().into_owned();
                                        let slower = sname.to_ascii_lowercase();
                                        if is_allowlisted_cache_dir(&child, &slower) {
                                            let sub_path = child.join(&sub.name);
                                            let (bytes, fcnt, capped, mtime_s) =
                                                fast_dir_bytes_with_mtime(&sub_path, &c_tok);
                                            if bytes > 0 || fcnt > 0 {
                                                caches.push((
                                                    format!("{name}/{sname}"),
                                                    sub_path,
                                                    slower,
                                                    bytes,
                                                    fcnt,
                                                    capped,
                                                    mtime_s,
                                                ));
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        top_entries.push(TopEntryInfo {
                            name,
                            is_dir: true,
                            bytes: 0,
                        });
                    } else {
                        top_entries.push(TopEntryInfo {
                            name,
                            is_dir: ent.is_dir,
                            bytes: ent.file_size,
                        });
                    }
                }
            }
            top_entries.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.name.cmp(&b.name)));
            top_entries.truncate(30);
            caches.sort_by(|a, b| b.3.cmp(&a.3));
            (readme, manifests, top_entries, caches)
        })
        .await
        .unwrap_or_else(|_| (None, Vec::new(), Vec::new(), Vec::new()))
    } else {
        (None, Vec::new(), Vec::new(), Vec::new())
    };

    // Verify each cache candidate is NOT Git-tracked and NOT whitelisted before marking safe_to_auto_select!
    let whitelist = list_whitelist_entries(db_path);
    let now_s_cache = now_unix_s();
    let project_latest_activity_s = health
        .repo_health
        .as_ref()
        .and_then(|r| r.latest_commit_s)
        .unwrap_or(0)
        .max(summary.project.last_seen_s.unwrap_or(0));

    let mut caches: Vec<CacheCandidate> = Vec::new();
    for (rel, abs, kind, bytes, fcnt, capped, dir_mtime_s) in raw_caches {
        let abs_str = abs.to_string_lossy().into_owned();
        if is_whitelisted_in_slice(&whitelist, &abs_str) {
            continue;
        }
        let tracked = if summary.project.git_detected {
            is_dir_tracked_by_git(scheduler, &root_path, &rel, QuotaPriority::Foreground, cancel).await
        } else {
            false
        };
        let newest_s = dir_mtime_s.max(project_latest_activity_s);
        let stale_days = if newest_s > 0 {
            ((now_s_cache - newest_s).max(0)) / 86_400
        } else {
            ACTIVE_PROJECT_GRACE_DAYS
        };
        let active_protected = !tracked && stale_days < ACTIVE_PROJECT_GRACE_DAYS;
        caches.push(CacheCandidate {
            rel_path: rel,
            abs_path: abs_str,
            kind,
            bytes,
            file_count: fcnt,
            capped,
            tracked_by_git: tracked,
            safe_to_auto_select: !tracked,
            active_protected,
            stale_days,
        });
    }

    // Inspect attached ephemeral clones (`swarm-work`, `worktrees`, `brain/scratch`), reusing fresh Stage-2 cache!
    let wcache = load_warmup_cache(db_path);
    let now_s = now_unix_s();
    let mut clones: Vec<CloneCandidate> = Vec::new();
    for ac in &summary.attached_clones {
        let cp = PathBuf::from(&ac.display_path);
        let probe = probe_location(&cp, false);
        if probe.state != LocationState::Present {
            continue;
        }
        let ck = norm_cache_path_key(&ac.display_path);
        let (bytes, capped, is_clean_git, dirty_count, untracked_count, safe) =
            if let Some(cached) = wcache.clones.get(&ck).filter(|c| now_s - c.updated_s < 600) {
                (
                    cached.bytes,
                    cached.capped,
                    cached.is_clean_git,
                    cached.dirty_count,
                    cached.untracked_count,
                    cached.safe_to_auto_select,
                )
            } else {
                let cp_c = cp.clone();
                let tok_c = cancel.clone();
                let (b, _, cap) =
                    tokio::task::spawn_blocking(move || fast_dir_bytes(&cp_c, &tok_c))
                        .await
                        .unwrap_or((0, 0, false));
                let (clean, dirty, untracked) =
                    quick_clone_clean_check(scheduler, &cp, QuotaPriority::Foreground, cancel).await;
                let s = clean == Some(true)
                    || (ac.clone_kind == "swarm_clone"
                        && clean.is_some()
                        && dirty == 0
                        && untracked == 0);
                save_clone_warmup(
                    db_path,
                    &CloneWarmupRecord {
                        path_key: ck,
                        display_path: ac.display_path.clone(),
                        clone_kind: ac.clone_kind.clone(),
                        bytes: b,
                        capped: cap,
                        is_clean_git: clean,
                        dirty_count: dirty,
                        untracked_count: untracked,
                        safe_to_auto_select: s,
                        updated_s: now_s,
                    },
                );
                (b, cap, clean, dirty, untracked, s)
            };
        let is_linked_wt = ac.clone_kind == "worktree";
        clones.push(CloneCandidate {
            project_row_id: ac.project_row_id.clone(),
            name: ac.name.clone(),
            display_path: ac.display_path.clone(),
            clone_kind: ac.clone_kind.clone(),
            bytes,
            capped,
            is_linked_worktree: is_linked_wt,
            is_clean_git,
            dirty_count,
            untracked_count,
            safe_to_auto_select: safe,
        });
    }
    clones.sort_by(|a, b| b.bytes.cmp(&a.bytes));

    // Check GitHub CLI status + sensitive files
    let origin_url = health
        .repo_health
        .as_ref()
        .and_then(|r| r.origin_url.clone().or_else(|| r.origin_url_norm.clone()))
        .or_else(|| summary.project.origin_url_norm.clone());
    let root_opt = if present { Some(root_path.clone()) } else { None };
    let orig_c = origin_url.clone();
    let tok_gh = cancel.clone();
    let gh_status = tokio::task::spawn_blocking(move || {
        check_gh_status(root_opt.as_deref(), orig_c, &tok_gh)
    })
    .await
    .unwrap_or(GhRepoStatus {
        gh_installed: false,
        gh_authenticated: false,
        gh_account: None,
        has_origin: origin_url.is_some(),
        origin_url,
        sensitive_files: Vec::new(),
    });

    let mut conversations = summary.top_conversations.clone();
    conversations.truncate(if deep_clean { 80 } else { 20 });

    // Build deterministic 2-tier Action Board (Safe 1-click vs Manual Review)
    let actions = build_baseline_actions(
        &summary,
        &caches,
        &clones,
        &health,
        &conversations,
        &gh_status,
        deep_clean,
    );

    // Persist fresh Stage-1 cache record so cold starts & left rail reflect latest sizes immediately!
    let proj_safe_actions: Vec<ActionItem> = actions
        .iter()
        .filter(|a| a.tier == "safe" && a.action_type != "clean_ephemeral_clone")
        .cloned()
        .collect();
    let cache_bytes: u64 = proj_safe_actions.iter().map(|a| a.bytes.unwrap_or(0)).sum();
    let cache_capped = proj_safe_actions.iter().any(|a| a.capped);
    let dirty_count = health
        .checkout_health
        .as_ref()
        .map(|c| c.dirty_tracked_count + c.untracked_count);
    let branch_count = health.repo_health.as_ref().map(|r| r.branches.len());
    save_project_warmup(
        db_path,
        &ProjectWarmupRecord {
            project_id: summary.project.id.clone(),
            project_name: summary.project.name.clone(),
            display_path: summary.project.display_path.clone(),
            cache_bytes,
            cache_capped,
            branch_count,
            dirty_count,
            safe_actions: proj_safe_actions,
            updated_s: now_unix_s(),
            fingerprint: project_mtime_fingerprint(&root_path, ALLOWLIST_CACHE_DIRS),
        },
    );

    Ok(ProjectWorkspaceDetail {
        summary,
        readme_excerpt,
        manifests,
        top_entries,
        health,
        caches,
        clones,
        conversations,
        gh_status,
        actions,
        deep_clean,
    })
}

fn build_baseline_actions(
    summary: &WorkspaceProjectSummary,
    caches: &[CacheCandidate],
    clones: &[CloneCandidate],
    health: &ProjectHealthBundle,
    conversations: &[ConversationSummary],
    gh_status: &GhRepoStatus,
    deep_clean: bool,
) -> Vec<ActionItem> {
    let mut items = Vec::new();
    let pid = Some(summary.project.id.clone());
    let pname = Some(summary.project.name.clone());

    // 1. Regenerable build / dependency caches (with 7-day active project protection per Q4)
    for c in caches {
        let default_checked = c.safe_to_auto_select && !c.active_protected;
        let reason = if !c.safe_to_auto_select {
            "目录内包含 Git 已跟踪文件，已自动降级为需人工确认".to_string()
        } else if c.active_protected {
            format!(
                "近 7 天活跃项目（{}{} 个文件），默认不勾选以保留增量缓存，可手动勾选清理",
                c.file_count,
                if c.capped { "+" } else { "" }
            )
        } else {
            format!(
                "可再生构建/依赖缓存（{}{} 个文件，闲置 {} 天），非 Git 跟踪，删后可重建",
                c.file_count,
                if c.capped { "+" } else { "" },
                c.stale_days
            )
        };
        items.push(ActionItem {
            id: format!("cache:{}", c.rel_path),
            tier: if c.safe_to_auto_select {
                "safe".to_string()
            } else {
                "review".to_string()
            },
            action_type: "clean_cache_dir".to_string(),
            title: format!("{}/", c.rel_path),
            reason,
            bytes: Some(c.bytes),
            capped: c.capped,
            risk_note: if c.tracked_by_git {
                Some("包含 Git tracked 文件".to_string())
            } else if c.active_protected {
                Some("近 7 天活跃".to_string())
            } else {
                None
            },
            target_path: Some(c.abs_path.clone()),
            branch_ref: None,
            branch_oid: None,
            conversation_ids: Vec::new(),
            source: "rule".to_string(),
            default_checked,
            active_protected: c.active_protected,
            project_id: pid.clone(),
            project_name: pname.clone(),
        });
    }

    // 2. Ephemeral Swarm / Worktree clones
    for (idx, cl) in clones.iter().enumerate() {
        let label = match cl.clone_kind.as_str() {
            "swarm_clone" => "Swarm 临时克隆",
            "worktree" => "临时 Worktree",
            "brain_scratch" => "Brain Scratch 副本",
            _ => "临时副本",
        };
        let short_parent = Path::new(&cl.display_path)
            .parent()
            .and_then(|p| p.file_name())
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| cl.name.clone());
        items.push(ActionItem {
            id: format!("clone:{idx}:{}", cl.project_row_id),
            tier: if cl.safe_to_auto_select {
                "safe".to_string()
            } else {
                "review".to_string()
            },
            action_type: "clean_ephemeral_clone".to_string(),
            title: format!("{label} ({short_parent})"),
            reason: if cl.safe_to_auto_select {
                "工作区干净（0 未提交改动），属多 Agent / 临时分支历史分身".to_string()
            } else {
                format!(
                    "存在 {} 处修改 / {} 个未跟踪文件，建议先让 AI 检查再决定",
                    cl.dirty_count, cl.untracked_count
                )
            },
            bytes: Some(cl.bytes),
            capped: cl.capped,
            risk_note: if !cl.safe_to_auto_select {
                Some(format!("{} dirty / {} untracked", cl.dirty_count, cl.untracked_count))
            } else {
                None
            },
            target_path: Some(cl.display_path.clone()),
            branch_ref: None,
            branch_oid: None,
            conversation_ids: Vec::new(),
            source: "rule".to_string(),
            default_checked: cl.safe_to_auto_select,
            active_protected: false,
            project_id: pid.clone(),
            project_name: pname.clone(),
        });
    }

    // 3. Git branches (merged -> safe; unmerged -> review)
    if let Some(repo_h) = &health.repo_health {
        for br in &repo_h.branches {
            if br.is_head || br.is_protected {
                continue;
            }
            add_branch_action(&mut items, br, pid.clone(), pname.clone());
        }
    }

    // 4. Deep Clean stale/covered conversation candidates (strictly manual review!)
    if deep_clean {
        let stale: Vec<&ConversationSummary> = conversations
            .iter()
            .filter(|c| !c.is_active_recent && c.stale_candidate)
            .collect();
        for c in stale {
            let reason = if c.archived {
                format!("已在原工具中归档（{} 天前）", c.stale_days)
            } else if c.step_count > 0 && c.step_count <= 3 {
                format!("极短/试探性对话（{} 步，{} 天前）", c.step_count, c.stale_days)
            } else {
                format!("距今 {} 天未再活跃，可结合 AI 总结确认功能是否已被覆盖", c.stale_days)
            };
            items.push(ActionItem {
                id: format!("conv:{}:{}", c.source, c.id),
                tier: "review".to_string(),
                action_type: "delete_conversations".to_string(),
                title: format!("[{}] {}", c.source, c.title),
                reason,
                bytes: None,
                capped: false,
                risk_note: if c.subagent_count > 0 {
                    Some(format!("含 {} 个子会话将一并清理", c.subagent_count))
                } else {
                    None
                },
                target_path: c.workspace_path.clone(),
                branch_ref: None,
                branch_oid: None,
                conversation_ids: vec![ConversationRef {
                    source: c.source.clone(),
                    id: c.id.clone(),
                    title: c.title.clone(),
                    workspace_path: c.workspace_path.clone(),
                }],
                source: "rule".to_string(),
                default_checked: false,
                active_protected: false,
                project_id: pid.clone(),
                project_name: pname.clone(),
            });
        }
    }

    // 5. GitHub Upload / Push candidate (review — non-destructive action!)
    if summary.project.location_state == Some(LocationState::Present) {
        let needs_push = !gh_status.has_origin
            || health
                .checkout_health
                .as_ref()
                .and_then(|c| c.ahead)
                .unwrap_or(0)
                > 0;
        if needs_push {
            let title = if gh_status.has_origin {
                "推送未同步提交到 GitHub".to_string()
            } else {
                "通过 gh 创建 GitHub 仓库并推送".to_string()
            };
            let reason = if !gh_status.gh_installed {
                "未检测到 gh CLI".to_string()
            } else if !gh_status.gh_authenticated {
                "检测到 gh CLI，但尚未登录（请运行 gh auth login）".to_string()
            } else if gh_status.has_origin {
                format!(
                    "已绑定远端 {}，存在未推送提交（也可直接在聊天里让 AI 上传）",
                    gh_status.origin_url.as_deref().unwrap_or("origin")
                )
            } else {
                format!(
                    "当前尚无远端仓库，已登录 GitHub ({})，可一键创建私仓/公仓上传",
                    gh_status.gh_account.as_deref().unwrap_or("gh")
                )
            };
            let risk = if !gh_status.sensitive_files.is_empty() {
                Some(format!(
                    "目录发现敏感文件名：{}（上传前请确认已 .gitignore）",
                    gh_status.sensitive_files.join(", ")
                ))
            } else {
                None
            };
            items.push(ActionItem {
                id: format!("github:{}", summary.project.id),
                tier: "review".to_string(),
                action_type: "push_github".to_string(),
                title,
                reason,
                bytes: None,
                capped: false,
                risk_note: risk,
                target_path: Some(summary.project.display_path.clone()),
                branch_ref: health
                    .checkout_health
                    .as_ref()
                    .and_then(|c| c.head_branch.clone()),
                branch_oid: None,
                conversation_ids: Vec::new(),
                source: "rule".to_string(),
                default_checked: false,
                active_protected: false,
                project_id: pid,
                project_name: pname,
            });
        }
    }

    // Sort: safe items first (largest bytes first), then review items
    let mut safe_items: Vec<ActionItem> = Vec::new();
    let mut review_items: Vec<ActionItem> = Vec::new();
    for it in items {
        if it.tier == "safe" {
            safe_items.push(it);
        } else {
            review_items.push(it);
        }
    }
    safe_items.sort_by(|a, b| b.bytes.unwrap_or(0).cmp(&a.bytes.unwrap_or(0)));
    safe_items.extend(review_items);
    safe_items
}

fn add_branch_action(
    items: &mut Vec<ActionItem>,
    br: &BranchDiagnostic,
    project_id: Option<String>,
    project_name: Option<String>,
) {
    let is_merged = br.reachable_from_base == TriState::Yes;
    let upstream_note = if br.upstream_missing == TriState::Yes {
        "远端分支已删除 (upstream gone)"
    } else if br.upstream.is_some() {
        "仍关联远端分支"
    } else {
        "无远端跟踪分支"
    };
    items.push(ActionItem {
        id: format!("branch:{}", br.refname),
        tier: if is_merged {
            "safe".to_string()
        } else {
            "review".to_string()
        },
        action_type: "delete_branch".to_string(),
        title: format!("分支 {}", br.short_name),
        reason: if is_merged {
            format!("已完整合入默认基线（{upstream_note}），可安全清理")
        } else {
            format!("尚未合入基线（{upstream_note}），可先问 AI 此分支用途")
        },
        bytes: None,
        capped: false,
        risk_note: if !is_merged {
            Some("未合入默认基线".to_string())
        } else {
            None
        },
        target_path: None,
        branch_ref: Some(br.refname.clone()),
        branch_oid: Some(br.tip_oid.clone()),
        conversation_ids: Vec::new(),
        source: "rule".to_string(),
        default_checked: is_merged,
        active_protected: false,
        project_id,
        project_name,
    });
}

/// Stage-1 fast background warmup for a single true Project (caches + Git branches/dirty; does NOT walk attached clones).
pub async fn warmup_project_stage1(
    db_path: &Path,
    scheduler: Option<&GitScheduler>,
    project: &WorkspaceProjectSummary,
    health: ProjectHealthBundle,
    cancel: &CancellationToken,
) -> Option<ProjectWarmupRecord> {
    if cancel.is_cancelled() {
        return None;
    }
    let root_path = PathBuf::from(&project.project.display_path);
    let present = project.project.location_state == Some(LocationState::Present)
        && probe_location(&root_path, false).is_dir;

    let raw_caches = if present {
        let rp = root_path.clone();
        let c_tok = cancel.clone();
        tokio::task::spawn_blocking(move || {
            let mut caches: Vec<(String, PathBuf, String, u64, usize, bool, i64)> = Vec::new();
            if let Ok(entries) = enumerate_dir(&rp) {
                for ent in entries {
                    if c_tok.is_cancelled() {
                        break;
                    }
                    let name = ent.name.to_string_lossy().into_owned();
                    if name == ".git"
                        || !ent.is_dir
                        || ent.is_cloud_placeholder
                        || ent.is_reparse_point
                    {
                        continue;
                    }
                    let child = rp.join(&ent.name);
                    let lower = name.to_ascii_lowercase();
                    if is_allowlisted_cache_dir(&rp, &lower) {
                        let (bytes, fcnt, capped, mtime_s) =
                            fast_dir_bytes_with_mtime(&child, &c_tok);
                        if bytes > 0 || fcnt > 0 {
                            caches.push((name.clone(), child, lower, bytes, fcnt, capped, mtime_s));
                        }
                        continue;
                    }
                    if !name.starts_with('.') {
                        if let Ok(sub_entries) = enumerate_dir(&child) {
                            for sub in sub_entries {
                                if c_tok.is_cancelled() {
                                    break;
                                }
                                if sub.is_dir
                                    && !sub.is_cloud_placeholder
                                    && !sub.is_reparse_point
                                {
                                    let sname = sub.name.to_string_lossy().into_owned();
                                    let slower = sname.to_ascii_lowercase();
                                    if is_allowlisted_cache_dir(&child, &slower) {
                                        let sub_path = child.join(&sub.name);
                                        let (bytes, fcnt, capped, mtime_s) =
                                            fast_dir_bytes_with_mtime(&sub_path, &c_tok);
                                        if bytes > 0 || fcnt > 0 {
                                            caches.push((
                                                format!("{name}/{sname}"),
                                                sub_path,
                                                slower,
                                                bytes,
                                                fcnt,
                                                capped,
                                                mtime_s,
                                            ));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            caches
        })
        .await
        .unwrap_or_default()
    } else {
        Vec::new()
    };

    if cancel.is_cancelled() {
        return None;
    }

    let whitelist = list_whitelist_entries(db_path);
    let now_s = now_unix_s();
    let project_latest_activity_s = health
        .repo_health
        .as_ref()
        .and_then(|r| r.latest_commit_s)
        .unwrap_or(0)
        .max(project.project.last_seen_s.unwrap_or(0));

    let mut safe_actions: Vec<ActionItem> = Vec::new();
    let pid = Some(project.project.id.clone());
    let pname = Some(project.project.name.clone());

    for (rel, abs, _kind, bytes, fcnt, capped, dir_mtime_s) in raw_caches {
        if cancel.is_cancelled() {
            return None;
        }
        let abs_str = abs.to_string_lossy().into_owned();
        if is_whitelisted_in_slice(&whitelist, &abs_str) {
            continue;
        }
        let tracked = if project.project.git_detected {
            is_dir_tracked_by_git(scheduler, &root_path, &rel, QuotaPriority::Background, cancel).await
        } else {
            false
        };
        if !tracked {
            let newest_s = dir_mtime_s.max(project_latest_activity_s);
            let stale_days = if newest_s > 0 {
                ((now_s - newest_s).max(0)) / 86_400
            } else {
                ACTIVE_PROJECT_GRACE_DAYS
            };
            let active_protected = stale_days < ACTIVE_PROJECT_GRACE_DAYS;
            let reason = if active_protected {
                format!(
                    "近 7 天活跃项目（{}{} 个文件），默认不勾选以保留增量缓存",
                    fcnt,
                    if capped { "+" } else { "" }
                )
            } else {
                format!(
                    "可再生构建/依赖缓存（{}{} 个文件，闲置 {} 天），非 Git 跟踪，删后可重建",
                    fcnt,
                    if capped { "+" } else { "" },
                    stale_days
                )
            };
            safe_actions.push(ActionItem {
                id: format!("cache:{rel}"),
                tier: "safe".to_string(),
                action_type: "clean_cache_dir".to_string(),
                title: format!("{rel}/"),
                reason,
                bytes: Some(bytes),
                capped,
                risk_note: if active_protected {
                    Some("近 7 天活跃".to_string())
                } else {
                    None
                },
                target_path: Some(abs_str),
                branch_ref: None,
                branch_oid: None,
                conversation_ids: Vec::new(),
                source: "rule".to_string(),
                default_checked: !active_protected,
                active_protected,
                project_id: pid.clone(),
                project_name: pname.clone(),
            });
        }
    }

    if let Some(repo_h) = &health.repo_health {
        for br in &repo_h.branches {
            if br.is_head || br.is_protected {
                continue;
            }
            if br.reachable_from_base == TriState::Yes {
                add_branch_action(&mut safe_actions, br, pid.clone(), pname.clone());
            }
        }
    }

    safe_actions.sort_by(|a, b| b.bytes.unwrap_or(0).cmp(&a.bytes.unwrap_or(0)));
    let cache_bytes: u64 = safe_actions.iter().map(|a| a.bytes.unwrap_or(0)).sum();
    let cache_capped = safe_actions.iter().any(|a| a.capped);
    let dirty_count = health
        .checkout_health
        .as_ref()
        .map(|c| c.dirty_tracked_count + c.untracked_count);
    let branch_count = health.repo_health.as_ref().map(|r| r.branches.len());
    let fingerprint = project_mtime_fingerprint(&root_path, ALLOWLIST_CACHE_DIRS);

    let rec = ProjectWarmupRecord {
        project_id: project.project.id.clone(),
        project_name: project.project.name.clone(),
        display_path: project.project.display_path.clone(),
        cache_bytes,
        cache_capped,
        branch_count,
        dirty_count,
        safe_actions,
        updated_s: now_unix_s(),
        fingerprint,
    };
    save_project_warmup(db_path, &rec);
    Some(rec)
}

/// Stage-2 low-priority background warmup for a single ephemeral clone (attached or orphan).
/// Verified clean clones (`dirty=0, untracked=0`) under swarm-work / worktrees auto-promote to `safe_to_auto_select = true` (Q5).
pub async fn warmup_clone_stage2(
    db_path: &Path,
    scheduler: Option<&GitScheduler>,
    clone: &AttachedCloneInfo,
    cancel: &CancellationToken,
) -> Option<CloneWarmupRecord> {
    if cancel.is_cancelled() {
        return None;
    }
    let cp = PathBuf::from(&clone.display_path);
    if probe_location(&cp, false).state != LocationState::Present {
        return None;
    }
    let cp_c = cp.clone();
    let tok_c = cancel.clone();
    let (bytes, _, capped) =
        tokio::task::spawn_blocking(move || fast_dir_bytes(&cp_c, &tok_c))
            .await
            .unwrap_or((0, 0, false));
    if cancel.is_cancelled() {
        return None;
    }
    let (is_clean_git, dirty_count, untracked_count) =
        quick_clone_clean_check(scheduler, &cp, QuotaPriority::Background, cancel).await;
    if cancel.is_cancelled() {
        return None;
    }
    let is_ephemeral_ok = matches!(
        classify_ephemeral_path(&clone.display_path),
        Some("swarm_clone" | "worktree" | "brain_scratch")
    );
    let safe_to_auto_select = is_ephemeral_ok && is_clean_git == Some(true);
    let rec = CloneWarmupRecord {
        path_key: norm_cache_path_key(&clone.display_path),
        display_path: clone.display_path.clone(),
        clone_kind: clone.clone_kind.clone(),
        bytes,
        capped,
        is_clean_git,
        dirty_count,
        untracked_count,
        safe_to_auto_select,
        updated_s: now_unix_s(),
    };
    save_clone_warmup(db_path, &rec);
    Some(rec)
}

/// Inspect cache dirs under a standalone/orphan directory or build summary map for diagnostics.
pub fn summarize_snapshot_counts(snap: &WorkspaceSnapshot) -> BTreeMap<String, usize> {
    let mut m = BTreeMap::new();
    m.insert("projects".to_string(), snap.projects.len());
    m.insert(
        "standalone_conversations".to_string(),
        snap.standalone_conversations.len(),
    );
    m.insert("orphan_clones".to_string(), snap.orphan_clones.len());
    m.insert("total_raw_rows".to_string(), snap.total_raw_rows);
    m
}
