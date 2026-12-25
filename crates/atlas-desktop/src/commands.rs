use crate::launcher::{OpenResult, OpenTarget, launch_verified_directory};
use crate::llm::{
    ChatMessage, ChatStreamEvent, LlmSettings, build_apps_advisor_prompt,
    build_global_overview_prompt, build_project_system_prompt,
    build_standalone_conversations_prompt, load_settings, run_agent_chat, save_settings,
};
use atlas_core::actions::{
    ActionExecOptions, ActionItemOutcome, DeleteProjectOptions, DeleteProjectResult,
    GhUploadResult,
};
use atlas_core::maintenance::analyze::{AnalyzeSnapshot, DriveInfo};
use atlas_core::maintenance::apps::{AppLeftoverItem, InstalledAppInfo};
use atlas_core::maintenance::deep_clean::{DeepCleanItem, DeepCleanOutcome, DeepCleanSnapshot};
use atlas_core::maintenance::optimize::{OptimizeOverview, OptimizeRunResult};
use atlas_core::maintenance::status::SystemStatusSnapshot;
use atlas_core::maintenance::whitelist::hardcoded_protected_zones_summary;
use atlas_core::model::{
    ProjectDetail, ProjectFilter, ProjectListResponse, ScanRoot, ScanScope, ScanSummary,
    TriagePatch,
};
use atlas_core::warmup_cache::WhitelistEntry;
use atlas_core::plan::executor::{ActionExecutionResult, ReconcileReport};
use atlas_core::plan::{ActionKind, ActionPlanSpec, PlanPolicy, PlanWithRun};
use atlas_core::platform::QuotaPriority;
use atlas_core::sniff::resolver::SourceOverrides;
use atlas_core::state::repo::{PlanRecord, TriageUpdateOutcome};
use atlas_core::storage::size::StorageEstimate;
use atlas_core::workspace::{ActionItem, ProjectWorkspaceDetail, WorkspaceSnapshot};
use atlas_core::{AtlasEngine, CancellationToken, ProjectHealthBundle};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tauri::ipc::Channel;
use tauri::{AppHandle, State};
use tauri_plugin_dialog::DialogExt;

/// Structured events streamed to the frontend over Tauri `Channel<AtlasEvent>`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AtlasEvent {
    DbRevisionChanged {
        db_revision: String,
    },
    ScanStarted,
    ScanFinished {
        summary: ScanSummary,
    },
    ScanFailed {
        error: String,
    },
    PlanExecStarted {
        plan_id: String,
    },
    PlanExecFinished {
        plan_id: String,
        result: ActionExecutionResult,
    },
    PlanExecFailed {
        plan_id: String,
        error: String,
    },
    ReconcileFinished {
        report: ReconcileReport,
    },
    WarmupProgress {
        active: bool,
        stage: String, // "projects" | "clones" | "done"
        completed: usize,
        total: usize,
    },
}

pub struct DesktopState {
    pub engine: AtlasEngine,
    pub channels: Arc<Mutex<Vec<Channel<AtlasEvent>>>>,
    pub active_scan_cancel: Arc<Mutex<Option<CancellationToken>>>,
    pub active_health_cancel: Arc<Mutex<Option<CancellationToken>>>,
    pub active_chat_cancel: Arc<Mutex<Option<CancellationToken>>>,
    pub active_warmup_cancel: Arc<Mutex<Option<CancellationToken>>>,
    pub active_deep_clean_cancel: Arc<Mutex<Option<CancellationToken>>>,
    pub active_analyze_cancel: Arc<Mutex<Option<CancellationToken>>>,
}

impl DesktopState {
    pub fn emit(&self, event: AtlasEvent) {
        let mut guard = self.channels.lock().unwrap();
        guard.retain(|ch| ch.send(event.clone()).is_ok());
    }
}

/// Immediately cancel any active background warmup so user-initiated cleanup/delete gets 100% disk I/O (Q8).
pub fn pause_background_warmup(state: &DesktopState) {
    if let Some(tok) = state.active_warmup_cancel.lock().unwrap().take() {
        tok.cancel();
        state.emit(AtlasEvent::WarmupProgress {
            active: false,
            stage: "paused".to_string(),
            completed: 0,
            total: 0,
        });
    }
}

/// Spawn two-stage background warmup (Q1/Q3/Q4/Q8):
/// - Stage 1 ("projects"): 23 main projects' cache sizes & Git branch/dirty status (2 concurrent workers)
/// - Stage 2 ("clones"): low-priority attached & orphan clones' size & git clean/dirty verification
/// Strictly local-only (ZERO LLM calls!). Yields immediately if cancelled by foreground delete/rescan.
pub fn spawn_background_warmup(state: Arc<DesktopState>, force_projects: bool) {
    let cancel = CancellationToken::new();
    {
        let mut guard = state.active_warmup_cancel.lock().unwrap();
        if let Some(prev) = guard.replace(cancel.clone()) {
            prev.cancel();
        }
    }

    tauri::async_runtime::spawn(async move {
        let eng = state.engine.clone();
        let snap = match tokio::task::spawn_blocking(move || {
            eng.workspace_snapshot(&CancellationToken::new())
        })
        .await
        {
            Ok(Ok(s)) => s,
            _ => {
                state.emit(AtlasEvent::WarmupProgress {
                    active: false,
                    stage: "done".to_string(),
                    completed: 0,
                    total: 0,
                });
                return;
            }
        };

        if cancel.is_cancelled() {
            return;
        }

        let now_s = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;

        // Stage 1: True top-level Projects (mtime-fingerprint incremental skip <1ms, 6 concurrent workers)
        let db_path_for_fp = state.engine.db_path().to_path_buf();
        let proj_targets: Vec<_> = snap
            .projects
            .iter()
            .filter(|p| {
                if force_projects {
                    return true;
                }
                !atlas_core::workspace::is_project_warmup_fresh(
                    &db_path_for_fp,
                    &p.project.id,
                    &p.project.display_path,
                    1800,
                )
            })
            .cloned()
            .collect();

        let p_total = proj_targets.len();
        if p_total > 0 {
            state.emit(AtlasEvent::WarmupProgress {
                active: true,
                stage: "projects".to_string(),
                completed: 0,
                total: p_total,
            });

            let sem = Arc::new(tokio::sync::Semaphore::new(6));
            let done_cnt = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let mut handles = Vec::with_capacity(p_total);

            for proj in proj_targets {
                let permit = match Arc::clone(&sem).acquire_owned().await {
                    Ok(p) => p,
                    Err(_) => break,
                };
                if cancel.is_cancelled() {
                    drop(permit);
                    break;
                }
                let st = Arc::clone(&state);
                let c = cancel.clone();
                let dc = Arc::clone(&done_cnt);
                handles.push(tauri::async_runtime::spawn(async move {
                    let _permit = permit;
                    if c.is_cancelled() {
                        return;
                    }
                    let _ = st.engine.warmup_project_stage1(&proj, c.clone()).await;
                    if !c.is_cancelled() {
                        let done = dc.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
                        st.emit(AtlasEvent::WarmupProgress {
                            active: true,
                            stage: "projects".to_string(),
                            completed: done,
                            total: p_total,
                        });
                    }
                }));
            }
            for h in handles {
                let _ = h.await;
            }
        }

        if cancel.is_cancelled() {
            return;
        }

        // Stage 2: Attached clones + orphan clones (low-priority slow pass; reuse fresh cache < 15m)
        let wcache = atlas_core::warmup_cache::load_warmup_cache(state.engine.db_path());
        let mut clone_targets = Vec::new();
        for p in &snap.projects {
            for cl in &p.attached_clones {
                let ck = atlas_core::warmup_cache::norm_cache_path_key(&cl.display_path);
                let fresh = wcache
                    .clones
                    .get(&ck)
                    .is_some_and(|r| now_s.saturating_sub(r.updated_s) < 900);
                if !fresh {
                    clone_targets.push(cl.clone());
                }
            }
        }
        for ocl in &snap.orphan_clones {
            let ck = atlas_core::warmup_cache::norm_cache_path_key(&ocl.display_path);
            let fresh = wcache
                .clones
                .get(&ck)
                .is_some_and(|r| now_s.saturating_sub(r.updated_s) < 900);
            if !fresh {
                clone_targets.push(ocl.clone());
            }
        }

        let c_total = clone_targets.len();
        if c_total > 0 {
            state.emit(AtlasEvent::WarmupProgress {
                active: true,
                stage: "clones".to_string(),
                completed: 0,
                total: c_total,
            });

            let sem = Arc::new(tokio::sync::Semaphore::new(4));
            let done_cnt = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let mut handles = Vec::with_capacity(c_total);

            for cl in clone_targets {
                let permit = match Arc::clone(&sem).acquire_owned().await {
                    Ok(p) => p,
                    Err(_) => break,
                };
                if cancel.is_cancelled() {
                    drop(permit);
                    break;
                }
                let st = Arc::clone(&state);
                let c = cancel.clone();
                let dc = Arc::clone(&done_cnt);
                handles.push(tauri::async_runtime::spawn(async move {
                    let _permit = permit;
                    if c.is_cancelled() {
                        return;
                    }
                    let _ = st.engine.warmup_clone_stage2(&cl, c.clone()).await;
                    if !c.is_cancelled() {
                        let done = dc.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
                        if done % 4 == 0 || done == c_total {
                            st.emit(AtlasEvent::WarmupProgress {
                                active: true,
                                stage: "clones".to_string(),
                                completed: done,
                                total: c_total,
                            });
                        }
                    }
                }));
            }
            for h in handles {
                let _ = h.await;
            }
        }

        if !cancel.is_cancelled() {
            state.emit(AtlasEvent::WarmupProgress {
                active: false,
                stage: "done".to_string(),
                completed: p_total + c_total,
                total: p_total + c_total,
            });
        }
    });
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppBootstrapInfo {
    pub db_path: String,
    pub db_revision: String,
    pub git_available: bool,
    pub git_version: Option<String>,
}

/// 1. Register a live Tauri `Channel<AtlasEvent>` for scan/exec progress & 500ms cross-process sync.
#[tauri::command]
pub fn subscribe_events(
    state: State<'_, Arc<DesktopState>>,
    on_event: Channel<AtlasEvent>,
) -> Result<AppBootstrapInfo, String> {
    let rev = state.engine.db_revision().map_err(|e| e.to_string())?;
    let sched = state.engine.git_scheduler();
    let git_available = sched.is_some();
    let git_version = sched.map(|s| s.runner().version().to_string());
    state.channels.lock().unwrap().push(on_event);
    Ok(AppBootstrapInfo {
        db_path: state.engine.db_path().to_string_lossy().into_owned(),
        db_revision: rev.to_string(),
        git_available,
        git_version,
    })
}

pub enum RunScanOutcome {
    Completed(ScanSummary),
    SkippedAlreadyRunning,
}

/// Shared scan runner used by both manual `start_scan` and silent startup auto-discover.
/// When `skip_if_running` is true, safely skips without error if another scan is already active.
pub async fn run_scan_internal(
    state: Arc<DesktopState>,
    scope: ScanScope,
    auto_discover: bool,
    force_warmup_after: bool,
    skip_if_running: bool,
) -> Result<RunScanOutcome, String> {
    let cancel = CancellationToken::new();
    {
        let mut guard = state.active_scan_cancel.lock().unwrap();
        if guard.is_some() {
            if skip_if_running {
                return Ok(RunScanOutcome::SkippedAlreadyRunning);
            }
            return Err("a scan is already running in this window".to_string());
        }
        *guard = Some(cancel.clone());
    }
    state.emit(AtlasEvent::ScanStarted);

    let overrides = SourceOverrides {
        auto_discover_disk: Some(auto_discover),
        ..Default::default()
    };
    let res = state.engine.scan(scope, overrides, cancel).await;

    {
        let mut guard = state.active_scan_cancel.lock().unwrap();
        *guard = None;
    }

    match res {
        Ok(summary) => {
            state.emit(AtlasEvent::ScanFinished {
                summary: summary.clone(),
            });
            spawn_background_warmup(Arc::clone(&state), force_warmup_after);
            Ok(RunScanOutcome::Completed(summary))
        }
        Err(err) => {
            let msg = err.to_string();
            state.emit(AtlasEvent::ScanFailed { error: msg.clone() });
            Err(msg)
        }
    }
}

/// 2. Start an asynchronous multi-source read-only scan; broadcasts start/completion on `Channel`.
#[tauri::command]
pub async fn start_scan(
    state: State<'_, Arc<DesktopState>>,
    scope: Option<ScanScope>,
) -> Result<ScanSummary, String> {
    let auto_discover = load_settings(state.engine.db_path()).auto_discover_projects;
    let effective_scope = scope.unwrap_or_else(ScanScope::all);
    match run_scan_internal(
        Arc::clone(&state),
        effective_scope,
        auto_discover,
        true,
        false,
    )
    .await?
    {
        RunScanOutcome::Completed(summary) => Ok(summary),
        RunScanOutcome::SkippedAlreadyRunning => {
            Err("a scan is already running in this window".to_string())
        }
    }
}

/// 3. Cancel any active scan cleanly via in-process token + DB `scans.cancel=1`.
#[tauri::command]
pub async fn cancel_scan(
    state: State<'_, Arc<DesktopState>>,
    scan_id: Option<String>,
) -> Result<bool, String> {
    let mut cancelled_local = false;
    if let Some(tok) = state.active_scan_cancel.lock().unwrap().as_ref() {
        tok.cancel();
        cancelled_local = true;
    }
    if let Some(sid) = scan_id {
        let _ = state.engine.cancel_scan(sid).await;
    }
    Ok(cancelled_local)
}

/// 4. Query SQLite project list (single source of truth).
#[tauri::command]
pub async fn list_projects(
    state: State<'_, Arc<DesktopState>>,
    filter: Option<ProjectFilter>,
) -> Result<ProjectListResponse, String> {
    let engine = state.engine.clone();
    let f = filter.unwrap_or_default();
    tokio::task::spawn_blocking(move || engine.list_projects(&f))
        .await
        .map_err(|e| format!("list_projects task panicked: {e}"))?
        .map_err(|e| e.to_string())
}

/// 5. Query full provenance, evidence, candidate edges, and unknowns for one project.
#[tauri::command]
pub async fn get_project_detail(
    state: State<'_, Arc<DesktopState>>,
    project_id: String,
) -> Result<ProjectDetail, String> {
    let engine = state.engine.clone();
    tokio::task::spawn_blocking(move || engine.get_project(&project_id))
        .await
        .map_err(|e| format!("get_project_detail task panicked: {e}"))?
        .map_err(|e| e.to_string())
}

/// 6. On-demand Foreground Git health + 3-state branches + optional recent commits & README.
///    Automatically cancels any prior in-flight foreground health request when selection changes!
#[tauri::command]
pub async fn inspect_project_health(
    state: State<'_, Arc<DesktopState>>,
    project_id: String,
    include_detail: Option<bool>,
) -> Result<ProjectHealthBundle, String> {
    let cancel = CancellationToken::new();
    {
        let mut guard = state.active_health_cancel.lock().unwrap();
        if let Some(prev) = guard.replace(cancel.clone()) {
            prev.cancel();
        }
    }
    state
        .engine
        .inspect_project_health(
            &project_id,
            include_detail.unwrap_or(true),
            QuotaPriority::Foreground,
            cancel,
        )
        .await
        .map_err(|e| e.to_string())
}

/// 7. Non-hydrating Win32 dual-size + `FileId128` hardlink-dedup storage estimation.
#[tauri::command]
pub async fn estimate_storage(
    state: State<'_, Arc<DesktopState>>,
    project_ids: Vec<String>,
) -> Result<StorageEstimate, String> {
    state
        .engine
        .estimate_projects_storage(&project_ids, CancellationToken::new())
        .await
        .map_err(|e| e.to_string())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum TriageOutcomeDto {
    Updated {
        db_revision: i64,
        user_revision: i64,
        triage: atlas_core::model::TriageState,
    },
    Conflict {
        current: atlas_core::model::TriageState,
    },
}

/// 8. CAS optimistic-lock Triage update (`bucket`, `note`, `add_tags`, `remove_tags`).
#[tauri::command]
pub async fn update_triage(
    state: State<'_, Arc<DesktopState>>,
    project_id: String,
    expected_user_revision: i64,
    patch: TriagePatch,
) -> Result<TriageOutcomeDto, String> {
    let outcome = state
        .engine
        .update_triage(project_id, expected_user_revision, patch)
        .await
        .map_err(|e| e.to_string())?;
    match outcome {
        TriageUpdateOutcome::Updated {
            triage,
            db_revision,
        } => {
            state.emit(AtlasEvent::DbRevisionChanged {
                db_revision: db_revision.to_string(),
            });
            Ok(TriageOutcomeDto::Updated {
                db_revision,
                user_revision: triage.user_revision,
                triage,
            })
        }
        TriageUpdateOutcome::Conflict { current } => Ok(TriageOutcomeDto::Conflict { current }),
    }
}

/// 9. Create & persist an immutable `ActionPlan` with 5 red lights, storage breakdown, and output gate.
#[tauri::command]
pub async fn create_plan(
    state: State<'_, Arc<DesktopState>>,
    kind: ActionKind,
    project_ids: Vec<String>,
    policy: Option<PlanPolicy>,
    output_dir: Option<String>,
) -> Result<ActionPlanSpec, String> {
    let out_buf = output_dir
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    state
        .engine
        .create_plan(
            kind,
            &project_ids,
            policy.unwrap_or_default(),
            out_buf.as_deref(),
            CancellationToken::new(),
        )
        .await
        .map_err(|e| e.to_string())
}

/// 10. Execute a persisted immutable `ActionPlan` (non-destructive, verified, zero overwrite).
#[tauri::command]
pub async fn execute_plan(
    state: State<'_, Arc<DesktopState>>,
    plan_id: String,
) -> Result<PlanWithRun, String> {
    state.emit(AtlasEvent::PlanExecStarted {
        plan_id: plan_id.clone(),
    });
    match state
        .engine
        .execute_plan(&plan_id, CancellationToken::new())
        .await
    {
        Ok(exec_res) => {
            state.emit(AtlasEvent::PlanExecFinished {
                plan_id: plan_id.clone(),
                result: exec_res,
            });
            let engine = state.engine.clone();
            let pid = plan_id.clone();
            tokio::task::spawn_blocking(move || engine.get_plan(&pid))
                .await
                .map_err(|e| format!("get_plan task panicked: {e}"))?
                .map_err(|e| e.to_string())
        }
        Err(err) => {
            let msg = err.to_string();
            state.emit(AtlasEvent::PlanExecFailed {
                plan_id,
                error: msg.clone(),
            });
            Err(msg)
        }
    }
}

/// 11. Load a persisted plan with its run & verified item receipts, or list recent plans.
#[tauri::command]
pub async fn get_plan(
    state: State<'_, Arc<DesktopState>>,
    plan_id: String,
) -> Result<PlanWithRun, String> {
    let engine = state.engine.clone();
    tokio::task::spawn_blocking(move || engine.get_plan(&plan_id))
        .await
        .map_err(|e| format!("get_plan task panicked: {e}"))?
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn list_plans(
    state: State<'_, Arc<DesktopState>>,
    project_id: Option<String>,
    limit: Option<usize>,
) -> Result<Vec<PlanRecord>, String> {
    let engine = state.engine.clone();
    tokio::task::spawn_blocking(move || engine.list_plans(project_id.as_deref(), limit.unwrap_or(20)))
        .await
        .map_err(|e| format!("list_plans task panicked: {e}"))?
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn reconcile_runs(
    state: State<'_, Arc<DesktopState>>,
) -> Result<ReconcileReport, String> {
    let report = state
        .engine
        .reconcile_pending_runs()
        .await
        .map_err(|e| e.to_string())?;
    state.emit(AtlasEvent::ReconcileFinished {
        report: report.clone(),
    });
    Ok(report)
}

#[tauri::command]
pub async fn list_scan_roots(state: State<'_, Arc<DesktopState>>) -> Result<Vec<ScanRoot>, String> {
    let engine = state.engine.clone();
    tokio::task::spawn_blocking(move || engine.list_scan_roots())
        .await
        .map_err(|e| format!("list_scan_roots task panicked: {e}"))?
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn list_auto_scan_roots(
    state: State<'_, Arc<DesktopState>>,
) -> Result<Vec<String>, String> {
    let engine = state.engine.clone();
    tokio::task::spawn_blocking(move || engine.list_auto_scan_roots())
        .await
        .map_err(|e| format!("list_auto_scan_roots task panicked: {e}"))
}

#[tauri::command]
pub async fn add_scan_root(
    state: State<'_, Arc<DesktopState>>,
    path: String,
    label: Option<String>,
    follow_symlinks: Option<bool>,
    max_depth: Option<i64>,
) -> Result<Vec<ScanRoot>, String> {
    let (_id, db_rev) = state
        .engine
        .add_scan_root(
            &path,
            label.unwrap_or_default(),
            follow_symlinks.unwrap_or(false),
            max_depth.unwrap_or(5).clamp(1, 12),
        )
        .await
        .map_err(|e| e.to_string())?;
    state.emit(AtlasEvent::DbRevisionChanged {
        db_revision: db_rev.to_string(),
    });
    let engine = state.engine.clone();
    tokio::task::spawn_blocking(move || engine.list_scan_roots())
        .await
        .map_err(|e| format!("list_scan_roots panicked: {e}"))?
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn remove_scan_root(
    state: State<'_, Arc<DesktopState>>,
    id: i64,
) -> Result<Vec<ScanRoot>, String> {
    let (_removed, db_rev) = state
        .engine
        .remove_scan_root(id)
        .await
        .map_err(|e| e.to_string())?;
    state.emit(AtlasEvent::DbRevisionChanged {
        db_revision: db_rev.to_string(),
    });
    let engine = state.engine.clone();
    tokio::task::spawn_blocking(move || engine.list_scan_roots())
        .await
        .map_err(|e| format!("list_scan_roots panicked: {e}"))?
        .map_err(|e| e.to_string())
}

/// Rust-only native OS directory picker (ZERO unrestricted WebView filesystem permission!).
#[tauri::command]
pub async fn pick_directory(
    app: AppHandle,
    title: Option<String>,
) -> Result<Option<String>, String> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    let mut builder = app.dialog().file();
    if let Some(t) = title {
        builder = builder.set_title(t);
    }
    builder.pick_folder(move |folder| {
        let picked = folder.and_then(|fp| fp.into_path().ok());
        let _ = tx.send(picked.map(|p| p.to_string_lossy().into_owned()));
    });
    rx.await
        .map_err(|_| "folder picker dialog closed unexpectedly".to_string())
}

/// Safe project-ID-bound launcher (looks up directory from SQLite; NEVER trusts arbitrary WebView paths!).
#[tauri::command]
pub async fn open_project_target(
    state: State<'_, Arc<DesktopState>>,
    project_id: String,
    target: OpenTarget,
) -> Result<OpenResult, String> {
    let engine = state.engine.clone();
    let detail = tokio::task::spawn_blocking(move || engine.get_project(&project_id))
        .await
        .map_err(|e| format!("project lookup panicked: {e}"))?
        .map_err(|e| e.to_string())?;
    let path_str = detail.project.display_path;
    tokio::task::spawn_blocking(move || launch_verified_directory(&path_str, target))
        .await
        .map_err(|e| format!("launcher task panicked: {e}"))?
}

/// Open a verified exported output folder directly from a persisted `plan_id`'s bound output dir!
#[tauri::command]
pub async fn open_plan_output_dir(
    state: State<'_, Arc<DesktopState>>,
    plan_id: String,
) -> Result<OpenResult, String> {
    let engine = state.engine.clone();
    let pwr = tokio::task::spawn_blocking(move || engine.get_plan(&plan_id))
        .await
        .map_err(|e| format!("plan lookup panicked: {e}"))?
        .map_err(|e| e.to_string())?;
    let out_path = pwr
        .plan
        .output
        .map(|o| o.output_dir)
        .ok_or_else(|| "plan has no bound output directory".to_string())?;
    tokio::task::spawn_blocking(move || launch_verified_directory(&out_path, OpenTarget::Explorer))
        .await
        .map_err(|e| format!("launcher task panicked: {e}"))?
}

// =========================================================================
// Atlas v0.2 Pinkbin-Style Project Tree, Safe Actions & Streaming LLM Agent
// =========================================================================

/// True Project Tree snapshot (genuine Projects + folded Clones + standalone Conversations).
#[tauri::command]
pub async fn get_workspace_snapshot(
    state: State<'_, Arc<DesktopState>>,
) -> Result<WorkspaceSnapshot, String> {
    let engine = state.engine.clone();
    tokio::task::spawn_blocking(move || engine.workspace_snapshot(&CancellationToken::new()))
        .await
        .map_err(|e| format!("workspace_snapshot panicked: {e}"))?
        .map_err(|e| e.to_string())
}

/// Deeply inspect one true Project (README, Git branches, verified caches, attached clones,
/// conversations, `gh` status, and deterministic 2-tier safe/review Studio cards).
#[tauri::command]
pub async fn inspect_project_workspace(
    state: State<'_, Arc<DesktopState>>,
    project_id: String,
    deep_clean: Option<bool>,
) -> Result<ProjectWorkspaceDetail, String> {
    let cancel = CancellationToken::new();
    {
        let mut guard = state.active_health_cancel.lock().unwrap();
        if let Some(prev) = guard.replace(cancel.clone()) {
            prev.cancel();
        }
    }
    state
        .engine
        .inspect_project_workspace(&project_id, deep_clean.unwrap_or(false), cancel)
        .await
        .map_err(|e| e.to_string())
}

/// Execute user-checked action items (caches, ephemeral clones, branches, deep-clean conversations, or `gh` upload).
/// Automatically yields any active background warmup so deletion gets exclusive disk I/O (Q8).
#[tauri::command]
pub async fn execute_action_items(
    state: State<'_, Arc<DesktopState>>,
    project_id: Option<String>,
    items: Vec<ActionItem>,
    options: Option<ActionExecOptions>,
) -> Result<Vec<ActionItemOutcome>, String> {
    pause_background_warmup(&state);
    let mut opts = options.unwrap_or_default();
    if !opts.permanent_delete {
        let saved = load_settings(state.engine.db_path());
        opts.permanent_delete = saved.permanent_delete;
    }
    let outcomes = state
        .engine
        .execute_action_items(project_id.as_deref(), &items, &opts, CancellationToken::new())
        .await;
    spawn_background_warmup(Arc::clone(&state), false);
    Ok(outcomes)
}

/// Direct human-confirmed project deletion (Recycle Bin by default or permanent delete if enabled).
/// NEVER callable autonomously by the LLM — always triggered by explicit user modal confirmation.
#[tauri::command]
pub async fn delete_project(
    state: State<'_, Arc<DesktopState>>,
    project_id: String,
    options: Option<DeleteProjectOptions>,
) -> Result<DeleteProjectResult, String> {
    pause_background_warmup(&state);
    let mut opts = options.unwrap_or_default();
    if !opts.permanent_delete {
        let saved = load_settings(state.engine.db_path());
        opts.permanent_delete = saved.permanent_delete;
    }
    let res = state
        .engine
        .delete_project(&project_id, &opts, CancellationToken::new())
        .await
        .map_err(|e| e.to_string())?;
    if res.removed_from_db {
        state.emit(AtlasEvent::DbRevisionChanged {
            db_revision: res.db_revision.to_string(),
        });
    }
    spawn_background_warmup(Arc::clone(&state), false);
    Ok(res)
}

#[tauri::command]
pub fn trigger_warmup(
    state: State<'_, Arc<DesktopState>>,
    force: Option<bool>,
) -> Result<(), String> {
    spawn_background_warmup(Arc::clone(&state), force.unwrap_or(true));
    Ok(())
}

/// Direct 1-click GitHub upload/push via `gh` CLI.
#[tauri::command]
pub async fn gh_upload_project(
    state: State<'_, Arc<DesktopState>>,
    project_id: String,
    visibility: Option<String>,
    repo_name: Option<String>,
    allow_sensitive: Option<bool>,
) -> Result<GhUploadResult, String> {
    let engine = state.engine.clone();
    let pid = project_id.clone();
    let detail = tokio::task::spawn_blocking(move || engine.get_project(&pid))
        .await
        .map_err(|e| format!("project lookup panicked: {e}"))?
        .map_err(|e| e.to_string())?;
    let dir = PathBuf::from(detail.project.display_path);
    state
        .engine
        .gh_upload_project(
            &dir,
            visibility.as_deref().unwrap_or("private"),
            repo_name.as_deref(),
            allow_sensitive.unwrap_or(false),
            CancellationToken::new(),
        )
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn get_llm_settings(state: State<'_, Arc<DesktopState>>) -> Result<LlmSettings, String> {
    Ok(load_settings(state.engine.db_path()))
}

#[tauri::command]
pub fn save_llm_settings(
    state: State<'_, Arc<DesktopState>>,
    settings: LlmSettings,
) -> Result<(), String> {
    save_settings(state.engine.db_path(), &settings)
}

#[tauri::command]
pub fn cancel_chat(state: State<'_, Arc<DesktopState>>) -> Result<bool, String> {
    if let Some(tok) = state.active_chat_cancel.lock().unwrap().take() {
        tok.cancel();
        return Ok(true);
    }
    Ok(false)
}

#[tauri::command]
pub fn get_cached_deep_clean(
    state: State<'_, Arc<DesktopState>>,
) -> Result<Option<DeepCleanSnapshot>, String> {
    Ok(state.engine.load_cached_deep_clean())
}

#[tauri::command]
pub async fn scan_deep_clean(
    state: State<'_, Arc<DesktopState>>,
) -> Result<DeepCleanSnapshot, String> {
    pause_background_warmup(&state);
    let cancel = CancellationToken::new();
    {
        let mut guard = state.active_deep_clean_cancel.lock().unwrap();
        if let Some(prev) = guard.replace(cancel.clone()) {
            prev.cancel();
        }
    }
    let eng = state.engine.clone();
    let c = cancel.clone();
    let res = tokio::task::spawn_blocking(move || eng.scan_deep_clean(&c))
        .await
        .map_err(|e| format!("deep clean scan panicked: {e}"))?;
    {
        let mut guard = state.active_deep_clean_cancel.lock().unwrap();
        *guard = None;
    }
    Ok(res)
}

#[tauri::command]
pub async fn execute_deep_clean_items(
    state: State<'_, Arc<DesktopState>>,
    items: Vec<DeepCleanItem>,
    permanent: Option<bool>,
) -> Result<Vec<DeepCleanOutcome>, String> {
    pause_background_warmup(&state);
    let eng = state.engine.clone();
    let perm = permanent.unwrap_or(false);
    let outcomes = tokio::task::spawn_blocking(move || {
        eng.execute_deep_clean_items(&items, perm, &CancellationToken::new())
    })
    .await
    .map_err(|e| format!("deep clean exec panicked: {e}"))?;
    Ok(outcomes)
}

#[tauri::command]
pub fn list_whitelist(state: State<'_, Arc<DesktopState>>) -> Result<Vec<WhitelistEntry>, String> {
    Ok(state.engine.list_whitelist())
}

#[tauri::command]
pub fn add_whitelist_entry(
    state: State<'_, Arc<DesktopState>>,
    display_path: String,
    label: Option<String>,
) -> Result<WhitelistEntry, String> {
    Ok(state
        .engine
        .add_whitelist(&display_path, label.as_deref().unwrap_or("")))
}

#[tauri::command]
pub fn remove_whitelist_entry(
    state: State<'_, Arc<DesktopState>>,
    path_key: String,
) -> Result<Vec<WhitelistEntry>, String> {
    state.engine.remove_whitelist(&path_key);
    Ok(state.engine.list_whitelist())
}

#[tauri::command]
pub fn get_protected_zones() -> Vec<String> {
    hardcoded_protected_zones_summary()
}

#[tauri::command]
pub async fn open_raw_path(path: String) -> Result<OpenResult, String> {
    let p = PathBuf::from(&path);
    let target_dir = if p.is_file() {
        p.parent().map(PathBuf::from).unwrap_or(p)
    } else {
        p
    };
    tokio::task::spawn_blocking(move || {
        launch_verified_directory(&target_dir.to_string_lossy(), OpenTarget::Explorer)
    })
    .await
    .map_err(|e| format!("open path panicked: {e}"))?
}

// =========================================================================
// P2: Analyze (Disk Space Explorer) & Status (Live Telemetry + Port Manager)
// =========================================================================

#[tauri::command]
pub fn list_local_drives() -> Vec<DriveInfo> {
    atlas_core::maintenance::analyze::list_local_drives()
}

#[tauri::command]
pub fn get_cached_analyze(
    state: State<'_, Arc<DesktopState>>,
    root_path: String,
) -> Option<AnalyzeSnapshot> {
    atlas_core::maintenance::analyze::load_cached_analyze(state.engine.db_path(), &root_path)
}

#[tauri::command]
pub async fn analyze_directory(
    state: State<'_, Arc<DesktopState>>,
    root_path: String,
) -> Result<AnalyzeSnapshot, String> {
    pause_background_warmup(&state);
    let cancel = CancellationToken::new();
    {
        let mut guard = state.active_analyze_cancel.lock().unwrap();
        if let Some(prev) = guard.replace(cancel.clone()) {
            prev.cancel();
        }
    }
    let db_p = state.engine.db_path().to_path_buf();
    let c = cancel.clone();
    let res = tokio::task::spawn_blocking(move || {
        atlas_core::maintenance::analyze::analyze_directory(&db_p, &root_path, &c)
    })
    .await
    .map_err(|e| format!("analyze panicked: {e}"))?
    .map_err(|e| e.to_string());
    {
        let mut guard = state.active_analyze_cancel.lock().unwrap();
        *guard = None;
    }
    res
}

#[tauri::command]
pub async fn analyze_drive_mft_turbo(
    state: State<'_, Arc<DesktopState>>,
    drive_letter: String,
    target_path: Option<String>,
) -> Result<AnalyzeSnapshot, String> {
    pause_background_warmup(&state);
    let ch = drive_letter
        .chars()
        .find(|c| c.is_ascii_alphabetic())
        .ok_or_else(|| "无效盘符".to_string())?;
    let db_p = state.engine.db_path().to_path_buf();
    tokio::task::spawn_blocking(move || {
        atlas_core::maintenance::analyze::run_elevated_mft_scan(&db_p, ch, target_path.as_deref())
    })
    .await
    .map_err(|e| format!("mft scan panicked: {e}"))?
    .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn delete_analyze_target(
    state: State<'_, Arc<DesktopState>>,
    path: String,
    permanent: Option<bool>,
) -> Result<String, String> {
    pause_background_warmup(&state);
    let db_p = state.engine.db_path().to_path_buf();
    let perm = permanent.unwrap_or(false);
    tokio::task::spawn_blocking(move || {
        atlas_core::maintenance::analyze::delete_analyze_target(&db_p, &path, perm)
    })
    .await
    .map_err(|e| format!("delete analyze target panicked: {e}"))?
    .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn sample_system_status() -> Result<SystemStatusSnapshot, String> {
    tokio::task::spawn_blocking(atlas_core::maintenance::status::sample_system_status)
        .await
        .map_err(|e| format!("status sample panicked: {e}"))
}

#[tauri::command]
pub async fn kill_process_safe(pid: u32) -> Result<String, String> {
    tokio::task::spawn_blocking(move || atlas_core::maintenance::status::kill_process_safe(pid))
        .await
        .map_err(|e| format!("kill process panicked: {e}"))?
        .map_err(|e| e.to_string())
}

// =========================================================================
// P3: Apps (Smart Uninstaller + Leftovers) & Optimize (Safe Maintenance + Startup)
// =========================================================================

#[tauri::command]
pub async fn list_installed_apps() -> Result<Vec<InstalledAppInfo>, String> {
    tokio::task::spawn_blocking(atlas_core::maintenance::apps::list_installed_apps)
        .await
        .map_err(|e| format!("list apps panicked: {e}"))
}

#[tauri::command]
pub async fn launch_official_uninstaller(app: InstalledAppInfo) -> Result<String, String> {
    tokio::task::spawn_blocking(move || {
        atlas_core::maintenance::apps::launch_official_uninstaller(&app)
    })
    .await
    .map_err(|e| format!("uninstaller panicked: {e}"))?
    .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn scan_app_leftovers(app: InstalledAppInfo) -> Result<Vec<AppLeftoverItem>, String> {
    tokio::task::spawn_blocking(move || {
        atlas_core::maintenance::apps::scan_app_leftovers(&app, &CancellationToken::new())
    })
    .await
    .map_err(|e| format!("leftover scan panicked: {e}"))
}

#[tauri::command]
pub async fn clean_app_leftovers(
    state: State<'_, Arc<DesktopState>>,
    paths: Vec<String>,
    permanent: Option<bool>,
) -> Result<Vec<(String, bool, String)>, String> {
    pause_background_warmup(&state);
    let db_p = state.engine.db_path().to_path_buf();
    let perm = permanent.unwrap_or(false);
    tokio::task::spawn_blocking(move || {
        atlas_core::maintenance::apps::clean_app_leftovers(&db_p, &paths, perm)
    })
    .await
    .map_err(|e| format!("clean leftovers panicked: {e}"))
}

#[tauri::command]
pub async fn get_optimize_overview() -> Result<OptimizeOverview, String> {
    tokio::task::spawn_blocking(atlas_core::maintenance::optimize::get_optimize_overview)
        .await
        .map_err(|e| format!("optimize overview panicked: {e}"))
}

#[tauri::command]
pub async fn run_optimize_task(task_id: String) -> Result<OptimizeRunResult, String> {
    tokio::task::spawn_blocking(move || {
        atlas_core::maintenance::optimize::run_optimize_task(&task_id, &CancellationToken::new())
    })
    .await
    .map_err(|e| format!("optimize task panicked: {e}"))
}

#[tauri::command]
pub async fn set_startup_item_enabled(
    scope: String,
    name: String,
    enabled: bool,
) -> Result<(), String> {
    tokio::task::spawn_blocking(move || {
        atlas_core::maintenance::optimize::set_startup_item_enabled(&scope, &name, enabled)
    })
    .await
    .map_err(|e| format!("set startup panicked: {e}"))?
    .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn get_default_user_home() -> String {
    std::env::var("USERPROFILE").unwrap_or_else(|_| "C:\\".to_string())
}

/// Stream a live LLM chat turn anchored on the selected project, standalone conversations,
/// global cleanup, or any Mole-parity maintenance module ("问 AI 这项能不能删/关").
#[tauri::command]
pub async fn chat_agent_turn(
    state: State<'_, Arc<DesktopState>>,
    project_id: Option<String>,
    standalone_mode: Option<bool>,
    global_mode: Option<bool>,
    maintenance_context: Option<String>,
    apps_context: Option<Vec<InstalledAppInfo>>,
    deep_clean: Option<bool>,
    messages: Vec<ChatMessage>,
    on_event: Channel<ChatStreamEvent>,
) -> Result<(), String> {
    let cancel = CancellationToken::new();
    {
        let mut guard = state.active_chat_cancel.lock().unwrap();
        if let Some(prev) = guard.replace(cancel.clone()) {
            prev.cancel();
        }
    }

    let settings = load_settings(state.engine.db_path());
    let deep = deep_clean.unwrap_or(false);
    let apps_list = apps_context.filter(|v| !v.is_empty());

    let (system_prompt, detail_opt) = if let Some(ref apps) = apps_list {
        (build_apps_advisor_prompt(apps), None)
    } else if let Some(maint_ctx) = maintenance_context {
        let prompt = format!(
            "你是 RepoAstra 本机系统与开发环境清理顾问（Windows 专家）。\n\
            用户正在审查本机磁盘缓存、AI 工具残留、残余安装包、大目录、开机自启项或已安装应用。\n\
            请基于下列上下文用简洁、直白的中文给出专业判断：\n\
            1. 这个目录/文件/程序具体是什么用途？\n\
            2. 删掉或禁用后会有什么实际影响（能不能自动重建、会不会丢数据或破坏配置）？\n\
            3. 明确结论：**建议清理 / 建议保留 / 加入白名单**。\n\
            不要废话，直接给重点。\n\n\
            当前上下文：\n{maint_ctx}"
        );
        (prompt, None)
    } else if global_mode.unwrap_or(false) {
        let eng = state.engine.clone();
        let snap = tokio::task::spawn_blocking(move || eng.workspace_snapshot(&CancellationToken::new()))
            .await
            .map_err(|e| format!("workspace snapshot panicked: {e}"))?
            .map_err(|e| e.to_string())?;
        (build_global_overview_prompt(&snap), None)
    } else if standalone_mode.unwrap_or(false) || project_id.is_none() {
        let eng = state.engine.clone();
        let snap = tokio::task::spawn_blocking(move || eng.workspace_snapshot(&CancellationToken::new()))
            .await
            .map_err(|e| format!("workspace snapshot panicked: {e}"))?
            .map_err(|e| e.to_string())?;
        (build_standalone_conversations_prompt(&snap.standalone_conversations), None)
    } else {
        let pid = project_id.unwrap();
        let detail = state
            .engine
            .inspect_project_workspace(&pid, deep, cancel.clone())
            .await
            .map_err(|e| e.to_string())?;
        let prompt = build_project_system_prompt(&detail, deep);
        (prompt, Some(detail))
    };

    run_agent_chat(
        settings,
        system_prompt,
        messages,
        detail_opt.as_ref(),
        apps_list.as_deref(),
        deep,
        on_event,
        cancel,
    )
    .await;

    let mut guard = state.active_chat_cancel.lock().unwrap();
    *guard = None;
    Ok(())
}
