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
use atlas_core::maintenance::ai_storage;
use atlas_core::maintenance::analyze::{AnalyzeSnapshot, DriveInfo};
use atlas_core::maintenance::apps::{AppLeftoverItem, InstalledAppInfo};
use atlas_core::maintenance::deep_clean::{DeepCleanItem, DeepCleanOutcome, DeepCleanSnapshot};
use atlas_core::maintenance::optimize::{OptimizeOverview, OptimizeRunResult};
use atlas_core::maintenance::receipt::{
    self, ReceiptCategoryInput, ReceiptInput, RedactedMetricItem,
};
use atlas_core::maintenance::status::SystemStatusSnapshot;
use atlas_core::maintenance::whitelist::hardcoded_protected_zones_summary;
use atlas_core::maintenance::zombies::{
    self, FingerprintTier, ParentLinkState, ZombieKillOutcome, ZombieKillTarget, ZombieProcessItem,
    ZombieScanSnapshot, ZombieTier,
};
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
use serde::{Deserialize, Deserializer, Serialize};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Instant, UNIX_EPOCH};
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
    // Security invariant: NEVER promote `permanent_delete` from persisted settings;
    // strictly honor only the explicit single-operation confirmation flag!
    let opts = options.unwrap_or_default();
    let outcomes = state
        .engine
        .execute_action_items(project_id.as_deref(), &items, &opts, CancellationToken::new())
        .await;
    spawn_background_warmup(Arc::clone(&state), false);
    Ok(outcomes)
}

/// Direct human-confirmed project deletion (Recycle Bin by default or permanent delete if explicitly checked once).
/// NEVER callable autonomously by the LLM — always triggered by explicit user modal confirmation.
#[tauri::command]
pub async fn delete_project(
    state: State<'_, Arc<DesktopState>>,
    project_id: String,
    options: Option<DeleteProjectOptions>,
) -> Result<DeleteProjectResult, String> {
    pause_background_warmup(&state);
    // Security invariant: NEVER promote `permanent_delete` from persisted settings;
    // strictly honor only the explicit single-operation modal checkbox!
    let opts = options.unwrap_or_default();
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
    let mut settings = load_settings(state.engine.db_path());
    settings.permanent_delete = false;
    // Never echo decrypted plaintext API key back into UI form draft; UI tracks
    // `has_stored_api_key` + explicit `"keep" | "replace" | "clear"` save intent (P1-DPAPI).
    settings.api_key.clear();
    settings.api_key_action = None;
    Ok(settings)
}

#[tauri::command]
pub fn save_llm_settings(
    state: State<'_, Arc<DesktopState>>,
    mut settings: LlmSettings,
) -> Result<(), String> {
    settings.permanent_delete = false;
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
    atlas_core::maintenance::whitelist::try_list_whitelist(state.engine.db_path())
        .map_err(|e| format!("读取白名单失败：{e}"))
}

#[tauri::command]
pub fn add_whitelist_entry(
    state: State<'_, Arc<DesktopState>>,
    display_path: String,
    label: Option<String>,
) -> Result<WhitelistEntry, String> {
    atlas_core::maintenance::whitelist::try_add_whitelist(
        state.engine.db_path(),
        &display_path,
        label.as_deref().unwrap_or(""),
    )
    .map_err(|e| format!("保存白名单失败：{e}"))
}

#[tauri::command]
pub fn remove_whitelist_entry(
    state: State<'_, Arc<DesktopState>>,
    path_key: String,
) -> Result<Vec<WhitelistEntry>, String> {
    atlas_core::maintenance::whitelist::try_remove_whitelist(state.engine.db_path(), &path_key)
        .map_err(|e| format!("移除白名单失败：{e}"))?;
    atlas_core::maintenance::whitelist::try_list_whitelist(state.engine.db_path())
        .map_err(|e| format!("刷新白名单失败：{e}"))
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
pub async fn kill_process_safe(
    pid: u32,
    expected_creation_ft: String,
) -> Result<String, String> {
    let ft = expected_creation_ft
        .trim()
        .parse::<u64>()
        .map_err(|_| "安全拒绝（防 PID 复用）：缺少有效的进程创建时间（creation_ft）。".to_string())?;
    tokio::task::spawn_blocking(move || atlas_core::maintenance::status::kill_process_safe(pid, ft))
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
pub async fn launch_official_uninstaller(mut app: InstalledAppInfo) -> Result<String, String> {
    tokio::task::spawn_blocking(move || {
        // IPC-layer defense-in-depth: NEVER trust frontend-supplied `uninstall_string`!
        // Re-query the Windows Registry strictly by `app.id` and overwrite before launching.
        let (verified_uninstall, verified_quiet) =
            atlas_core::maintenance::apps::resolve_verified_uninstall_command(&app.id)
                .ok_or_else(|| {
                    format!(
                        "安全拦截：无法在 Windows 注册表中核验「{}」(id={}) 的官方卸载命令，已拒绝执行",
                        app.name, app.id
                    )
                })?;
        app.uninstall_string = verified_uninstall;
        app.quiet_uninstall_string = verified_quiet;
        atlas_core::maintenance::apps::launch_official_uninstaller(&app)
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("uninstaller panicked: {e}"))?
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
pub async fn run_optimize_task(
    state: State<'_, Arc<DesktopState>>,
    task_id: String,
) -> Result<OptimizeRunResult, String> {
    let db_p = state.engine.db_path().to_path_buf();
    tokio::task::spawn_blocking(move || {
        atlas_core::maintenance::optimize::run_optimize_task_guarded(
            Some(&db_p),
            &task_id,
            &CancellationToken::new(),
        )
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
    locale: Option<String>,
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
    let is_en = locale
        .as_deref()
        .is_some_and(|l| l.trim().to_ascii_lowercase().starts_with("en"));

    let (mut system_prompt, detail_opt) = if let Some(ref apps) = apps_list {
        (build_apps_advisor_prompt(apps), None)
    } else if let Some(maint_ctx) = maintenance_context {
        let prompt = if is_en {
            format!(
                "You are RepoAstra's local Windows system and developer-environment cleanup advisor.\n\
                The user is reviewing local disk caches, AI tool artifacts, leftover installers, large folders, startup items, or installed apps.\n\
                Respond in concise, direct English:\n\
                1. What is this directory/file/program used for?\n\
                2. What is the real impact of deleting or disabling it (auto-rebuildable vs data/config risk)?\n\
                3. Clear recommendation: **Safe to clean / Keep / Add to whitelist**.\n\n\
                Current context:\n{maint_ctx}"
            )
        } else {
            format!(
                "你是 RepoAstra 本机系统与开发环境清理顾问（Windows 专家）。\n\
                用户正在审查本机磁盘缓存、AI 工具残留、残余安装包、大目录、开机自启项或已安装应用。\n\
                请基于下列上下文用简洁、直白的中文给出专业判断：\n\
                1. 这个目录/文件/程序具体是什么用途？\n\
                2. 删掉或禁用后会有什么实际影响（能不能自动重建、会不会丢数据或破坏配置）？\n\
                3. 明确结论：**建议清理 / 建议保留 / 加入白名单**。\n\
                不要废话，直接给重点。\n\n\
                当前上下文：\n{maint_ctx}"
            )
        };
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

    if is_en {
        system_prompt.push_str("\n\nIMPORTANT LANGUAGE REQUIREMENT: Respond strictly in concise, natural English (including all explanations and JSON `reason` fields).");
    }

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

// =========================================================================
// v0.2.0: Zombie MCP Hunter, AI Storage Clinic, Safe VSCDB & Redacted Receipt
// =========================================================================

fn deserialize_u64_from_string_or_number<'de, D>(deserializer: D) -> Result<u64, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum StringOrU64 {
        U64(u64),
        String(String),
    }

    match StringOrU64::deserialize(deserializer)? {
        StringOrU64::U64(v) => Ok(v),
        StringOrU64::String(s) => s
            .trim()
            .parse::<u64>()
            .map_err(serde::de::Error::custom),
    }
}

fn default_true() -> bool {
    true
}

/// Wire DTO for `ZombieProcessItem` that serializes 64-bit Windows FILETIME `creation_ft`
/// as an exact decimal string so WebView2 JavaScript (53-bit IEEE-754 `Number`) never truncates
/// the low bits before echoing `expected_creation_ft` back into `kill_zombie_processes`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ZombieProcessItemDto {
    pub pid: u32,
    pub ppid: u32,
    pub creation_ft: String,
    pub exe_name: String,
    pub exe_path: String,
    pub cmdline_redacted: String,
    pub tier: ZombieTier,
    pub fingerprint_tier: FingerprintTier,
    pub parent_state: ParentLinkState,
    pub ancestor_chain: Vec<String>,
    pub has_live_host_ancestor: bool,
    pub is_reload_duplicate: bool,
    pub host_client: Option<String>,
    pub mcp_server_name: Option<String>,
    pub matched_project_path: Option<String>,
    pub rss_bytes: u64,
    pub private_bytes: u64,
    pub tree_rss_bytes: u64,
    pub handle_count: u32,
    pub uptime_seconds: u64,
    pub dual_sampled: bool,
    pub delta_io_ops: u64,
    pub delta_io_bytes: u64,
    pub delta_cpu_pct: f32,
    pub has_visible_window: bool,
    pub has_established_tcp: bool,
    pub established_tcp_count: u32,
    pub listening_ports: Vec<u16>,
    pub descendant_pids: Vec<u32>,
    pub descendant_names: Vec<String>,
    pub default_selected: bool,
    pub killable: bool,
    pub evidence_tags: Vec<String>,
    pub reason_code: String,
    pub reason_en: String,
    pub reason_zh: String,
}

impl From<ZombieProcessItem> for ZombieProcessItemDto {
    fn from(it: ZombieProcessItem) -> Self {
        Self {
            pid: it.pid,
            ppid: it.ppid,
            creation_ft: it.creation_ft.to_string(),
            exe_name: it.exe_name,
            exe_path: it.exe_path,
            cmdline_redacted: it.cmdline_redacted,
            tier: it.tier,
            fingerprint_tier: it.fingerprint_tier,
            parent_state: it.parent_state,
            ancestor_chain: it.ancestor_chain,
            has_live_host_ancestor: it.has_live_host_ancestor,
            is_reload_duplicate: it.is_reload_duplicate,
            host_client: it.host_client,
            mcp_server_name: it.mcp_server_name,
            matched_project_path: it.matched_project_path,
            rss_bytes: it.rss_bytes,
            private_bytes: it.private_bytes,
            tree_rss_bytes: it.tree_rss_bytes,
            handle_count: it.handle_count,
            uptime_seconds: it.uptime_seconds,
            dual_sampled: it.dual_sampled,
            delta_io_ops: it.delta_io_ops,
            delta_io_bytes: it.delta_io_bytes,
            delta_cpu_pct: it.delta_cpu_pct,
            has_visible_window: it.has_visible_window,
            has_established_tcp: it.has_established_tcp,
            established_tcp_count: it.established_tcp_count,
            listening_ports: it.listening_ports,
            descendant_pids: it.descendant_pids,
            descendant_names: it.descendant_names,
            default_selected: it.default_selected,
            killable: it.killable,
            evidence_tags: it.evidence_tags,
            reason_code: it.reason_code,
            reason_en: it.reason_en,
            reason_zh: it.reason_zh,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ZombieScanSnapshotDto {
    pub scanned_at_s: i64,
    pub scan_duration_ms: u64,
    pub total_processes_scanned: usize,
    pub immune_processes_skipped: usize,
    pub mcp_configs_loaded: usize,
    pub confirmed_count: usize,
    pub review_count: usize,
    pub observe_count: usize,
    pub confirmed_reclaimable_rss_bytes: u64,
    pub review_reclaimable_rss_bytes: u64,
    pub reclaimable_ports: Vec<u16>,
    pub items: Vec<ZombieProcessItemDto>,
}

impl From<ZombieScanSnapshot> for ZombieScanSnapshotDto {
    fn from(s: ZombieScanSnapshot) -> Self {
        Self {
            scanned_at_s: s.scanned_at_s,
            scan_duration_ms: s.scan_duration_ms,
            total_processes_scanned: s.total_processes_scanned,
            immune_processes_skipped: s.immune_processes_skipped,
            mcp_configs_loaded: s.mcp_configs_loaded,
            confirmed_count: s.confirmed_count,
            review_count: s.review_count,
            observe_count: s.observe_count,
            confirmed_reclaimable_rss_bytes: s.confirmed_reclaimable_rss_bytes,
            review_reclaimable_rss_bytes: s.review_reclaimable_rss_bytes,
            reclaimable_ports: s.reclaimable_ports,
            items: s.items.into_iter().map(ZombieProcessItemDto::from).collect(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct ZombieKillTargetDto {
    pub pid: u32,
    #[serde(
        alias = "expectedCreationFt",
        alias = "expected_creation_time",
        alias = "creation_ft",
        deserialize_with = "deserialize_u64_from_string_or_number"
    )]
    pub expected_creation_ft: u64,
    #[serde(default, alias = "expectedExeName", alias = "exe_name")]
    pub expected_exe_name: Option<String>,
    #[serde(default = "default_true", alias = "killTree")]
    pub kill_tree: bool,
    #[serde(default, alias = "expectedDescendantPids")]
    pub expected_descendant_pids: Option<Vec<u32>>,
}

impl From<ZombieKillTargetDto> for ZombieKillTarget {
    fn from(t: ZombieKillTargetDto) -> Self {
        Self {
            pid: t.pid,
            expected_creation_ft: t.expected_creation_ft,
            expected_exe_name: t.expected_exe_name,
            kill_tree: t.kill_tree,
            expected_descendant_pids: t.expected_descendant_pids,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ZombieKillOutcomeDto {
    pub pid: u32,
    pub expected_creation_ft: String,
    pub exe_name: String,
    pub killed: bool,
    pub terminated_pids: Vec<u32>,
    pub skipped_pids: Vec<u32>,
    pub reclaimed_rss_bytes: u64,
    pub reason_code: String,
    pub reason_en: String,
    pub reason_zh: String,
}

impl From<ZombieKillOutcome> for ZombieKillOutcomeDto {
    fn from(o: ZombieKillOutcome) -> Self {
        Self {
            pid: o.pid,
            expected_creation_ft: o.expected_creation_ft.to_string(),
            exe_name: o.exe_name,
            killed: o.killed,
            terminated_pids: o.terminated_pids,
            skipped_pids: o.skipped_pids,
            reclaimed_rss_bytes: o.reclaimed_rss_bytes,
            reason_code: o.reason_code,
            reason_en: o.reason_en,
            reason_zh: o.reason_zh,
        }
    }
}

/// Zero-UAC 5-signal scan for orphaned MCP servers & agent subprocesses,
/// enriched with all known project paths from SQLite. Strictly read-only!
#[tauri::command]
pub async fn scan_zombie_processes(
    state: State<'_, Arc<DesktopState>>,
) -> Result<ZombieScanSnapshotDto, String> {
    let engine = state.engine.clone();
    tokio::task::spawn_blocking(move || {
        let known_project_paths: Vec<PathBuf> = engine
            .list_projects(&ProjectFilter::default())
            .map(|resp| {
                resp.rows
                    .into_iter()
                    .filter(|r| !r.display_path.trim().is_empty())
                    .map(|r| PathBuf::from(r.display_path))
                    .collect()
            })
            .unwrap_or_default();
        let snap = zombies::scan_zombie_processes(&known_project_paths);
        ZombieScanSnapshotDto::from(snap)
    })
    .await
    .map_err(|e| format!("scan_zombie_processes panicked: {e}"))
}

/// Terminate explicitly user-confirmed zombie targets via `process_guard` TOCTOU triple-verification.
#[tauri::command]
pub async fn kill_zombie_processes(
    targets: Vec<ZombieKillTargetDto>,
) -> Result<Vec<ZombieKillOutcomeDto>, String> {
    let core_targets: Vec<ZombieKillTarget> =
        targets.into_iter().map(ZombieKillTarget::from).collect();
    tokio::task::spawn_blocking(move || {
        zombies::kill_zombie_processes(&core_targets)
            .into_iter()
            .map(ZombieKillOutcomeDto::from)
            .collect()
    })
    .await
    .map_err(|e| format!("kill_zombie_processes panicked: {e}"))
}

// ---------- AI Heavy Storage Clinic DTOs (100% aligned with `apps/desktop-ui/src/types/atlas.ts`) ----------

#[derive(Debug, Clone, Serialize)]
pub struct AiStorageEntrySummaryDto {
    pub id: String,
    pub kind: String,
    pub label_en: String,
    pub label_zh: String,
    pub summary_en: String,
    pub summary_zh: String,
    pub bytes: u64,
    pub reclaimable_bytes: u64,
    pub tier: String,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct OllamaModelInfoDto {
    pub name: String,
    pub tag: String,
    pub total_bytes: u64,
    pub exclusive_bytes: u64,
    pub shared_bytes: u64,
    pub modified_s: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct OllamaStorageAuditDto {
    pub root_path: String,
    pub dag_complete: bool,
    pub dag_warning_en: Option<String>,
    pub dag_warning_zh: Option<String>,
    pub total_bytes: u64,
    pub partial_count: usize,
    pub partial_bytes: u64,
    pub partial_paths: Vec<String>,
    pub orphan_count: usize,
    pub orphan_bytes: u64,
    pub orphan_paths: Vec<String>,
    pub models: Vec<OllamaModelInfoDto>,
}

#[derive(Debug, Clone, Serialize)]
pub struct HuggingFaceRepoInfoDto {
    pub repo_id: String,
    pub bytes: u64,
    pub revisions: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct HuggingFaceStorageAuditDto {
    pub hub_path: String,
    pub xet_path: Option<String>,
    pub total_bytes: u64,
    pub incomplete_count: usize,
    pub incomplete_bytes: u64,
    pub incomplete_paths: Vec<String>,
    pub xet_bytes: u64,
    pub symlink_degraded: bool,
    pub symlink_duplicate_bytes: u64,
    pub repo_count: usize,
    pub top_repos: Vec<HuggingFaceRepoInfoDto>,
}

#[derive(Debug, Clone, Serialize)]
pub struct VscdbKvPrefixStatDto {
    pub prefix: String,
    pub bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct VscdbAuditItemDto {
    pub id: String,
    pub ide_name: String,
    pub db_path: String,
    pub total_bytes: u64,
    pub freelist_bytes: u64,
    pub wal_bytes: u64,
    pub bloat_ratio_pct: u32,
    pub backup_path: Option<String>,
    pub backup_bytes: u64,
    pub editor_running: bool,
    pub top_prefixes: Vec<VscdbKvPrefixStatDto>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ShadowGitAuditItemDto {
    pub id: String,
    pub client: String,
    pub path: String,
    pub bytes: u64,
    pub task_count: usize,
    pub stale_days: i64,
    pub tier: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct GeminiNanoAuditItemDto {
    pub id: String,
    pub browser: String,
    pub path: String,
    pub bytes: u64,
    pub tier: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct LmStudioAuditDto {
    pub root_path: String,
    pub models_bytes: u64,
    pub partial_bytes: u64,
    pub model_count: usize,
    pub backends_protected_bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct WslVhdxAuditItemDto {
    pub id: String,
    pub distro_name: String,
    pub vhdx_path: String,
    pub host_bytes: u64,
    pub logical_bytes: u64,
    pub sparse_enabled: bool,
    pub is_running: bool,
    pub home_script: String,
    pub pro_script: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AiStorageSnapshotDto {
    pub scanned_at_s: i64,
    pub scan_duration_ms: u64,
    pub total_bytes: u64,
    pub safe_reclaimable_bytes: u64,
    pub review_reclaimable_bytes: u64,
    pub vhdx_total_bytes: u64,
    pub entries: Vec<AiStorageEntrySummaryDto>,
    pub ollama: Option<OllamaStorageAuditDto>,
    pub huggingface: Option<HuggingFaceStorageAuditDto>,
    pub vscdb_ides: Vec<VscdbAuditItemDto>,
    pub shadow_git: Vec<ShadowGitAuditItemDto>,
    pub gemini_nano: Vec<GeminiNanoAuditItemDto>,
    pub lmstudio: Option<LmStudioAuditDto>,
    pub wsl_vhdx: Vec<WslVhdxAuditItemDto>,
}

#[derive(Debug, Clone, Serialize)]
pub struct VscdbCompactOutcomeDto {
    pub ok: bool,
    pub db_path: String,
    pub before_bytes: u64,
    pub after_bytes: u64,
    pub freed_bytes: u64,
    pub temp_dir_used: String,
    pub rollback_path: Option<String>,
    pub integrity_ok: bool,
    pub elapsed_ms: u64,
    pub message_en: String,
    pub message_zh: String,
}

fn map_entry_kind(raw: &str) -> &'static str {
    match raw {
        "ollama" => "ollama",
        "huggingface" => "huggingface",
        "vscdb" => "vscdb",
        "cline_shadow_git" | "roo_shadow_git" => "cline_roo",
        "chrome_gemini_nano" | "edge_gemini_nano" => "gemini_nano",
        "lmstudio" => "lmstudio",
        "wsl_vhdx" | "docker_vhdx" => "wsl_vhdx",
        _ => "vscdb",
    }
}

fn map_entry_tier(raw: &str) -> &'static str {
    match raw {
        "safe" => "safe",
        "review" => "review",
        _ => "advisory",
    }
}

fn split_ollama_model_name_tag(raw: &str) -> (String, String) {
    match raw.rsplit_once(':') {
        Some((name, tag)) if !name.is_empty() && !tag.is_empty() => {
            (name.to_string(), tag.to_string())
        }
        _ => (raw.to_string(), "latest".to_string()),
    }
}

fn parse_task_count_from_summary(summary: &str) -> usize {
    // Matches `ai_storage.rs` summary format: "... across N task(s) ..."
    let Some(pos) = summary.find("across ") else {
        return 0;
    };
    summary[pos + "across ".len()..]
        .split_whitespace()
        .next()
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(0)
}

fn count_hf_revisions(repo_path: &str) -> usize {
    let snaps = Path::new(repo_path).join("snapshots");
    std::fs::read_dir(&snaps)
        .ok()
        .map(|rd| rd.flatten().count())
        .filter(|&c| c > 0)
        .unwrap_or(1)
}

fn file_mtime_unix_s(path: &str) -> i64 {
    std::fs::metadata(path)
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn map_ai_storage_snapshot_to_dto(snap: ai_storage::AiStorageSnapshot) -> AiStorageSnapshotDto {
    let entries: Vec<AiStorageEntrySummaryDto> = snap
        .items
        .into_iter()
        .map(|it| AiStorageEntrySummaryDto {
            id: it.id,
            kind: map_entry_kind(&it.kind).to_string(),
            label_en: it.label_en,
            label_zh: it.label_zh,
            summary_en: it.summary_en,
            summary_zh: it.summary_zh,
            bytes: it.bytes,
            reclaimable_bytes: it.reclaimable_bytes,
            tier: map_entry_tier(&it.tier).to_string(),
            warnings: it.warnings.into_iter().map(|w| w.code).collect(),
        })
        .collect();

    let ollama = snap.ollama.map(|o| {
        let dag_warn = if !o.dag_complete {
            o.warnings.first()
        } else {
            None
        };
        let partial_paths: Vec<String> = o
            .partial_blobs
            .iter()
            .filter(|b| !b.is_locked)
            .map(|b| b.path.clone())
            .collect();
        let orphan_paths: Vec<String> = if o.dag_complete {
            o.orphan_blobs
                .iter()
                .filter(|b| !b.is_locked)
                .map(|b| b.path.clone())
                .collect()
        } else {
            Vec::new()
        };
        let models: Vec<OllamaModelInfoDto> = o
            .models
            .iter()
            .map(|m| {
                let (name, tag) = split_ollama_model_name_tag(&m.name);
                OllamaModelInfoDto {
                    name,
                    tag,
                    total_bytes: m.total_bytes,
                    exclusive_bytes: m.exclusive_bytes,
                    shared_bytes: m.shared_bytes,
                    modified_s: file_mtime_unix_s(&m.manifest_path),
                }
            })
            .collect();

        OllamaStorageAuditDto {
            root_path: o.root_path,
            dag_complete: o.dag_complete,
            dag_warning_en: dag_warn.map(|w| w.text_en.clone()),
            dag_warning_zh: dag_warn.map(|w| w.text_zh.clone()),
            total_bytes: o.bytes,
            partial_count: o.partial_blobs.len(),
            partial_bytes: o.partial_bytes,
            partial_paths,
            orphan_count: if o.dag_complete {
                o.orphan_blobs.len()
            } else {
                0
            },
            orphan_bytes: if o.dag_complete { o.orphan_bytes } else { 0 },
            orphan_paths,
            models,
        }
    });

    let huggingface = snap.huggingface.map(|hf| {
        let incomplete_paths: Vec<String> = hf
            .incomplete_files
            .iter()
            .filter(|f| !f.is_locked)
            .map(|f| f.path.clone())
            .collect();
        let top_repos: Vec<HuggingFaceRepoInfoDto> = hf
            .repos
            .iter()
            .take(12)
            .map(|r| HuggingFaceRepoInfoDto {
                repo_id: r.repo_id.clone(),
                bytes: r.total_bytes,
                revisions: count_hf_revisions(&r.path),
            })
            .collect();

        HuggingFaceStorageAuditDto {
            hub_path: hf
                .hub_path
                .or_else(|| hf.xet_path.clone())
                .unwrap_or_default(),
            xet_path: hf.xet_path,
            total_bytes: hf.bytes,
            incomplete_count: hf.incomplete_files.len(),
            incomplete_bytes: hf.incomplete_bytes,
            incomplete_paths,
            xet_bytes: hf.xet_bytes,
            symlink_degraded: hf.symlink_degradation_detected,
            symlink_duplicate_bytes: hf.symlink_degradation_bloat_bytes,
            repo_count: hf.repos.len(),
            top_repos,
        }
    });

    let vscdb_ides: Vec<VscdbAuditItemDto> = snap
        .vscdb_audits
        .into_iter()
        .map(|v| {
            let db_plus_wal = v
                .db_bytes
                .saturating_add(v.wal_bytes)
                .saturating_add(v.shm_bytes);
            let editor_running = ai_storage::is_vscdb_editor_running(Path::new(&v.db_path));
            let top_prefixes: Vec<VscdbKvPrefixStatDto> = v
                .top_kv_prefixes
                .into_iter()
                .map(|kv| VscdbKvPrefixStatDto {
                    prefix: format!("{}:{}", kv.table_name, kv.prefix),
                    bytes: kv.value_bytes,
                })
                .collect();
            VscdbAuditItemDto {
                id: v.id,
                ide_name: v.ide_name,
                db_path: v.db_path,
                total_bytes: db_plus_wal,
                freelist_bytes: v.freelist_bytes,
                wal_bytes: v.wal_bytes,
                bloat_ratio_pct: (v.bloat_ratio * 100.0).round().clamp(0.0, 100.0) as u32,
                backup_path: v.backup_path,
                backup_bytes: v.backup_bytes,
                editor_running,
                top_prefixes,
            }
        })
        .collect();

    let mut shadow_git: Vec<ShadowGitAuditItemDto> = Vec::new();
    let mut gemini_nano: Vec<GeminiNanoAuditItemDto> = Vec::new();
    for aux in snap.aux_caches {
        let path = aux.path.unwrap_or_default();
        if aux.kind == "cline_shadow_git" || aux.kind == "roo_shadow_git" {
            let task_count = parse_task_count_from_summary(&aux.summary_en);
            shadow_git.push(ShadowGitAuditItemDto {
                id: aux.id,
                client: aux.label_en,
                path,
                bytes: aux.bytes,
                task_count,
                stale_days: aux.stale_days.unwrap_or(0),
                tier: if aux.tier == "safe" {
                    "safe".to_string()
                } else {
                    "review".to_string()
                },
            });
        } else if aux.kind == "chrome_gemini_nano" || aux.kind == "edge_gemini_nano" {
            gemini_nano.push(GeminiNanoAuditItemDto {
                id: aux.id,
                browser: aux.label_en,
                path,
                bytes: aux.bytes,
                tier: if aux.tier == "advisory" {
                    "advisory".to_string()
                } else {
                    "review".to_string()
                },
            });
        }
    }

    let lmstudio = snap.lmstudio.map(|lm| LmStudioAuditDto {
        root_path: lm.model_roots.into_iter().next().unwrap_or_default(),
        models_bytes: lm.bytes,
        partial_bytes: lm.partial_bytes,
        model_count: lm.model_groups.len(),
        backends_protected_bytes: lm.protected_backends_bytes,
    });

    let wsl_vhdx: Vec<WslVhdxAuditItemDto> = snap
        .wsl_vhdx
        .into_iter()
        .map(|w| {
            let is_running = ai_storage::is_vhdx_currently_locked(Path::new(&w.vhdx_path));
            let host_bytes = if w.allocated_bytes > 0 {
                w.allocated_bytes
            } else {
                w.bytes
            };
            WslVhdxAuditItemDto {
                id: w.id,
                distro_name: w.distro_name,
                vhdx_path: w.vhdx_path,
                host_bytes,
                logical_bytes: w.logical_bytes,
                sparse_enabled: w.is_sparse,
                is_running,
                home_script: w.script_windows_home,
                pro_script: w.script_windows_pro,
            }
        })
        .collect();

    AiStorageSnapshotDto {
        scanned_at_s: snap.scanned_at_s,
        scan_duration_ms: snap.scan_duration_ms,
        total_bytes: snap.total_bytes,
        safe_reclaimable_bytes: snap.safe_reclaimable_bytes,
        review_reclaimable_bytes: snap.review_reclaimable_bytes,
        vhdx_total_bytes: snap.vhdx_total_bytes,
        entries,
        ollama,
        huggingface,
        vscdb_ides,
        shadow_git,
        gemini_nano,
        lmstudio,
        wsl_vhdx,
    }
}

/// Strictly validate that `compact_state_vscdb_safe` only ever targets a `state.vscdb` file
/// without path traversal or null bytes.
pub(crate) fn validate_vscdb_target_path(raw: &str) -> Result<PathBuf, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err("安全拦截：目标数据库路径为空或包含非法字符。".to_string());
    }
    let path = PathBuf::from(trimmed);
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err("安全拦截：禁止在 state.vscdb 路径中使用 `..` 目录穿越。".to_string());
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default();
    if !file_name.eq_ignore_ascii_case("state.vscdb") {
        return Err(format!(
            "安全拦截：无损 VACUUM INTO 仅允许操作 `state.vscdb`，已拒绝目标文件 `{file_name}`。"
        ));
    }
    Ok(path)
}

/// Read-only Zero-UAC audit across Ollama, Hugging Face, LM Studio, `state.vscdb`,
/// Cline/Roo Shadow Git, Chrome/Edge Gemini Nano, and WSL2/Docker VHDX.
#[tauri::command]
pub async fn scan_ai_storage() -> Result<AiStorageSnapshotDto, String> {
    tokio::task::spawn_blocking(move || {
        let snap = ai_storage::scan_ai_storage(&CancellationToken::new());
        map_ai_storage_snapshot_to_dto(snap)
    })
    .await
    .map_err(|e| format!("scan_ai_storage panicked: {e}"))
}

/// 4-gate lossless freelist-only `VACUUM INTO` compaction for Cursor / VS Code `state.vscdb`.
/// Enforces filename == `state.vscdb` before delegating to `atlas-core`.
#[tauri::command]
pub async fn compact_state_vscdb_safe(
    state: State<'_, Arc<DesktopState>>,
    db_path: String,
    temp_dir: Option<String>,
) -> Result<VscdbCompactOutcomeDto, String> {
    let validated_db = validate_vscdb_target_path(&db_path)?;
    let cleaned_temp: Option<PathBuf> = temp_dir
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            if s.contains('\0') {
                return Err("安全拦截：临时中转目录包含非法字符。".to_string());
            }
            let p = PathBuf::from(s);
            if p.components().any(|c| matches!(c, Component::ParentDir)) {
                return Err("安全拦截：临时中转目录禁止包含 `..` 路径穿越。".to_string());
            }
            Ok(p)
        })
        .transpose()?;

    pause_background_warmup(&state);
    let started = Instant::now();
    let db_str_for_err = validated_db.to_string_lossy().into_owned();
    let temp_str_for_err = cleaned_temp
        .as_ref()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|| {
            validated_db
                .parent()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default()
        });

    let res = tokio::task::spawn_blocking(move || {
        ai_storage::compact_state_vscdb_safe(&validated_db, cleaned_temp.as_deref())
    })
    .await
    .map_err(|e| format!("compact_state_vscdb_safe panicked: {e}"))?;

    let elapsed_ms = started.elapsed().as_millis() as u64;
    match res {
        Ok(out) => Ok(VscdbCompactOutcomeDto {
            ok: out.ok,
            db_path: out.db_path,
            before_bytes: out.before_bytes,
            after_bytes: out.after_bytes,
            freed_bytes: out.freed_bytes,
            temp_dir_used: out.staging_dir,
            rollback_path: out.rollback_path,
            integrity_ok: out.integrity_check_ok,
            elapsed_ms,
            message_en: out.message_en,
            message_zh: out.message_zh,
        }),
        Err(err) => {
            let raw = err.to_string();
            let (message_en, message_zh) = match raw.split_once(" / ") {
                Some((en, zh)) => (en.trim().to_string(), zh.trim().to_string()),
                None => (raw.clone(), raw),
            };
            Ok(VscdbCompactOutcomeDto {
                ok: false,
                db_path: db_str_for_err,
                before_bytes: 0,
                after_bytes: 0,
                freed_bytes: 0,
                temp_dir_used: temp_str_for_err,
                rollback_path: None,
                integrity_ok: false,
                elapsed_ms,
                message_en,
                message_zh,
            })
        }
    }
}

// ---------- Redacted Share Receipt DTOs (100% aligned with `ReceiptDialog.tsx`) ----------

#[derive(Debug, Clone, Deserialize)]
pub struct ReceiptCategoryInputDto {
    #[serde(alias = "name")]
    pub category: String,
    pub bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct RedactedCategoryStatDto {
    pub category: String,
    pub key: String,
    pub label_en: String,
    pub label_zh: String,
    pub bytes: u64,
    pub gb: f64,
    pub share_pct: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct RedactedReceiptDto {
    pub generated_at_s: i64,
    pub app_version: String,
    pub locale: String,
    pub reclaimed_bytes: u64,
    pub reclaimed_gb: f64,
    pub zombies_killed: usize,
    pub projects_count: usize,
    pub elapsed_ms: u64,
    pub top_categories: Vec<RedactedCategoryStatDto>,
    pub metrics: Vec<RedactedMetricItem>,
    pub text_zh: String,
    pub text_en: String,
    pub footer_url: String,
    pub redaction_verified: bool,
}

fn build_redacted_receipt_dto(
    locale: Option<String>,
    reclaimed_bytes: u64,
    zombies_killed: usize,
    projects_count: usize,
    top_categories: Vec<ReceiptCategoryInputDto>,
    elapsed_ms: u64,
) -> RedactedReceiptDto {
    let input = ReceiptInput {
        locale,
        reclaimed_bytes,
        zombies_killed,
        zombie_ram_freed_bytes: 0,
        projects_count,
        top_categories: top_categories
            .into_iter()
            .map(|c| ReceiptCategoryInput {
                name: c.category,
                bytes: c.bytes,
            })
            .collect(),
        elapsed_ms,
        entries_scanned: None,
        app_version: None,
    };
    let core = receipt::build_redacted_receipt(&input);
    let is_zh = core.locale.starts_with("zh");
    let top_categories = core
        .top_categories
        .into_iter()
        .map(|c| RedactedCategoryStatDto {
            category: if is_zh {
                c.label_zh.clone()
            } else {
                c.label_en.clone()
            },
            key: c.key,
            label_en: c.label_en,
            label_zh: c.label_zh,
            bytes: c.bytes,
            gb: c.gb,
            share_pct: c.share_pct,
        })
        .collect();

    RedactedReceiptDto {
        generated_at_s: core.generated_at_s,
        app_version: core.app_version,
        locale: core.locale,
        reclaimed_bytes: core.reclaimed_bytes,
        reclaimed_gb: core.reclaimed_gb,
        zombies_killed: core.zombies_killed,
        projects_count: core.projects_count,
        elapsed_ms: core.elapsed_ms,
        top_categories,
        metrics: core.metrics,
        text_zh: core.text_zh,
        text_en: core.text_en,
        footer_url: core.footer_url,
        redaction_verified: core.redaction_verified,
    }
}

/// Generate a 100% locally redacted, allowlist-sanitized share receipt (5-line EN/ZH + Canvas metrics).
/// Fail-closed: returns `Err` if privacy redaction verification does not pass (AIS-P1-22 / IPC-P1-13).
#[tauri::command]
pub fn build_redacted_receipt(
    locale: Option<String>,
    reclaimed_bytes: u64,
    zombies_killed: usize,
    projects_count: usize,
    top_categories: Vec<ReceiptCategoryInputDto>,
    elapsed_ms: u64,
) -> Result<RedactedReceiptDto, String> {
    let dto = build_redacted_receipt_dto(
        locale,
        reclaimed_bytes,
        zombies_killed,
        projects_count,
        top_categories,
        elapsed_ms,
    );
    if !dto.redaction_verified {
        return Err(
            "Privacy guard blocked receipt export: redaction verification failed (fail-closed)."
                .to_string(),
        );
    }
    Ok(dto)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zombie_filetime_survives_json_string_roundtrip_above_js_max_safe_integer() {
        // Real 2026 Windows FILETIME (~1.34e17) exceeds JS Number.MAX_SAFE_INTEGER (9.007e15)!
        let exact_ft: u64 = 134_162_893_123_456_789;
        let payload = serde_json::json!({
            "pid": 4242,
            "expected_creation_ft": exact_ft.to_string(),
            "expected_exe_name": "node.exe",
            "kill_tree": true
        });
        let dto: ZombieKillTargetDto =
            serde_json::from_value(payload).expect("deserialize string creation_ft");
        let core: ZombieKillTarget = dto.into();
        assert_eq!(core.expected_creation_ft, exact_ft);

        // Numeric fallback also works seamlessly.
        let payload_num = serde_json::json!({
            "pid": 4242,
            "expected_creation_ft": 9_000_000_000_000_001u64,
            "kill_tree": false
        });
        let dto_num: ZombieKillTargetDto =
            serde_json::from_value(payload_num).expect("deserialize numeric creation_ft");
        assert_eq!(dto_num.expected_creation_ft, 9_000_000_000_000_001u64);
        assert!(!dto_num.kill_tree);
    }

    #[test]
    fn vscdb_target_validation_enforces_exact_filename_and_no_traversal() {
        assert!(validate_vscdb_target_path(
            r"C:\Users\Alice\AppData\Roaming\Cursor\User\globalStorage\state.vscdb"
        )
        .is_ok());
        assert!(validate_vscdb_target_path(
            r"C:\Users\Alice\AppData\Roaming\Code\User\globalStorage\STATE.VSCDB"
        )
        .is_ok());
        assert!(validate_vscdb_target_path("").is_err());
        assert!(validate_vscdb_target_path(r"C:\Users\Alice\settings.json").is_err());
        assert!(validate_vscdb_target_path(r"C:\Users\Alice\state.vscdb.backup").is_err());
        assert!(validate_vscdb_target_path(r"C:\Users\Alice\..\other\state.vscdb").is_err());
    }

    #[test]
    fn redacted_receipt_dto_exposes_safe_category_and_blocks_pii_leaks() {
        let dto = build_redacted_receipt_dto(
            Some("en-US".to_string()),
            12_884_901_888,
            4,
            19,
            vec![
                ReceiptCategoryInputDto {
                    category: r"C:\Users\SecretAlice\Projects\super-secret-repo\target".to_string(),
                    bytes: 8_000_000_000,
                },
                ReceiptCategoryInputDto {
                    category: "Ollama blobs".to_string(),
                    bytes: 4_884_901_888,
                },
            ],
            312,
        );
        assert!(dto.redaction_verified);
        assert_eq!(dto.text_en.lines().count(), 5);
        assert_eq!(dto.text_zh.lines().count(), 5);
        assert_eq!(dto.top_categories.len(), 2);
        assert!(!dto.top_categories[0].category.is_empty());
        let json = serde_json::to_string(&dto).unwrap();
        assert!(!json.contains("SecretAlice"));
        assert!(!json.contains("super-secret-repo"));
    }

    #[test]
    fn ai_storage_dto_mapper_handles_ollama_tag_split_and_task_count() {
        assert_eq!(
            split_ollama_model_name_tag("qwen2.5-coder:32b-instruct-q4_K_M"),
            ("qwen2.5-coder".to_string(), "32b-instruct-q4_K_M".to_string())
        );
        assert_eq!(
            split_ollama_model_name_tag("nomic-embed-text"),
            ("nomic-embed-text".to_string(), "latest".to_string())
        );
        assert_eq!(
            parse_task_count_from_summary("3.8 GB across 148 task(s) (oldest 34d; 1.2 GB older than 30d)"),
            148
        );
    }
}
