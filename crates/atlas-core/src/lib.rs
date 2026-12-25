pub mod actions;
pub mod digest;
pub mod error;
pub mod git;
pub mod maintenance;
pub mod model;
pub mod plan;
pub mod platform;
pub mod sniff;
pub mod state;
pub mod storage;
pub mod warmup_cache;
pub mod workspace;

use crate::error::Result;
use crate::git::health::{
    CheckoutHealthReport, RepoHealthReport, inspect_checkout_health, inspect_repo_health,
};
use crate::git::probe::GitRunner;
use crate::git::scheduler::GitScheduler;
use crate::model::{
    ProjectDetail, ProjectFilter, ProjectKind, ProjectListResponse, ScanRoot, ScanScope,
    ScanSummary, TriagePatch,
};
use crate::plan::executor::{
    ActionExecutionResult, ExecFaultHook, ReconcileReport, execute_plan_with_hook,
    reconcile_pending_runs,
};
use crate::plan::{
    ActionKind, ActionPlanSpec, PlanPolicy, PlanWithRun, create_action_plan, list_plan_records,
    load_plan_with_run,
};
use crate::platform::path::normalize_raw_locator;
use crate::platform::{CrossProcessQuota, QuotaPriority};
use crate::sniff::resolver::{SourceOverrides, run_scan};
use crate::state::db::{default_db_path, open_reader_db};
use crate::state::repo::{
    PlanRecord, TriageUpdateOutcome, get_db_revision, get_project_detail,
    get_project_paths_for_plan, list_projects, list_scan_roots,
};
use crate::state::writer::DbWriter;
use crate::storage::size::{SelectionSizingInput, StorageEstimate, estimate_selection_storage};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
pub use tokio_util::sync::CancellationToken;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectHealthBundle {
    pub project_id: String,
    pub repo_health: Option<RepoHealthReport>,
    pub checkout_health: Option<CheckoutHealthReport>,
}

/// Strictly read-only handle over an existing recognized Atlas SQLite database (Fixes P1-8!).
/// Never creates database files, never spawns `DbWriter`, never sets WAL, and never migrates foreign DBs.
#[derive(Clone)]
pub struct AtlasReadOnly {
    db_path: PathBuf,
    quota: CrossProcessQuota,
    runtime_handle: Option<tokio::runtime::Handle>,
    scheduler: Arc<OnceLock<Option<GitScheduler>>>,
}

impl AtlasReadOnly {
    pub fn open(db_path: Option<PathBuf>) -> Result<Self> {
        let handle = tokio::runtime::Handle::try_current().ok();
        Self::open_with_handle(db_path, handle)
    }

    pub fn open_with_handle(
        db_path: Option<PathBuf>,
        runtime_handle: Option<tokio::runtime::Handle>,
    ) -> Result<Self> {
        let db_path = db_path.unwrap_or_else(default_db_path);
        // Validate bundled SQLite version & Atlas DB identity strictly read-only upfront!
        let _conn = open_reader_db(&db_path)?;
        let quota = CrossProcessQuota::for_db_path(&db_path);
        Ok(Self {
            db_path,
            quota,
            runtime_handle,
            scheduler: Arc::new(OnceLock::new()),
        })
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    pub fn db_revision(&self) -> Result<i64> {
        let conn = open_reader_db(&self.db_path)?;
        get_db_revision(&conn)
    }

    pub fn git_scheduler(&self) -> Option<&GitScheduler> {
        init_git_scheduler(&self.scheduler, &self.runtime_handle, &self.quota)
    }

    pub fn list_projects(&self, filter: &ProjectFilter) -> Result<ProjectListResponse> {
        let conn = open_reader_db(&self.db_path)?;
        list_projects(&conn, filter)
    }

    pub fn get_project(&self, project_id: &str) -> Result<ProjectDetail> {
        let conn = open_reader_db(&self.db_path)?;
        get_project_detail(&conn, project_id)
    }

    pub fn workspace_snapshot(&self, cancel: &CancellationToken) -> Result<workspace::WorkspaceSnapshot> {
        workspace::build_workspace_snapshot(&self.db_path, None, cancel)
    }

    pub async fn inspect_project_workspace(
        &self,
        project_id: &str,
        deep_clean: bool,
        cancel: CancellationToken,
    ) -> Result<workspace::ProjectWorkspaceDetail> {
        let health = self
            .inspect_project_health(project_id, true, QuotaPriority::Foreground, cancel.clone())
            .await
            .unwrap_or_else(|_| ProjectHealthBundle {
                project_id: project_id.to_string(),
                repo_health: None,
                checkout_health: None,
            });
        workspace::inspect_project_workspace(
            &self.db_path,
            self.git_scheduler(),
            project_id,
            health,
            deep_clean,
            &cancel,
        )
        .await
    }

    pub async fn execute_action_items(
        &self,
        project_id: Option<&str>,
        items: &[workspace::ActionItem],
        options: &actions::ActionExecOptions,
        cancel: CancellationToken,
    ) -> Vec<actions::ActionItemOutcome> {
        actions::execute_action_items(
            &self.db_path,
            self.git_scheduler(),
            project_id,
            items,
            options,
            &cancel,
        )
        .await
    }

    pub async fn gh_upload_project(
        &self,
        project_dir: &Path,
        visibility: &str,
        repo_name: Option<&str>,
        allow_sensitive: bool,
        cancel: CancellationToken,
    ) -> Result<actions::GhUploadResult> {
        actions::gh_upload_project(project_dir, visibility, repo_name, allow_sensitive, &cancel).await
    }

    pub fn list_scan_roots(&self) -> Result<Vec<ScanRoot>> {
        let conn = open_reader_db(&self.db_path)?;
        list_scan_roots(&conn)
    }

    pub fn get_plan(&self, plan_id: &str) -> Result<PlanWithRun> {
        load_plan_with_run(&self.db_path, plan_id)
    }

    pub fn list_plans(&self, project_id: Option<&str>, limit: usize) -> Result<Vec<PlanRecord>> {
        list_plan_records(&self.db_path, project_id, limit)
    }

    pub async fn inspect_project_health(
        &self,
        project_id: &str,
        include_detail: bool,
        priority: QuotaPriority,
        cancel: CancellationToken,
    ) -> Result<ProjectHealthBundle> {
        inspect_project_health_impl(
            &self.db_path,
            self.git_scheduler(),
            project_id,
            include_detail,
            priority,
            cancel,
        )
        .await
    }

    pub async fn estimate_projects_storage(
        &self,
        project_ids: &[String],
        cancel: CancellationToken,
    ) -> Result<StorageEstimate> {
        estimate_projects_storage_impl(&self.db_path, project_ids, cancel).await
    }
}

/// High-level read/write facade over `atlas-core` shared by `atlas-cli` and `atlas-desktop`.
#[derive(Clone)]
pub struct AtlasEngine {
    db_path: PathBuf,
    writer: DbWriter,
    quota: CrossProcessQuota,
    runtime_handle: Option<tokio::runtime::Handle>,
    scheduler: Arc<OnceLock<Option<GitScheduler>>>,
    reader_conn: Arc<Mutex<Option<rusqlite::Connection>>>,
}

impl AtlasEngine {
    pub fn open(db_path: Option<PathBuf>) -> Result<Self> {
        let handle = tokio::runtime::Handle::try_current().ok();
        Self::open_with_handle(db_path, handle)
    }

    pub fn open_with_handle(
        db_path: Option<PathBuf>,
        runtime_handle: Option<tokio::runtime::Handle>,
    ) -> Result<Self> {
        let db_path = db_path.unwrap_or_else(default_db_path);
        let writer = DbWriter::spawn(db_path.clone())?;
        let quota = CrossProcessQuota::for_db_path(&db_path);
        Ok(Self {
            db_path,
            writer,
            quota,
            runtime_handle,
            scheduler: Arc::new(OnceLock::new()),
            reader_conn: Arc::new(Mutex::new(None)),
        })
    }

    fn with_reader<T, F>(&self, mut f: F) -> Result<T>
    where
        F: FnMut(&rusqlite::Connection) -> Result<T>,
    {
        let mut guard = self.reader_conn.lock().unwrap_or_else(|e| e.into_inner());
        if guard.is_none() {
            *guard = Some(open_reader_db(&self.db_path)?);
        }
        let conn = guard.as_ref().expect("initialized above");
        match f(conn) {
            Ok(v) => Ok(v),
            Err(e) => {
                // Re-open once in case of transient handle/file change
                *guard = None;
                let fresh = open_reader_db(&self.db_path)?;
                let res = f(&fresh);
                if res.is_ok() {
                    *guard = Some(fresh);
                }
                res.or(Err(e))
            }
        }
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    pub fn writer(&self) -> &DbWriter {
        &self.writer
    }

    pub fn quota(&self) -> &CrossProcessQuota {
        &self.quota
    }

    pub fn db_revision(&self) -> Result<i64> {
        self.with_reader(get_db_revision)
    }

    /// Lazily discover `git.exe` and spawn the single Tokio `GitScheduler` actor (Spec §6).
    pub fn git_scheduler(&self) -> Option<&GitScheduler> {
        init_git_scheduler(&self.scheduler, &self.runtime_handle, &self.quota)
    }

    pub async fn scan(
        &self,
        scope: ScanScope,
        overrides: SourceOverrides,
        cancel: CancellationToken,
    ) -> Result<ScanSummary> {
        run_scan(
            &self.db_path,
            &self.writer,
            &self.quota,
            scope,
            overrides,
            cancel,
        )
        .await
    }

    pub async fn cancel_scan(&self, scan_id: String) -> Result<String> {
        self.writer.cancel_scan(scan_id).await
    }

    pub fn list_projects(&self, filter: &ProjectFilter) -> Result<ProjectListResponse> {
        self.with_reader(|conn| list_projects(conn, filter))
    }

    pub fn get_project(&self, project_id: &str) -> Result<ProjectDetail> {
        self.with_reader(|conn| get_project_detail(conn, project_id))
    }

    pub fn load_cached_deep_clean(&self) -> Option<maintenance::deep_clean::DeepCleanSnapshot> {
        maintenance::deep_clean::load_cached_deep_clean(&self.db_path)
    }

    pub fn scan_deep_clean(
        &self,
        cancel: &CancellationToken,
    ) -> maintenance::deep_clean::DeepCleanSnapshot {
        maintenance::deep_clean::scan_deep_clean(&self.db_path, cancel)
    }

    pub fn execute_deep_clean_items(
        &self,
        items: &[maintenance::deep_clean::DeepCleanItem],
        permanent: bool,
        cancel: &CancellationToken,
    ) -> Vec<maintenance::deep_clean::DeepCleanOutcome> {
        maintenance::deep_clean::execute_deep_clean_items(&self.db_path, items, permanent, cancel)
    }

    pub fn list_whitelist(&self) -> Vec<warmup_cache::WhitelistEntry> {
        maintenance::whitelist::list_whitelist(&self.db_path)
    }

    pub fn add_whitelist(&self, display_path: &str, label: &str) -> warmup_cache::WhitelistEntry {
        maintenance::whitelist::add_whitelist(&self.db_path, display_path, label)
    }

    pub fn remove_whitelist(&self, path_key_or_display: &str) {
        maintenance::whitelist::remove_whitelist(&self.db_path, path_key_or_display);
    }

    pub fn workspace_snapshot(&self, cancel: &CancellationToken) -> Result<workspace::WorkspaceSnapshot> {
        workspace::build_workspace_snapshot(&self.db_path, None, cancel)
    }

    pub async fn inspect_project_workspace(
        &self,
        project_id: &str,
        deep_clean: bool,
        cancel: CancellationToken,
    ) -> Result<workspace::ProjectWorkspaceDetail> {
        let health = self
            .inspect_project_health(project_id, true, QuotaPriority::Foreground, cancel.clone())
            .await
            .unwrap_or_else(|_| ProjectHealthBundle {
                project_id: project_id.to_string(),
                repo_health: None,
                checkout_health: None,
            });
        workspace::inspect_project_workspace(
            &self.db_path,
            self.git_scheduler(),
            project_id,
            health,
            deep_clean,
            &cancel,
        )
        .await
    }

    pub async fn execute_action_items(
        &self,
        project_id: Option<&str>,
        items: &[workspace::ActionItem],
        options: &actions::ActionExecOptions,
        cancel: CancellationToken,
    ) -> Vec<actions::ActionItemOutcome> {
        actions::execute_action_items(
            &self.db_path,
            self.git_scheduler(),
            project_id,
            items,
            options,
            &cancel,
        )
        .await
    }

    pub async fn gh_upload_project(
        &self,
        project_dir: &Path,
        visibility: &str,
        repo_name: Option<&str>,
        allow_sensitive: bool,
        cancel: CancellationToken,
    ) -> Result<actions::GhUploadResult> {
        actions::gh_upload_project(project_dir, visibility, repo_name, allow_sensitive, &cancel).await
    }

    pub async fn delete_project(
        &self,
        project_id: &str,
        options: &actions::DeleteProjectOptions,
        cancel: CancellationToken,
    ) -> Result<actions::DeleteProjectResult> {
        actions::delete_project_workspace(&self.db_path, &self.writer, project_id, options, &cancel)
            .await
    }

    /// Stage-1 fast background warmup for a single true Project (uses `QuotaPriority::Background`).
    pub async fn warmup_project_stage1(
        &self,
        project: &workspace::WorkspaceProjectSummary,
        cancel: CancellationToken,
    ) -> Option<warmup_cache::ProjectWarmupRecord> {
        let health = self
            .inspect_project_health(
                &project.project.id,
                false,
                QuotaPriority::Background,
                cancel.clone(),
            )
            .await
            .unwrap_or_else(|_| ProjectHealthBundle {
                project_id: project.project.id.clone(),
                repo_health: None,
                checkout_health: None,
            });
        workspace::warmup_project_stage1(
            &self.db_path,
            self.git_scheduler(),
            project,
            health,
            &cancel,
        )
        .await
    }

    /// Stage-2 low-priority background warmup for a single attached or orphan ephemeral clone.
    pub async fn warmup_clone_stage2(
        &self,
        clone: &workspace::AttachedCloneInfo,
        cancel: CancellationToken,
    ) -> Option<warmup_cache::CloneWarmupRecord> {
        workspace::warmup_clone_stage2(&self.db_path, self.git_scheduler(), clone, &cancel).await
    }

    pub async fn inspect_project_health(
        &self,
        project_id: &str,
        include_detail: bool,
        priority: QuotaPriority,
        cancel: CancellationToken,
    ) -> Result<ProjectHealthBundle> {
        inspect_project_health_impl(
            &self.db_path,
            self.git_scheduler(),
            project_id,
            include_detail,
            priority,
            cancel,
        )
        .await
    }

    pub async fn estimate_projects_storage(
        &self,
        project_ids: &[String],
        cancel: CancellationToken,
    ) -> Result<StorageEstimate> {
        estimate_projects_storage_impl(&self.db_path, project_ids, cancel).await
    }

    pub async fn create_plan(
        &self,
        kind: ActionKind,
        project_ids: &[String],
        policy: PlanPolicy,
        output_dir: Option<&Path>,
        cancel: CancellationToken,
    ) -> Result<ActionPlanSpec> {
        let sched = self.git_scheduler();
        create_action_plan(
            &self.db_path,
            &self.writer,
            sched,
            kind,
            project_ids,
            policy,
            output_dir,
            &cancel,
        )
        .await
    }

    pub fn get_plan(&self, plan_id: &str) -> Result<PlanWithRun> {
        load_plan_with_run(&self.db_path, plan_id)
    }

    pub fn list_plans(&self, project_id: Option<&str>, limit: usize) -> Result<Vec<PlanRecord>> {
        list_plan_records(&self.db_path, project_id, limit)
    }

    pub async fn execute_plan(
        &self,
        plan_id: &str,
        cancel: CancellationToken,
    ) -> Result<ActionExecutionResult> {
        let sched = self.git_scheduler();
        execute_plan_with_hook(
            &self.db_path,
            &self.writer,
            &self.quota,
            sched,
            plan_id,
            &cancel,
            None,
        )
        .await
    }

    pub async fn execute_plan_with_fault_hook(
        &self,
        plan_id: &str,
        cancel: CancellationToken,
        hook: ExecFaultHook,
    ) -> Result<ActionExecutionResult> {
        let sched = self.git_scheduler();
        execute_plan_with_hook(
            &self.db_path,
            &self.writer,
            &self.quota,
            sched,
            plan_id,
            &cancel,
            Some(hook),
        )
        .await
    }

    pub async fn reconcile_pending_runs(&self) -> Result<ReconcileReport> {
        reconcile_pending_runs(&self.db_path, &self.writer, &self.quota).await
    }

    pub async fn add_scan_root(
        &self,
        raw_path: &str,
        label: String,
        follow_symlinks: bool,
        max_depth: i64,
    ) -> Result<(i64, i64)> {
        let norm = normalize_raw_locator(raw_path).ok_or_else(|| {
            crate::error::AtlasError::InvalidArgument(format!("invalid path: {raw_path}"))
        })?;
        self.writer
            .add_scan_root(norm.path16, label, follow_symlinks, max_depth)
            .await
    }

    pub async fn remove_scan_root(&self, id: i64) -> Result<(bool, i64)> {
        self.writer.remove_scan_root(id).await
    }

    pub fn list_scan_roots(&self) -> Result<Vec<ScanRoot>> {
        let conn = open_reader_db(&self.db_path)?;
        list_scan_roots(&conn)
    }

    /// Return the resolved list of currently auto-monitored local code roots
    /// (well-known user/drive dev folders + inferred `>= 2` project parent dirs,
    /// minus explicit `scan_roots` and whitelisted directories).
    pub fn list_auto_scan_roots(&self) -> Vec<String> {
        let db_roots = self.list_scan_roots().unwrap_or_default();
        let known_paths: Vec<PathBuf> = self
            .list_projects(&ProjectFilter::default())
            .map(|resp| {
                resp.rows
                    .into_iter()
                    .filter(|r| {
                        r.kind != ProjectKind::Ghost
                            && r.location_state == Some(crate::model::LocationState::Present)
                            && !r.display_path.is_empty()
                    })
                    .map(|r| PathBuf::from(r.display_path))
                    .collect()
            })
            .unwrap_or_default();
        let excluded_keys: Vec<String> = self
            .list_whitelist()
            .into_iter()
            .map(|w| w.path_key)
            .collect();
        crate::sniff::auto_roots::discover_auto_disk_roots(
            &known_paths,
            &db_roots,
            &excluded_keys,
        )
        .into_iter()
        .map(|r| r.path.to_string_lossy().into_owned())
        .collect()
    }

    pub async fn update_triage(
        &self,
        project_id: String,
        expected_user_revision: i64,
        patch: TriagePatch,
    ) -> Result<TriageUpdateOutcome> {
        self.writer
            .update_triage(project_id, expected_user_revision, patch)
            .await
    }
}

fn init_git_scheduler<'a>(
    slot: &'a OnceLock<Option<GitScheduler>>,
    runtime_handle: &Option<tokio::runtime::Handle>,
    quota: &CrossProcessQuota,
) -> Option<&'a GitScheduler> {
    slot.get_or_init(|| {
        let handle = runtime_handle
            .clone()
            .or_else(|| tokio::runtime::Handle::try_current().ok())?;
        let runner = GitRunner::discover(Some(quota), &CancellationToken::new())?;
        Some(GitScheduler::spawn(&handle, runner, quota.clone()))
    })
    .as_ref()
}

async fn inspect_project_health_impl(
    db_path: &Path,
    sched: Option<&GitScheduler>,
    project_id: &str,
    include_detail: bool,
    priority: QuotaPriority,
    cancel: CancellationToken,
) -> Result<ProjectHealthBundle> {
    let db_p = db_path.to_path_buf();
    let pid = project_id.to_string();
    let rows = tokio::task::spawn_blocking(move || -> Result<_> {
        let conn = open_reader_db(&db_p)?;
        get_project_paths_for_plan(&conn, &[pid])
    })
    .await
    .map_err(|e| crate::error::AtlasError::Platform(format!("load project failed: {e}")))??;

    let Some(row) = rows.into_iter().next() else {
        return Err(crate::error::AtlasError::NotFound(format!(
            "project {project_id}"
        )));
    };

    let Some(sched) = sched else {
        return Ok(ProjectHealthBundle {
            project_id: row.project_id,
            repo_health: None,
            checkout_health: None,
        });
    };

    let repo_fut = async {
        if let (Some(rid), Some(cd)) = (row.repo_id, row.common_dir_path.as_deref()) {
            Ok(Some(
                inspect_repo_health(
                    sched,
                    &format!("repo:{rid}"),
                    Path::new(cd),
                    priority,
                    &cancel,
                )
                .await?,
            ))
        } else {
            Ok::<_, crate::error::AtlasError>(None)
        }
    };

    let checkout_fut = async {
        if row.kind == ProjectKind::Git && !row.display_path.is_empty() {
            let cid = row.repo_id.unwrap_or(0);
            Ok(Some(
                inspect_checkout_health(
                    sched,
                    &format!("repo:{cid}"),
                    Path::new(&row.display_path),
                    include_detail,
                    priority,
                    &cancel,
                )
                .await?,
            ))
        } else {
            Ok::<_, crate::error::AtlasError>(None)
        }
    };

    let (repo_health, checkout_health) = tokio::try_join!(repo_fut, checkout_fut)?;

    Ok(ProjectHealthBundle {
        project_id: row.project_id,
        repo_health,
        checkout_health,
    })
}

async fn estimate_projects_storage_impl(
    db_path: &Path,
    project_ids: &[String],
    cancel: CancellationToken,
) -> Result<StorageEstimate> {
    let db_p = db_path.to_path_buf();
    let ids = project_ids.to_vec();
    let rows = tokio::task::spawn_blocking(move || -> Result<_> {
        let conn = open_reader_db(&db_p)?;
        get_project_paths_for_plan(&conn, &ids)
    })
    .await
    .map_err(|e| crate::error::AtlasError::Platform(format!("load projects failed: {e}")))??;

    let mut input = SelectionSizingInput::default();
    for r in rows {
        if !r.display_path.is_empty() {
            input.project_roots.push(PathBuf::from(r.display_path));
        }
        if let Some(cd) = r.common_dir_path {
            input.repo_common_dirs.push(PathBuf::from(cd));
        }
    }
    tokio::task::spawn_blocking(move || estimate_selection_storage(&input, &cancel))
        .await
        .map_err(|e| crate::error::AtlasError::Platform(format!("sizing panicked: {e}")))
}
