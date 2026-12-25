pub mod executor;

use crate::error::{AtlasError, Result};
use crate::git::health::{
    CheckoutHealthReport, RepoHealthReport, inspect_checkout_health, inspect_repo_health,
};
use crate::git::probe::{
    GIT_MANIFEST_MAX_OUT, parse_for_each_ref_nul_records, push_safe_readonly_git_flags,
};
use crate::git::scheduler::{GitJobRequest, GitOpKey, GitScheduler};
use crate::model::{FileIdentity, LocationState, ProjectKind};
use crate::platform::path::display_name_from_path;
use crate::platform::{QuotaPriority, QuotaWeight, probe_location};
use crate::state::db::{now_unix_s, open_reader_db};
use crate::state::repo::{
    ActionItemRecord, ActionRunRecord, PlanRecord, get_plan_record, get_snapshot_for_plan,
};
use crate::state::writer::DbWriter;
use crate::storage::publish::pin_and_verify_output_dir;
use crate::storage::size::{SelectionSizingInput, StorageEstimate, estimate_selection_storage};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionKind {
    ExportDigest,
    ExportZip,
    ExportBundle,
}

impl ActionKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ExportDigest => "export_digest",
            Self::ExportZip => "export_zip",
            Self::ExportBundle => "export_bundle",
        }
    }

    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "export_digest" => Some(Self::ExportDigest),
            "export_zip" => Some(Self::ExportZip),
            "export_bundle" => Some(Self::ExportBundle),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DigestFormat {
    Markdown,
    Json,
    Both,
}

impl Default for DigestFormat {
    fn default() -> Self {
        Self::Markdown
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PlanPolicy {
    #[serde(default)]
    pub digest_format: DigestFormat,
    #[serde(default)]
    pub include_paths: bool,
    #[serde(default)]
    pub include_titles: bool,
    #[serde(default)]
    pub include_notes: bool,
    #[serde(default)]
    pub include_remotes: bool,
    #[serde(default)]
    pub user_summary: Option<String>,
    #[serde(default)]
    pub include_untracked: bool,
    #[serde(default)]
    pub include_sensitive_override: Vec<String>,
    #[serde(default)]
    pub selected_refs: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RedLightState {
    Hit,
    Clear,
    Unknown,
    Na,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedLight {
    pub state: RedLightState,
    pub evidence: String,
    pub observed_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FiveRedLights {
    pub dirty_tracked: RedLight,
    pub untracked: RedLight,
    pub ahead_of_upstream: RedLight,
    pub no_remote: RedLight,
    pub active_worktrees: RedLight,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LockedRef {
    pub refname: String,
    pub oid: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlannedTarget {
    pub project_id: String,
    pub project_name: String,
    pub project_kind: ProjectKind,
    pub git_detected: bool,
    pub git_trust: String,
    pub display_path: String,
    pub location_state: Option<LocationState>,
    pub root_identity: Option<FileIdentity>,
    #[serde(default)]
    pub common_identity: Option<FileIdentity>,
    #[serde(default)]
    pub gitdir_identity: Option<FileIdentity>,
    pub repo_id: Option<i64>,
    pub checkout_id: Option<i64>,
    pub common_dir_path: Option<String>,
    pub gitdir_path: Option<String>,
    pub is_worktree: bool,
    pub is_submodule: bool,
    pub red_lights: FiveRedLights,
    pub repo_health: Option<RepoHealthReport>,
    pub checkout_health: Option<CheckoutHealthReport>,
    pub locked_bundle_refs: Vec<LockedRef>,
    pub object_format: Option<String>,
    pub eligible: bool,
    pub ineligible_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutputDirBinding {
    pub output_dir: String,
    pub final_path: String,
    pub identity: Option<FileIdentity>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActionPlanSpec {
    pub plan_id: String,
    pub kind: ActionKind,
    pub at_revision: i64,
    pub created_s: i64,
    pub policy: PlanPolicy,
    pub output: Option<OutputDirBinding>,
    pub targets: Vec<PlannedTarget>,
    pub summary_red_lights: FiveRedLights,
    pub storage: StorageEstimate,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlanWithRun {
    pub plan: ActionPlanSpec,
    pub run: Option<ActionRunRecord>,
    pub items: Vec<ActionItemRecord>,
}

/// Verify an output parent directory by pinning its Win32 handle & enforcing containment checks.
pub fn verify_output_parent_dir(
    output_dir: &Path,
    forbidden_dirs: &[PathBuf],
) -> Result<OutputDirBinding> {
    let (_pinned, binding) = pin_and_verify_output_dir(output_dir, None, forbidden_dirs)?;
    Ok(binding)
}

/// Create and persist an immutable `ActionPlan` (Fixes P1-4, P1-5, P1-6, P1-16, P2-7!).
pub async fn create_action_plan(
    db_path: &Path,
    writer: &DbWriter,
    scheduler: Option<&GitScheduler>,
    kind: ActionKind,
    project_ids: &[String],
    policy: PlanPolicy,
    output_dir: Option<&Path>,
    cancel: &CancellationToken,
) -> Result<ActionPlanSpec> {
    if project_ids.is_empty() {
        return Err(AtlasError::InvalidArgument(
            "at least one project_id must be selected".to_string(),
        ));
    }

    let mut unique_ids = Vec::with_capacity(project_ids.len());
    let mut seen = HashSet::new();
    for pid in project_ids {
        if seen.insert(pid.clone()) {
            unique_ids.push(pid.clone());
        }
    }

    // Read `at_revision` AND every selected project row inside ONE consistent read snapshot (Fixes P2-7!).
    let db_p = db_path.to_path_buf();
    let ids_c = unique_ids.clone();
    let (at_revision, raw_projects) = tokio::task::spawn_blocking(move || -> Result<_> {
        let conn = open_reader_db(&db_p)?;
        get_snapshot_for_plan(&conn, &ids_c)
    })
    .await
    .map_err(|e| AtlasError::Platform(format!("plan load task panicked: {e}")))??;

    if raw_projects.len() != unique_ids.len() {
        let found: HashSet<&str> = raw_projects.iter().map(|p| p.project_id.as_str()).collect();
        let missing: Vec<&str> = unique_ids
            .iter()
            .map(String::as_str)
            .filter(|id| !found.contains(*id))
            .collect();
        return Err(AtlasError::NotFound(format!(
            "project(s) not found: {}",
            missing.join(", ")
        )));
    }

    let now_s = now_unix_s();
    let mut repo_health_cache: HashMap<i64, RepoHealthReport> = HashMap::new();
    let mut targets = Vec::with_capacity(raw_projects.len());
    let mut forbidden_dirs: Vec<PathBuf> = Vec::new();
    let mut sizing_input = SelectionSizingInput::default();
    let mut warnings = Vec::new();
    let mut incomplete_worktree_check = false;

    for rp in raw_projects {
        if cancel.is_cancelled() {
            return Err(AtlasError::Cancelled);
        }

        let root_path = PathBuf::from(&rp.display_path);
        let root_probe = if rp.display_path.is_empty() {
            None
        } else {
            Some(probe_location(&root_path, false))
        };

        if !rp.display_path.is_empty() {
            forbidden_dirs.push(root_path.clone());
            if root_probe
                .as_ref()
                .is_some_and(|p| p.state == LocationState::Present && p.is_dir)
            {
                sizing_input.project_roots.push(root_path.clone());
            }
        }
        if let Some(cd) = &rp.common_dir_path {
            let p = PathBuf::from(cd);
            forbidden_dirs.push(p.clone());
            sizing_input.repo_common_dirs.push(p);
        }
        if let Some(gd) = &rp.gitdir_path {
            forbidden_dirs.push(PathBuf::from(gd));
        }

        let repo_health = if let (Some(rid), Some(cd)) = (rp.repo_id, rp.common_dir_path.as_deref())
        {
            if let Some(sched) = scheduler {
                if let Some(cached) = repo_health_cache.get(&rid) {
                    if cached.git_status != "ok" || !cached.worktrees_complete {
                        incomplete_worktree_check = true;
                    }
                    Some(cached.clone())
                } else {
                    let rep = inspect_repo_health(
                        sched,
                        &format!("repo:{rid}"),
                        Path::new(cd),
                        QuotaPriority::Foreground,
                        cancel,
                    )
                    .await?;
                    // Flag incomplete worktree check whenever repo status is NOT ok OR worktrees_complete is false (Fixes Finding 10!).
                    if rep.git_status != "ok" || !rep.worktrees_complete {
                        incomplete_worktree_check = true;
                    }
                    for wt in &rep.worktrees {
                        forbidden_dirs.push(PathBuf::from(&wt.path));
                    }
                    repo_health_cache.insert(rid, rep.clone());
                    Some(rep)
                }
            } else {
                // Git scheduler unavailable for a Git repo -> cannot verify worktree containment! (Fixes Finding 10!)
                incomplete_worktree_check = true;
                None
            }
        } else {
            // Even when a Git-detected target lost its repo_id/common_dir (e.g. trust downgrade),
            // we CANNOT verify worktree containment for an output directory! (Fixes R3 Finding 10!)
            if rp.git_detected {
                incomplete_worktree_check = true;
            }
            None
        };

        let checkout_health = if let (Some(sched), Some(rid), true) = (
            scheduler,
            rp.repo_id,
            rp.kind == ProjectKind::Git && !rp.display_path.is_empty(),
        ) {
            Some(
                inspect_checkout_health(
                    sched,
                    &format!("repo:{rid}"),
                    &root_path,
                    false,
                    QuotaPriority::Foreground,
                    cancel,
                )
                .await?,
            )
        } else {
            None
        };

        let red_lights = compute_five_red_lights(
            rp.kind,
            rp.git_detected,
            &rp.git_trust,
            repo_health.as_ref(),
            checkout_health.as_ref(),
            now_s,
        );

        let mut locked_bundle_refs = Vec::new();
        let mut object_format = repo_health.as_ref().map(|r| r.object_format.clone());
        if kind == ActionKind::ExportBundle {
            if let Some(rh) = &repo_health {
                if rh.git_status == "ok" && !rh.is_shallow {
                    if let Some(cd) = rp.common_dir_path.as_deref() {
                        locked_bundle_refs = lock_bundle_refs_from_repo(
                            scheduler,
                            rp.repo_id.unwrap_or(0),
                            Path::new(cd),
                            &rh.object_format,
                            &policy.selected_refs,
                            cancel,
                        )
                        .await?;
                    }
                }
            }
        }

        // Verify current on-disk root, common_dir, and gitdir identities against persisted scan-time
        // FileIdentities (Fixes R3 Finding 8: NEVER adopt replacement identities!).
        let current_root_id = root_probe.as_ref().and_then(|p| p.identity);
        let root_identity_drifted = match (rp.persisted_root_identity, current_root_id) {
            (Some(persisted), Some(curr)) => persisted != curr,
            (Some(_), None) => true,
            _ => false,
        };
        let verified_root_identity = if root_identity_drifted {
            None
        } else {
            rp.persisted_root_identity.or(current_root_id)
        };

        let common_probe = rp
            .common_dir_path
            .as_deref()
            .map(|cd| probe_location(Path::new(cd), false));
        let current_common_id = common_probe.as_ref().and_then(|p| p.identity);
        let common_identity_drifted = match (rp.persisted_common_identity, current_common_id) {
            (Some(persisted), Some(curr)) => persisted != curr,
            (Some(_), None) => true,
            _ => false,
        };
        let verified_common_identity = if common_identity_drifted {
            None
        } else {
            rp.persisted_common_identity.or(current_common_id)
        };

        let gitdir_probe = rp
            .gitdir_path
            .as_deref()
            .map(|gd| probe_location(Path::new(gd), false));
        let current_gitdir_id = gitdir_probe.as_ref().and_then(|p| p.identity);
        let gitdir_identity_drifted = match (rp.persisted_gitdir_identity, current_gitdir_id) {
            (Some(persisted), Some(curr)) => persisted != curr,
            (Some(_), None) => true,
            _ => false,
        };
        let verified_gitdir_identity = if gitdir_identity_drifted {
            None
        } else {
            rp.persisted_gitdir_identity.or(current_gitdir_id)
        };

        let (mut eligible, mut ineligible_reason) = evaluate_target_eligibility(
            kind,
            rp.kind,
            rp.git_detected,
            &rp.git_trust,
            root_probe.as_ref().map(|p| p.state),
            repo_health.as_ref(),
            &locked_bundle_refs,
        );
        if eligible && kind != ActionKind::ExportDigest {
            if root_identity_drifted || common_identity_drifted || gitdir_identity_drifted {
                eligible = false;
                ineligible_reason = Some(
                    "project root or Git metadata physical identity changed since last scan; rescan before exporting"
                        .to_string(),
                );
            } else if kind == ActionKind::ExportZip && verified_root_identity.is_none() {
                eligible = false;
                ineligible_reason = Some(
                    "project root lacks a trustworthy FileId128 identity; refusing clean ZIP export"
                        .to_string(),
                );
            } else if kind == ActionKind::ExportZip
                && rp.kind == ProjectKind::Git
                && (verified_common_identity.is_none() || verified_gitdir_identity.is_none())
            {
                eligible = false;
                ineligible_reason = Some(
                    "Git repository metadata lacks a trustworthy FileId128 identity; refusing clean ZIP export"
                        .to_string(),
                );
            } else if kind == ActionKind::ExportBundle && verified_common_identity.is_none() {
                eligible = false;
                ineligible_reason = Some(
                    "Git common_dir lacks a trustworthy FileId128 identity; refusing bundle export"
                        .to_string(),
                );
            }
        }
        if !eligible {
            if let Some(reason) = &ineligible_reason {
                warnings.push(format!("{}: {}", rp.name, reason));
            }
        }
        if object_format.as_deref() == Some("unknown") {
            object_format = None;
        }

        targets.push(PlannedTarget {
            project_id: rp.project_id,
            project_name: if rp.name.is_empty() {
                display_name_from_path(&rp.display_path)
            } else {
                rp.name
            },
            project_kind: rp.kind,
            git_detected: rp.git_detected,
            git_trust: rp.git_trust,
            display_path: rp.display_path,
            location_state: root_probe.as_ref().map(|p| p.state).or(rp.location_state),
            root_identity: verified_root_identity,
            common_identity: verified_common_identity,
            gitdir_identity: verified_gitdir_identity,
            repo_id: rp.repo_id,
            checkout_id: rp.checkout_id,
            common_dir_path: rp.common_dir_path,
            gitdir_path: rp.gitdir_path,
            is_worktree: rp.is_worktree,
            is_submodule: rp.is_submodule,
            red_lights,
            repo_health,
            checkout_health,
            locked_bundle_refs,
            object_format,
            eligible,
            ineligible_reason,
        });
    }

    // Refuse to bind an output directory when a repository's worktree list could not be enumerated completely (Fixes P1-6!).
    let output_binding = match output_dir {
        Some(dir) => {
            if incomplete_worktree_check {
                return Err(AtlasError::Git(
                    "cannot verify output directory containment: git worktree list failed or truncated for a selected repository".to_string(),
                ));
            }
            Some(verify_output_parent_dir(dir, &forbidden_dirs)?)
        }
        None => None,
    };

    let cancel_c = cancel.clone();
    let storage =
        tokio::task::spawn_blocking(move || estimate_selection_storage(&sizing_input, &cancel_c))
            .await
            .map_err(|e| AtlasError::Platform(format!("storage estimator panicked: {e}")))?;
    if storage.cancelled {
        return Err(AtlasError::Cancelled);
    }

    let summary_red_lights = aggregate_red_lights(&targets, now_s);
    let plan_id = Uuid::new_v4().to_string();

    let spec = ActionPlanSpec {
        plan_id: plan_id.clone(),
        kind,
        at_revision,
        created_s: now_s,
        policy,
        output: output_binding,
        targets,
        summary_red_lights,
        storage,
        warnings,
    };

    let spec_json = serde_json::to_string(&spec)?;
    writer
        .create_plan(
            plan_id,
            kind.as_str().to_string(),
            at_revision,
            now_s,
            spec_json,
        )
        .await?;

    Ok(spec)
}

pub fn load_plan_with_run(db_path: &Path, plan_id: &str) -> Result<PlanWithRun> {
    let conn = open_reader_db(db_path)?;
    let (plan_rec, run_rec, items) = get_plan_record(&conn, plan_id)?;
    let plan: ActionPlanSpec = serde_json::from_str(&plan_rec.spec)?;
    Ok(PlanWithRun {
        plan,
        run: run_rec,
        items,
    })
}

pub fn list_plan_records(
    db_path: &Path,
    project_id: Option<&str>,
    limit: usize,
) -> Result<Vec<PlanRecord>> {
    let conn = open_reader_db(db_path)?;
    crate::state::repo::list_plans(&conn, project_id, limit)
}

/// Lock complete refs -> OIDs for bundle creation; HARD FAILS on error, truncation, or ANY
/// explicitly requested ref missing from the repository (Fixes P1-5!).
async fn lock_bundle_refs_from_repo(
    scheduler: Option<&GitScheduler>,
    repo_id: i64,
    common_dir: &Path,
    object_format: &str,
    selected_refs: &[String],
    cancel: &CancellationToken,
) -> Result<Vec<LockedRef>> {
    let Some(sched) = scheduler else {
        return Ok(Vec::new());
    };
    let vol_key = crate::platform::CrossProcessQuota::volume_key_for_path(common_dir);
    let mut args = Vec::new();
    push_safe_readonly_git_flags(&mut args);
    args.extend([
        "--git-dir".to_string(),
        common_dir.to_string_lossy().into_owned(),
        "for-each-ref".to_string(),
        "--format=%(refname)%00%(objectname)%00".to_string(),
        "refs/heads".to_string(),
        "refs/tags".to_string(),
    ]);
    let mut req = GitJobRequest::simple(
        GitOpKey {
            common_id: format!("repo:{repo_id}"),
            op: "bundle_lock_refs".to_string(),
            args: args.clone(),
        },
        args,
        vol_key,
        QuotaPriority::Foreground,
        QuotaWeight::Light,
        std::time::Duration::from_secs(15),
        cancel.clone(),
    );
    req.max_stdout_bytes = GIT_MANIFEST_MAX_OUT;
    let out = sched.execute(req).await?;
    if out.exit_code != 0 {
        return Err(AtlasError::Git(format!(
            "failed to enumerate bundle refs: {}",
            String::from_utf8_lossy(&out.stderr)
        )));
    }
    if out.stdout_truncated {
        return Err(AtlasError::Git(
            "git for-each-ref output exceeded manifest limit (truncated); refusing partial bundle plan".to_string(),
        ));
    }

    // Use shared strict NUL+LF framed parser validating exact OID hex lengths & zero remainder (Fixes Finding 9!).
    let parsed_refs = parse_for_each_ref_nul_records(&out.stdout, object_format)?;
    let filter: HashSet<&str> = selected_refs.iter().map(String::as_str).collect();
    let mut locked = Vec::new();
    let mut matched_requested: HashSet<String> = HashSet::new();
    for (refname, oid) in parsed_refs {
        if filter.is_empty() || filter.contains(refname.as_str()) {
            matched_requested.insert(refname.clone());
            locked.push(LockedRef { refname, oid });
        }
    }

    // Reject if ANY explicitly requested ref was not found (Fixes P1-5!).
    if !selected_refs.is_empty() {
        let missing: Vec<&str> = selected_refs
            .iter()
            .map(String::as_str)
            .filter(|r| !matched_requested.contains(*r))
            .collect();
        if !missing.is_empty() {
            return Err(AtlasError::InvalidArgument(format!(
                "requested bundle ref(s) not found in repository: {}",
                missing.join(", ")
            )));
        }
    }

    locked.sort_by(|a, b| a.refname.cmp(&b.refname));
    Ok(locked)
}

fn evaluate_target_eligibility(
    action: ActionKind,
    proj_kind: ProjectKind,
    git_detected: bool,
    git_trust: &str,
    loc_state: Option<LocationState>,
    repo_health: Option<&RepoHealthReport>,
    locked_refs: &[LockedRef],
) -> (bool, Option<String>) {
    match action {
        ActionKind::ExportDigest => (true, None),
        ActionKind::ExportZip => {
            if proj_kind == ProjectKind::Ghost {
                return (false, Some("ghost project does not exist on disk".to_string()));
            }
            if proj_kind == ProjectKind::Bare {
                return (
                    false,
                    Some("bare repository has no working tree (use export_bundle instead)".to_string()),
                );
            }
            // Loss of Git trust or unavailable Git MUST NOT silently widen ZIP into untracked directory walk (Fixes P1-4!).
            if git_detected && git_trust != "verified" {
                return (
                    false,
                    Some(format!(
                        "repository has Git marker with trust={git_trust}; refusing unverified directory ZIP fallback"
                    )),
                );
            }
            match loc_state {
                Some(LocationState::Present) => (true, None),
                Some(LocationState::Offline) => {
                    (false, Some("directory is an offline cloud placeholder".to_string()))
                }
                Some(other) => (
                    false,
                    Some(format!("directory state is {}", other.as_str())),
                ),
                None => (false, Some("directory location unknown".to_string())),
            }
        }
        ActionKind::ExportBundle => {
            if !matches!(proj_kind, ProjectKind::Git | ProjectKind::Bare) {
                return (false, Some("not a verified Git repository".to_string()));
            }
            match repo_health {
                None => (false, Some("git is unavailable".to_string())),
                Some(rh) if rh.git_status != "ok" => (
                    false,
                    Some(format!("repository git status is {}", rh.git_status)),
                ),
                Some(rh) if !rh.refs_complete => (
                    false,
                    Some("repository ref enumeration was incomplete".to_string()),
                ),
                Some(rh) if rh.is_shallow => (
                    false,
                    Some("shallow repository cannot produce a self-contained complete bundle".to_string()),
                ),
                Some(_) if locked_refs.is_empty() => (
                    false,
                    Some("repository has no refs/heads or refs/tags commits to bundle".to_string()),
                ),
                Some(_) => (true, None),
            }
        }
    }
}

/// Compute the exact 5 red lights per Spec §4.3 (Fixes P1-6 & P1-16!).
/// - Failed/truncated sub-queries ALWAYS yield `Unknown` (never authoritative `Clear` or `Hit`).
/// - `no_remote` evidence reports count-only (never leaks remote names into default Digest!).
pub fn compute_five_red_lights(
    kind: ProjectKind,
    git_detected: bool,
    git_trust: &str,
    repo: Option<&RepoHealthReport>,
    co: Option<&CheckoutHealthReport>,
    now_s: i64,
) -> FiveRedLights {
    if !git_detected && matches!(kind, ProjectKind::Directory | ProjectKind::Ghost) {
        let na = |ev: &str| RedLight {
            state: RedLightState::Na,
            evidence: ev.to_string(),
            observed_at: now_s,
        };
        return FiveRedLights {
            dirty_tracked: na("non_git_project"),
            untracked: na("non_git_project"),
            ahead_of_upstream: na("non_git_project"),
            no_remote: na("non_git_project"),
            active_worktrees: na("non_git_project"),
        };
    }

    if git_detected && git_trust != "verified" {
        let unk = || RedLight {
            state: RedLightState::Unknown,
            evidence: format!("git_trust_{git_trust}"),
            observed_at: now_s,
        };
        return FiveRedLights {
            dirty_tracked: unk(),
            untracked: unk(),
            ahead_of_upstream: unk(),
            no_remote: unk(),
            active_worktrees: unk(),
        };
    }

    let repo_ok = repo.filter(|r| r.git_status == "ok");
    let co_ok = co.filter(|c| c.git_status == "ok" && c.status_complete);

    let dirty_tracked = if kind == ProjectKind::Bare {
        RedLight {
            state: RedLightState::Na,
            evidence: "bare_repository_has_no_worktree".to_string(),
            observed_at: now_s,
        }
    } else if let Some(c) = co_ok {
        if c.dirty_tracked_count > 0 {
            RedLight {
                state: RedLightState::Hit,
                evidence: format!(
                    "{} dirty tracked entries (submodules dirty: {})",
                    c.dirty_tracked_count, c.submodule_dirty_count
                ),
                observed_at: c.observed_at,
            }
        } else {
            RedLight {
                state: RedLightState::Clear,
                evidence: "0 dirty tracked entries".to_string(),
                observed_at: c.observed_at,
            }
        }
    } else {
        RedLight {
            state: RedLightState::Unknown,
            evidence: co
                .map(|c| c.git_status.clone())
                .unwrap_or_else(|| "git_unavailable".to_string()),
            observed_at: now_s,
        }
    };

    let untracked = if kind == ProjectKind::Bare {
        RedLight {
            state: RedLightState::Na,
            evidence: "bare_repository_has_no_worktree".to_string(),
            observed_at: now_s,
        }
    } else if let Some(c) = co_ok {
        if c.untracked_count > 0 {
            RedLight {
                state: RedLightState::Hit,
                evidence: format!(
                    "{} untracked entries (mode={})",
                    c.untracked_count, c.untracked_mode
                ),
                observed_at: c.observed_at,
            }
        } else {
            RedLight {
                state: RedLightState::Clear,
                evidence: format!("0 untracked entries (mode={})", c.untracked_mode),
                observed_at: c.observed_at,
            }
        }
    } else {
        RedLight {
            state: RedLightState::Unknown,
            evidence: co
                .map(|c| c.git_status.clone())
                .unwrap_or_else(|| "git_unavailable".to_string()),
            observed_at: now_s,
        }
    };

    let ahead_of_upstream = if let Some(r) = repo_ok.filter(|r| r.refs_complete) {
        let mut ahead_count = 0usize;
        let mut unknown_up_count = 0usize;
        for br in &r.branches {
            match (br.upstream.as_deref(), br.upstream_ahead) {
                (Some(_), Some(a)) if a > 0 => ahead_count += 1,
                (None, _) | (Some(_), None) => unknown_up_count += 1,
                _ => {}
            }
        }
        if ahead_count > 0 {
            RedLight {
                state: RedLightState::Hit,
                evidence: format!("{ahead_count} local branch(es) ahead of upstream"),
                observed_at: r.observed_at,
            }
        } else if unknown_up_count > 0 || r.branches.is_empty() {
            RedLight {
                state: RedLightState::Unknown,
                evidence: if r.branches.is_empty() {
                    "no_local_branches".to_string()
                } else {
                    format!("{unknown_up_count} local branch(es) without active upstream")
                },
                observed_at: r.observed_at,
            }
        } else {
            RedLight {
                state: RedLightState::Clear,
                evidence: "all local branches synced with upstream".to_string(),
                observed_at: r.observed_at,
            }
        }
    } else {
        RedLight {
            state: RedLightState::Unknown,
            evidence: repo
                .map(|r| {
                    if !r.refs_complete && r.git_status == "ok" {
                        "refs_query_incomplete".to_string()
                    } else {
                        r.git_status.clone()
                    }
                })
                .unwrap_or_else(|| "git_unavailable".to_string()),
            observed_at: now_s,
        }
    };

    // Privacy-safe count-only remote evidence (Fixes P1-16 & P1-6!).
    let no_remote = if let Some(r) = repo_ok.filter(|r| r.remotes_complete) {
        if r.remotes.is_empty() {
            RedLight {
                state: RedLightState::Hit,
                evidence: "0 configured remotes".to_string(),
                observed_at: r.observed_at,
            }
        } else {
            RedLight {
                state: RedLightState::Clear,
                evidence: format!("{} configured remote(s)", r.remotes.len()),
                observed_at: r.observed_at,
            }
        }
    } else {
        RedLight {
            state: RedLightState::Unknown,
            evidence: repo
                .map(|r| {
                    if !r.remotes_complete && r.git_status == "ok" {
                        "remotes_query_incomplete".to_string()
                    } else {
                        r.git_status.clone()
                    }
                })
                .unwrap_or_else(|| "git_unavailable".to_string()),
            observed_at: now_s,
        }
    };

    let active_worktrees = if let Some(r) = repo_ok.filter(|r| r.worktrees_complete) {
        let linked_count = r
            .worktrees
            .iter()
            .filter(|w| !w.prunable && !w.bare)
            .count();
        let threshold = if kind == ProjectKind::Bare { 1 } else { 2 };
        if linked_count >= threshold {
            RedLight {
                state: RedLightState::Hit,
                evidence: format!("{linked_count} active worktree(s) attached to repo"),
                observed_at: r.observed_at,
            }
        } else {
            RedLight {
                state: RedLightState::Clear,
                evidence: format!("{linked_count} active worktree(s)"),
                observed_at: r.observed_at,
            }
        }
    } else {
        RedLight {
            state: RedLightState::Unknown,
            evidence: repo
                .map(|r| {
                    if !r.worktrees_complete && r.git_status == "ok" {
                        "worktrees_query_incomplete".to_string()
                    } else {
                        r.git_status.clone()
                    }
                })
                .unwrap_or_else(|| "git_unavailable".to_string()),
            observed_at: now_s,
        }
    };

    FiveRedLights {
        dirty_tracked,
        untracked,
        ahead_of_upstream,
        no_remote,
        active_worktrees,
    }
}

fn aggregate_red_lights(targets: &[PlannedTarget], now_s: i64) -> FiveRedLights {
    let agg = |extract: fn(&FiveRedLights) -> &RedLight| -> RedLight {
        let mut hits = 0usize;
        let mut unknowns = 0usize;
        let mut clears = 0usize;
        for t in targets {
            match extract(&t.red_lights).state {
                RedLightState::Hit => hits += 1,
                RedLightState::Unknown => unknowns += 1,
                RedLightState::Clear => clears += 1,
                RedLightState::Na => {}
            }
        }
        if hits > 0 {
            RedLight {
                state: RedLightState::Hit,
                evidence: format!("{hits} project(s) hit, {unknowns} unknown"),
                observed_at: now_s,
            }
        } else if unknowns > 0 {
            RedLight {
                state: RedLightState::Unknown,
                evidence: format!("{unknowns} project(s) unknown"),
                observed_at: now_s,
            }
        } else if clears > 0 {
            RedLight {
                state: RedLightState::Clear,
                evidence: format!("{clears} project(s) clear"),
                observed_at: now_s,
            }
        } else {
            RedLight {
                state: RedLightState::Na,
                evidence: "not applicable to selection".to_string(),
                observed_at: now_s,
            }
        }
    };

    FiveRedLights {
        dirty_tracked: agg(|r| &r.dirty_tracked),
        untracked: agg(|r| &r.untracked),
        ahead_of_upstream: agg(|r| &r.ahead_of_upstream),
        no_remote: agg(|r| &r.no_remote),
        active_worktrees: agg(|r| &r.active_worktrees),
    }
}
