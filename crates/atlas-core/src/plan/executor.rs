use crate::digest::{
    DIGEST_SCHEMA_VERSION, ProjectDigestDto, build_project_digest, write_and_verify_digest_locked,
};
use crate::error::{AtlasError, Result};
use crate::git::health::query_current_worktrees_checked;
use crate::git::scheduler::GitScheduler;
use crate::model::{FileIdentity, LocationState};
use crate::plan::{ActionKind, ActionPlanSpec, DigestFormat, load_plan_with_run};
use crate::platform::{
    BoundOutputDir, CrossProcessQuota, PinnedChildInspect, QuotaPriority,
    delete_child_under_pinned_dir_if_identity_matches, inspect_child_under_pinned_dir,
    probe_location,
};
use crate::state::db::{now_unix_s, open_reader_db};
use crate::state::repo::{get_plan_record, list_pending_runs};
use crate::state::writer::DbWriter;
use crate::storage::bundle_export::build_and_verify_git_bundle_locked;
use crate::storage::publish::{
    make_private_temp_filename, pin_and_verify_output_dir, publish_locked_no_overwrite,
    sanitize_filename_stem,
};
use crate::storage::zip_export::build_and_verify_clean_zip_locked;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActionExecutionResult {
    pub plan_id: String,
    pub run_id: String,
    pub state: String,
    pub items_succeeded: usize,
    pub items_failed: usize,
    pub items_unknown: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReconcileReport {
    pub runs_reconciled: usize,
    pub runs_skipped_active: usize,
    pub items_succeeded: usize,
    pub items_failed: usize,
    pub items_unknown: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecFaultHook {
    CrashAfterPublishBeforeReceipt,
    CrashBeforePublish,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PlannedItemIntent {
    run_id: String,
    plan_id: String,
    item_n: i64,
    kind: String,
    target_project_id: Option<String>,
    target_project_name: Option<String>,
    dest_file_name: String,
    dest_path: String,
    temp_file_name: String,
    temp_path: String,
    output_dir_identity: Option<FileIdentity>,
    format: Option<String>,
}

/// Execute an immutable `ActionPlan` by `plan_id` with:
/// - Cross-process per-run ownership lock (`try_acquire_run_lock`, Fixes P1-1!)
/// - Pinned Win32 `BoundOutputDir` handle verified against live worktrees (Fixes P0-2 & P1-6!)
/// - Exclusive staging (`CREATE_NEW` / exclusive subdir) + locked handle verification +
///   handle-bound no-replace publish (`SetFileInformationByHandle(FileRenameInfo)`, Fixes P0-1 & P0-2!)
/// - Single shared `ProjectDigestDto` across MD+JSON items (Fixes P2-6!)
/// - Preservation of `'publishing'` checkpoint if DB receipt write fails post-publish (Fixes P1-2!).
pub async fn execute_plan_with_hook(
    db_path: &Path,
    writer: &DbWriter,
    quota: &CrossProcessQuota,
    scheduler: Option<&GitScheduler>,
    plan_id: &str,
    cancel: &CancellationToken,
    fault_hook: Option<ExecFaultHook>,
) -> Result<ActionExecutionResult> {
    let loaded = load_plan_with_run(db_path, plan_id)?;
    if let Some(existing_run) = loaded.run {
        return Err(AtlasError::InvalidArgument(format!(
            "plan {plan_id} was already executed (run_id={}, state={})",
            existing_run.id, existing_run.state
        )));
    }
    let plan = loaded.plan;

    let output_binding = plan.output.as_ref().ok_or_else(|| {
        AtlasError::InvalidArgument(format!(
            "plan {plan_id} has no bound output directory; create a plan with an output directory"
        ))
    })?;

    // Collect LIVE current forbidden dirs including fresh `worktree list` (Fixes P1-6!).
    let forbidden_dirs = collect_live_forbidden_dirs(&plan, scheduler, cancel).await?;

    // Pin the output directory handle BEFORE staging and hold it open through ALL item publications (Fixes P0-2!).
    let (bound_dir, verified_binding) = pin_and_verify_output_dir(
        Path::new(&output_binding.output_dir),
        output_binding.identity,
        &forbidden_dirs,
    )?;

    let run_id = Uuid::new_v4().to_string();

    // Acquire cross-process per-run ownership lock BEFORE inserting `pending` so reconcile can NEVER race us (Fixes P1-1!).
    let _run_lock = quota.try_acquire_run_lock(&run_id)?.ok_or_else(|| {
        AtlasError::Platform(format!("failed to acquire run ownership lock for {run_id}"))
    })?;

    let intents = build_intents_for_plan(&plan, &run_id, &bound_dir, verified_binding.identity)?;
    if intents.is_empty() {
        return Err(AtlasError::InvalidArgument(
            "plan has 0 eligible items to execute".to_string(),
        ));
    }

    for intent in &intents {
        if !bound_dir.child_is_missing(&intent.dest_file_name)? {
            return Err(AtlasError::InvalidArgument(format!(
                "destination already exists; Atlas never overwrites existing files: {}",
                intent.dest_path
            )));
        }
    }

    // 1. Commit `action_runs(pending)` + `action_items(intent)` BEFORE writing any artifact!
    let intent_rows: Vec<(i64, String)> = intents
        .iter()
        .map(|it| Ok((it.item_n, serde_json::to_string(it)?)))
        .collect::<Result<Vec<_>>>()?;
    writer
        .begin_action_run(run_id.clone(), plan.plan_id.clone(), now_unix_s(), intent_rows)
        .await?;

    // Build ONE shared ProjectDigestDto for Digest runs so MD and JSON formats are 100% consistent (Fixes P2-6!).
    let shared_digest_dto: Option<ProjectDigestDto> = if plan.kind == ActionKind::ExportDigest {
        let db_p = db_path.to_path_buf();
        let plan_c = plan.clone();
        let run_c = run_id.clone();
        Some(
            tokio::task::spawn_blocking(move || build_project_digest(&db_p, &plan_c, &run_c))
                .await
                .map_err(|e| AtlasError::Platform(format!("digest build panicked: {e}")))??,
        )
    } else {
        None
    };

    // 2. Execute items sequentially while `bound_dir` & `_run_lock` stay pinned!
    let mut succeeded = 0usize;
    let mut failed = 0usize;
    let mut unknown = 0usize;

    for intent in &intents {
        if cancel.is_cancelled() {
            // Propagate durable item update failure OR 0-row transition instead of masking it (Fixes R3 Finding 5!).
            match writer
                .update_action_item_if(
                    run_id.clone(),
                    intent.item_n,
                    &["pending"],
                    "cancelled".to_string(),
                    Some(json!({ "reason": "cancelled_before_start" }).to_string()),
                )
                .await
            {
                Ok((true, _)) => {}
                Ok((false, _)) => {
                    tracing::error!(run_id = %run_id, item_n = intent.item_n, "cancelled item state transition affected 0 rows");
                    unknown += 1;
                }
                Err(e) => {
                    tracing::error!(run_id = %run_id, item_n = intent.item_n, error = %e, "failed to record cancelled item state");
                    unknown += 1;
                }
            }
            continue;
        }

        match execute_single_item(
            writer,
            scheduler,
            &plan,
            &bound_dir,
            shared_digest_dto.as_ref(),
            intent,
            cancel,
            fault_hook,
        )
        .await
        {
            ItemExecOutcome::Succeeded => {
                succeeded += 1;
            }
            ItemExecOutcome::PostPublishReceiptWriteFailed(err) => {
                // CRITICAL (Fixes P1-2!): Artifact was ALREADY published! DO NOT overwrite `'publishing'`
                // checkpoint with `'failed'` — leave run pending for `reconcile_pending_runs`!
                tracing::error!(
                    run_id = %run_id,
                    item_n = intent.item_n,
                    error = %err,
                    "published artifact succeeded on disk but DB receipt write failed; leaving checkpoint intact for reconciliation"
                );
                return Err(err);
            }
            ItemExecOutcome::SimulatedCrash(msg) => {
                return Err(AtlasError::Platform(msg));
            }
            ItemExecOutcome::Cancelled => {
                match writer
                    .update_action_item_if(
                        run_id.clone(),
                        intent.item_n,
                        &["pending", "publishing"],
                        "cancelled".to_string(),
                        Some(json!({ "reason": "cancelled" }).to_string()),
                    )
                    .await
                {
                    Ok((true, _)) => {}
                    Ok((false, _)) => {
                        tracing::error!(run_id = %run_id, item_n = intent.item_n, "cancelled item state transition affected 0 rows");
                        unknown += 1;
                    }
                    Err(e) => {
                        tracing::error!(run_id = %run_id, item_n = intent.item_n, error = %e, "failed to record cancelled item state");
                        unknown += 1;
                    }
                }
            }
            ItemExecOutcome::Failed(err) => {
                failed += 1;
                match writer
                    .update_action_item_if(
                        run_id.clone(),
                        intent.item_n,
                        &["pending", "publishing"],
                        "failed".to_string(),
                        Some(json!({ "error": err.to_string() }).to_string()),
                    )
                    .await
                {
                    Ok((true, _)) => {}
                    Ok((false, _)) => {
                        tracing::error!(run_id = %run_id, item_n = intent.item_n, "failed item state transition affected 0 rows");
                        unknown += 1;
                    }
                    Err(db_err) => {
                        tracing::error!(run_id = %run_id, item_n = intent.item_n, error = %db_err, "failed to record failed item state");
                        unknown += 1;
                    }
                }
            }
        }
    }

    // Derive terminal `action_runs.state` transactionally from durable `action_items` in SQLite (Fixes Finding 5!).
    let (_finalized, derived_state, _rev) = writer
        .finalize_action_run_from_items_if_pending(run_id.clone())
        .await?;

    Ok(ActionExecutionResult {
        plan_id: plan.plan_id,
        run_id,
        state: derived_state,
        items_succeeded: succeeded,
        items_failed: failed,
        items_unknown: unknown,
    })
}

enum ItemExecOutcome {
    Succeeded,
    PostPublishReceiptWriteFailed(AtlasError),
    SimulatedCrash(String),
    Cancelled,
    Failed(AtlasError),
}

#[allow(clippy::too_many_arguments)]
async fn execute_single_item(
    writer: &DbWriter,
    scheduler: Option<&GitScheduler>,
    plan: &ActionPlanSpec,
    bound_dir: &BoundOutputDir,
    shared_digest_dto: Option<&ProjectDigestDto>,
    intent: &PlannedItemIntent,
    cancel: &CancellationToken,
    fault_hook: Option<ExecFaultHook>,
) -> ItemExecOutcome {
    let build_res = match plan.kind {
        ActionKind::ExportDigest => {
            let Some(dto) = shared_digest_dto else {
                return ItemExecOutcome::Failed(AtlasError::Platform(
                    "missing shared digest DTO".to_string(),
                ));
            };
            let is_json = intent.format.as_deref() == Some("json");
            match write_and_verify_digest_locked(bound_dir, &intent.temp_file_name, dto, is_json) {
                Ok((staged, sha, bytes)) => Ok((
                    staged,
                    sha,
                    bytes,
                    json!({
                        "format": intent.format,
                        "schema_version": DIGEST_SCHEMA_VERSION,
                    }),
                )),
                Err(e) => Err(e),
            }
        }
        ActionKind::ExportZip => {
            let pid = intent.target_project_id.as_deref().unwrap_or("");
            let Some(target) = plan.targets.iter().find(|t| t.project_id == pid) else {
                return ItemExecOutcome::Failed(AtlasError::NotFound(format!(
                    "planned target {pid}"
                )));
            };
            match build_and_verify_clean_zip_locked(
                scheduler,
                target,
                &plan.policy,
                &intent.run_id,
                &plan.plan_id,
                bound_dir,
                &intent.temp_file_name,
                cancel,
            )
            .await
            {
                Ok((staged, res)) => {
                    let sha = res.zip_sha256.clone();
                    let bytes = res.zip_bytes;
                    match serde_json::to_value(res) {
                        Ok(v) => Ok((staged, sha, bytes, v)),
                        Err(e) => {
                            staged.delete_self();
                            Err(AtlasError::Json(e))
                        }
                    }
                }
                Err(e) => Err(e),
            }
        }
        ActionKind::ExportBundle => {
            let Some(sched) = scheduler else {
                return ItemExecOutcome::Failed(AtlasError::Git(
                    "git is unavailable for bundle export".to_string(),
                ));
            };
            let pid = intent.target_project_id.as_deref().unwrap_or("");
            let Some(target) = plan.targets.iter().find(|t| t.project_id == pid) else {
                return ItemExecOutcome::Failed(AtlasError::NotFound(format!(
                    "planned target {pid}"
                )));
            };
            match build_and_verify_git_bundle_locked(
                sched,
                target,
                bound_dir,
                &intent.temp_file_name,
                cancel,
            )
            .await
            {
                Ok((staged, res)) => {
                    let sha = res.bundle_sha256.clone();
                    let bytes = res.bundle_bytes;
                    match serde_json::to_value(res) {
                        Ok(v) => Ok((staged, sha, bytes, v)),
                        Err(e) => {
                            staged.delete_self();
                            Err(AtlasError::Json(e))
                        }
                    }
                }
                Err(e) => Err(e),
            }
        }
    };

    let (staged, verified_sha256, verified_bytes, extra_meta) = match build_res {
        Ok(tuple) => tuple,
        Err(AtlasError::Cancelled) => return ItemExecOutcome::Cancelled,
        Err(e) => return ItemExecOutcome::Failed(e),
    };

    // Exact FileIdentity read directly from the locked staging handle BEFORE publication!
    let temp_identity = staged.identity();

    // Pre-publish checkpoint in SQLite while `staged` handle stays locked (blocking ALL writes/renames!).
    let publishing_receipt = json!({
        "run_id": intent.run_id,
        "dest_path": intent.dest_path,
        "dest_file_name": intent.dest_file_name,
        "temp_file_name": intent.temp_file_name,
        "temp_path": intent.temp_path,
        "verified_sha256": verified_sha256,
        "verified_bytes": verified_bytes,
        "temp_identity": temp_identity,
        "output_dir_identity": bound_dir.identity(),
        "artifact": extra_meta,
    });
    // REQUIRE exactly 1 transitioned row (`Ok((true, _))`) before calling publish! (Fixes Finding 5!)
    match writer
        .update_action_item_if(
            intent.run_id.clone(),
            intent.item_n,
            &["pending"],
            "publishing".to_string(),
            Some(publishing_receipt.to_string()),
        )
        .await
    {
        Ok((true, _)) => {}
        Ok((false, _)) => {
            staged.delete_self();
            return ItemExecOutcome::Failed(AtlasError::Platform(
                "refusing to publish: pre-publish pending->publishing transition affected 0 rows"
                    .to_string(),
            ));
        }
        Err(e) => {
            staged.delete_self();
            return ItemExecOutcome::Failed(e);
        }
    }

    if fault_hook == Some(ExecFaultHook::CrashBeforePublish) && intent.item_n == 0 {
        // Deliberately drop handle WITHOUT deleting file to simulate hard kill before rename!
        drop(staged);
        return ItemExecOutcome::SimulatedCrash("SIMULATED_CRASH:before_publish".to_string());
    }

    // Handle-bound atomic NO-OVERWRITE publish directly into `bound_dir` (Fixes P0-2 & Finding 2!).
    let published_identity =
        match publish_locked_no_overwrite(staged, bound_dir, &intent.dest_file_name) {
            Ok(id) => id,
            Err(e) => {
                // Clean up strictly inside `bound_dir` by verified `temp_identity`!
                delete_child_under_pinned_dir_if_identity_matches(
                    bound_dir,
                    &intent.temp_file_name,
                    temp_identity,
                );
                return ItemExecOutcome::Failed(e);
            }
        };

    if fault_hook == Some(ExecFaultHook::CrashAfterPublishBeforeReceipt) && intent.item_n == 0 {
        return ItemExecOutcome::SimulatedCrash(
            "SIMULATED_CRASH:after_publish_before_receipt".to_string(),
        );
    }

    // Commit final success receipt! If THIS DB write fails, preserve `'publishing'` checkpoint (Fixes P1-2!).
    let final_receipt = json!({
        "run_id": intent.run_id,
        "dest_path": intent.dest_path,
        "verified_sha256": verified_sha256,
        "verified_bytes": verified_bytes,
        "temp_identity": temp_identity,
        "published_identity": published_identity,
        "output_dir_identity": bound_dir.identity(),
        "reconciled": false,
        "artifact": extra_meta,
    });
    match writer
        .update_action_item_if(
            intent.run_id.clone(),
            intent.item_n,
            &["publishing"],
            "succeeded".to_string(),
            Some(final_receipt.to_string()),
        )
        .await
    {
        Ok((true, _)) => ItemExecOutcome::Succeeded,
        Ok((false, _)) => ItemExecOutcome::PostPublishReceiptWriteFailed(AtlasError::Platform(
            "action item state changed unexpectedly after publication".to_string(),
        )),
        Err(e) => ItemExecOutcome::PostPublishReceiptWriteFailed(e),
    }
}

/// Reconcile any interrupted `action_runs` in `state='pending'` safely across processes (Fixes P1-1 & P1-2!).
///
/// Safety guarantees:
/// - Acquires cross-process `RunOwnershipLock` per pending run; skips any run still owned by a live executor!
/// - Re-reads item state AFTER acquiring the run lock; uses conditional DB transitions!
/// - Verifies bound output directory identity before certifying any publication!
/// - Requires positive `(FileId128 + SHA-256 + byte_length)` proof for `'succeeded'`!
/// - Requires positive `LocationState::Missing` for `'failed'` (ambiguous `Offline`/`Inaccessible`/`Unresolved`
///   marks `'unknown'` and preserves the checkpoint)!
/// - Cleans up orphaned staging files ONLY when their current `FileIdentity` matches `temp_identity`!
pub async fn reconcile_pending_runs(
    db_path: &Path,
    writer: &DbWriter,
    quota: &CrossProcessQuota,
) -> Result<ReconcileReport> {
    let db_p = db_path.to_path_buf();
    let pending = tokio::task::spawn_blocking(move || -> Result<_> {
        let conn = open_reader_db(&db_p)?;
        list_pending_runs(&conn)
    })
    .await
    .map_err(|e| AtlasError::Platform(format!("reconcile load panicked: {e}")))??;

    let mut report = ReconcileReport {
        runs_reconciled: 0,
        runs_skipped_active: 0,
        items_succeeded: 0,
        items_failed: 0,
        items_unknown: 0,
    };

    for (run, _stale_items) in pending {
        // 1. Acquire cross-process per-run ownership lock! If held by a live executor -> SKIP! (Fixes P1-1)
        let Some(_run_lock) = quota.try_acquire_run_lock(&run.id)? else {
            report.runs_skipped_active += 1;
            continue;
        };

        // 2. Re-read current run & item state AFTER acquiring the lock!
        let db_p2 = db_path.to_path_buf();
        let plan_id = run.plan.clone();
        let (plan_rec, fresh_run, items) = tokio::task::spawn_blocking(move || -> Result<_> {
            let conn = open_reader_db(&db_p2)?;
            get_plan_record(&conn, &plan_id)
        })
        .await
        .map_err(|e| AtlasError::Platform(format!("reconcile reload panicked: {e}")))??;

        if fresh_run.as_ref().map(|r| r.state.as_str()) != Some("pending") {
            continue;
        }
        let plan_spec: Option<ActionPlanSpec> = serde_json::from_str(&plan_rec.spec).ok();
        let expected_out_binding = plan_spec.as_ref().and_then(|p| p.output.clone());

        // Pin the bound output directory handle ONCE for the entire reconciliation of this run
        // so parent identity CANNOT change between child lookup, hashing, Missing check, and cleanup (Fixes Finding 6!).
        let pinned_out_dir = match &expected_out_binding {
            Some(b) => match b.identity {
                Some(exp_id) => BoundOutputDir::open_and_pin(Path::new(&b.output_dir), Some(exp_id)).ok(),
                None => None,
            },
            None => None,
        };

        for item in items {
            match item.state.as_str() {
                "succeeded" | "failed" | "cancelled" | "unknown" => continue,
                _ => {}
            }

            let dest_path_s = item
                .intent
                .get("dest_path")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let dest_file_name = item
                .intent
                .get("dest_file_name")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let temp_file_name = item
                .receipt
                .as_ref()
                .and_then(|r| r.get("temp_file_name"))
                .and_then(|v| v.as_str())
                .or_else(|| item.intent.get("temp_file_name").and_then(|v| v.as_str()))
                .unwrap_or("");

            let expected_sha = item
                .receipt
                .as_ref()
                .and_then(|r| r.get("verified_sha256"))
                .and_then(|v| v.as_str())
                .map(ToOwned::to_owned);
            let expected_bytes = item
                .receipt
                .as_ref()
                .and_then(|r| r.get("verified_bytes"))
                .and_then(|v| v.as_u64());
            let expected_id: Option<FileIdentity> = item
                .receipt
                .as_ref()
                .and_then(|r| r.get("temp_identity"))
                .and_then(|v| serde_json::from_value(v.clone()).ok());

            // If the bound output directory itself could not be pinned with its exact planned identity -> `unknown`!
            let Some(bound_dir) = pinned_out_dir.as_ref() else {
                let mut receipt = item.receipt.clone().unwrap_or_else(|| json!({}));
                if let Some(obj) = receipt.as_object_mut() {
                    obj.insert("reconciled".to_string(), json!(true));
                    obj.insert(
                        "reason".to_string(),
                        json!("bound_output_directory_unavailable_or_changed"),
                    );
                }
                writer
                    .update_action_item_if(
                        run.id.clone(),
                        item.n,
                        &["pending", "publishing"],
                        "unknown".to_string(),
                        Some(receipt.to_string()),
                    )
                    .await?;
                report.items_unknown += 1;
                continue;
            };

            // Inspect destination directly under the pinned parent using ONE open handle
            // (identity + attributes + exact length + SHA-256 come from the EXACT SAME object, Fixes Finding 6!).
            let inspected = match inspect_child_under_pinned_dir(bound_dir, dest_file_name) {
                Ok(v) => v,
                Err(e) => PinnedChildInspect::Ambiguous(format!("invalid_dest_name:{e}")),
            };

            match inspected {
                PinnedChildInspect::RegularFile {
                    identity: actual_id,
                    bytes: actual_bytes,
                    sha256: actual_sha,
                } => {
                    let proven = match (expected_id, &expected_sha, expected_bytes) {
                        (Some(eid), Some(exp_sha), Some(exp_len)) => {
                            eid == actual_id && exp_sha == &actual_sha && exp_len == actual_bytes
                        }
                        _ => false,
                    };

                    if proven {
                        let mut receipt = item.receipt.clone().unwrap_or_else(|| json!({}));
                        if let Some(obj) = receipt.as_object_mut() {
                            obj.insert("reconciled".to_string(), json!(true));
                            obj.insert("published_identity".to_string(), json!(actual_id));
                            obj.insert("reconciled_sha256".to_string(), json!(actual_sha));
                            obj.insert("reconciled_bytes".to_string(), json!(actual_bytes));
                        }
                        writer
                            .update_action_item_if(
                                run.id.clone(),
                                item.n,
                                &["pending", "publishing"],
                                "succeeded".to_string(),
                                Some(receipt.to_string()),
                            )
                            .await?;
                        report.items_succeeded += 1;
                    } else {
                        let mut receipt = item.receipt.clone().unwrap_or_else(|| json!({}));
                        if let Some(obj) = receipt.as_object_mut() {
                            obj.insert("reconciled".to_string(), json!(true));
                            obj.insert(
                                "reason".to_string(),
                                json!("destination_exists_unproven_ownership"),
                            );
                            obj.insert("actual_identity".to_string(), json!(actual_id));
                            obj.insert(
                                "actual".to_string(),
                                json!({ "sha256": actual_sha, "bytes": actual_bytes }),
                            );
                        }
                        writer
                            .update_action_item_if(
                                run.id.clone(),
                                item.n,
                                &["pending", "publishing"],
                                "unknown".to_string(),
                                Some(receipt.to_string()),
                            )
                            .await?;
                        report.items_unknown += 1;
                    }
                }
                PinnedChildInspect::Missing => {
                    // Positive absence proven directly under pinned parent -> clean up ONLY our
                    // verified staging object directly under pinned parent (Fixes P0-1 & Finding 6!).
                    if let Some(eid) = expected_id {
                        if !temp_file_name.is_empty() {
                            delete_child_under_pinned_dir_if_identity_matches(
                                bound_dir,
                                temp_file_name,
                                eid,
                            );
                        }
                    }
                    let receipt = json!({
                        "reconciled": true,
                        "reason": "interrupted_before_publish",
                        "dest_path": dest_path_s,
                    });
                    writer
                        .update_action_item_if(
                            run.id.clone(),
                            item.n,
                            &["pending", "publishing"],
                            "failed".to_string(),
                            Some(receipt.to_string()),
                        )
                        .await?;
                    report.items_failed += 1;
                }
                PinnedChildInspect::Ambiguous(reason) => {
                    let mut receipt = item.receipt.clone().unwrap_or_else(|| json!({}));
                    if let Some(obj) = receipt.as_object_mut() {
                        obj.insert("reconciled".to_string(), json!(true));
                        obj.insert(
                            "reason".to_string(),
                            json!(format!("ambiguous_destination_state:{reason}")),
                        );
                    }
                    writer
                        .update_action_item_if(
                            run.id.clone(),
                            item.n,
                            &["pending", "publishing"],
                            "unknown".to_string(),
                            Some(receipt.to_string()),
                        )
                        .await?;
                    report.items_unknown += 1;
                }
            }
        }

        // Derive reconciled run state transactionally from durable item rows in SQLite (Fixes Finding 5!).
        let (finalized, _derived_state, _rev) = writer
            .finalize_action_run_from_items_if_pending(run.id.clone())
            .await?;
        if finalized {
            report.runs_reconciled += 1;
        }
    }

    Ok(report)
}

async fn collect_live_forbidden_dirs(
    plan: &ActionPlanSpec,
    scheduler: Option<&GitScheduler>,
    cancel: &CancellationToken,
) -> Result<Vec<PathBuf>> {
    let mut dirs = Vec::new();
    let mut checked_commons: HashSet<String> = HashSet::new();

    for t in &plan.targets {
        if !t.display_path.is_empty() {
            dirs.push(PathBuf::from(&t.display_path));
        }
        if let Some(cd) = &t.common_dir_path {
            dirs.push(PathBuf::from(cd));
            // Re-query LIVE complete worktree set at execution time; NEVER fall back to stale saved
            // worktrees if Git is unavailable! (Fixes P1-6 & Finding 10!)
            if checked_commons.insert(cd.clone()) {
                let sched = scheduler.ok_or_else(|| {
                    AtlasError::Git(format!(
                        "cannot verify live worktree containment for {cd}: git is unavailable"
                    ))
                })?;
                let wts = query_current_worktrees_checked(
                    sched,
                    &format!("exec_wt:{}", t.project_id),
                    Path::new(cd),
                    QuotaPriority::Foreground,
                    cancel,
                )
                .await?;
                for wt in wts {
                    dirs.push(PathBuf::from(wt.path));
                }
            }
        } else if t.git_detected {
            // A trust-downgraded Git target still has `git_detected=true` without `common_dir_path`;
            // refusing execution ensures it can NEVER bypass worktree exclusion! (Fixes R3 Finding 10!)
            return Err(AtlasError::Git(format!(
                "cannot verify live worktree containment for git-detected project {}: missing verified common_dir",
                t.project_id
            )));
        } else if !t.display_path.is_empty() {
            // Even for a target planned as a plain non-Git directory, verify it did NOT become a Git
            // or bare repository after planning (which could attach a linked worktree at the output dir!
            // Fixes R4 Finding 10!).
            let root = Path::new(&t.display_path);
            let dg = probe_location(&root.join(".git"), false);
            if dg.state != LocationState::Missing {
                return Err(AtlasError::Git(format!(
                    "directory {} acquired a .git marker (state={:?}) after planning; rescan and replan to verify worktree containment",
                    t.display_path, dg.state
                )));
            }
            let head = probe_location(&root.join("HEAD"), false);
            let objs = probe_location(&root.join("objects"), false);
            let refs = probe_location(&root.join("refs"), false);
            if head.state != LocationState::Missing
                && (objs.state != LocationState::Missing || refs.state != LocationState::Missing)
            {
                return Err(AtlasError::Git(format!(
                    "directory {} appears to have become a bare Git repository after planning; rescan and replan to verify worktree containment",
                    t.display_path
                )));
            }
        }
        if let Some(gd) = &t.gitdir_path {
            dirs.push(PathBuf::from(gd));
        }
    }
    Ok(dirs)
}

fn build_intents_for_plan(
    plan: &ActionPlanSpec,
    run_id: &str,
    bound_dir: &BoundOutputDir,
    output_dir_identity: Option<FileIdentity>,
) -> Result<Vec<PlannedItemIntent>> {
    let plan_short = &plan.plan_id[..plan.plan_id.len().min(8)];
    let out_dir = bound_dir.dir_path();
    let mut out = Vec::new();

    match plan.kind {
        ActionKind::ExportDigest => {
            let formats: Vec<(&str, &str)> = match plan.policy.digest_format {
                DigestFormat::Markdown => vec![("markdown", "md")],
                DigestFormat::Json => vec![("json", "json")],
                DigestFormat::Both => vec![("markdown", "md"), ("json", "json")],
            };
            for (idx, (fmt, ext)) in formats.into_iter().enumerate() {
                let n = idx as i64;
                let dest_file_name = format!("atlas-digest-{plan_short}.{ext}");
                let temp_file_name = make_private_temp_filename(run_id, n, ext);
                out.push(PlannedItemIntent {
                    run_id: run_id.to_string(),
                    plan_id: plan.plan_id.clone(),
                    item_n: n,
                    kind: plan.kind.as_str().to_string(),
                    target_project_id: None,
                    target_project_name: None,
                    dest_path: out_dir.join(&dest_file_name).to_string_lossy().into_owned(),
                    dest_file_name,
                    temp_path: out_dir.join(&temp_file_name).to_string_lossy().into_owned(),
                    temp_file_name,
                    output_dir_identity,
                    format: Some(fmt.to_string()),
                });
            }
        }
        ActionKind::ExportZip => {
            for (idx, t) in plan.targets.iter().filter(|t| t.eligible).enumerate() {
                let n = idx as i64;
                let stem = sanitize_filename_stem(&t.project_name);
                let pid_short = &t.project_id[..t.project_id.len().min(8)];
                let dest_file_name = format!("{stem}-{pid_short}-{plan_short}.zip");
                let temp_file_name = make_private_temp_filename(run_id, n, "zip");
                out.push(PlannedItemIntent {
                    run_id: run_id.to_string(),
                    plan_id: plan.plan_id.clone(),
                    item_n: n,
                    kind: plan.kind.as_str().to_string(),
                    target_project_id: Some(t.project_id.clone()),
                    target_project_name: Some(t.project_name.clone()),
                    dest_path: out_dir.join(&dest_file_name).to_string_lossy().into_owned(),
                    dest_file_name,
                    temp_path: out_dir.join(&temp_file_name).to_string_lossy().into_owned(),
                    temp_file_name,
                    output_dir_identity,
                    format: Some("zip".to_string()),
                });
            }
        }
        ActionKind::ExportBundle => {
            for (idx, t) in plan.targets.iter().filter(|t| t.eligible).enumerate() {
                let n = idx as i64;
                let stem = sanitize_filename_stem(&t.project_name);
                let pid_short = &t.project_id[..t.project_id.len().min(8)];
                let dest_file_name = format!("{stem}-{pid_short}-{plan_short}.bundle");
                let temp_file_name = make_private_temp_filename(run_id, n, "bundle");
                out.push(PlannedItemIntent {
                    run_id: run_id.to_string(),
                    plan_id: plan.plan_id.clone(),
                    item_n: n,
                    kind: plan.kind.as_str().to_string(),
                    target_project_id: Some(t.project_id.clone()),
                    target_project_name: Some(t.project_name.clone()),
                    dest_path: out_dir.join(&dest_file_name).to_string_lossy().into_owned(),
                    dest_file_name,
                    temp_path: out_dir.join(&temp_file_name).to_string_lossy().into_owned(),
                    temp_file_name,
                    output_dir_identity,
                    format: Some("bundle".to_string()),
                });
            }
        }
    }

    Ok(out)
}
