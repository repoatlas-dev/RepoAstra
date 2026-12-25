use crate::error::{AtlasError, Result};
use crate::git::probe::{
    GIT_MANIFEST_MAX_OUT, gate_git_metadata_before_git, parse_for_each_ref_nul_records,
    push_safe_readonly_git_flags,
};
use crate::git::scheduler::{GitJobRequest, GitOpKey, GitScheduler};
use crate::model::LocationState;
use crate::plan::{LockedRef, PlannedTarget};
use crate::platform::{
    BoundOutputDir, CrossProcessQuota, ExclusiveTempDir, LockedStagingFile, ProcessOutput,
    QuotaPriority, QuotaWeight, enumerate_dir, probe_location,
};
use crate::storage::publish::hash_open_file_from_start;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::File;
use std::path::Path;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

const BUNDLE_TIMEOUT: Duration = Duration::from_secs(120);
const VERIFY_TIMEOUT: Duration = Duration::from_secs(120);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleBuildResult {
    pub bundle_sha256: String,
    pub bundle_bytes: u64,
    pub object_format: String,
    pub verified_ref_count: usize,
    pub verified_refs: Vec<LockedRef>,
    pub fsck_passed: bool,
    pub not_covered: Vec<String>,
}

/// Build an out-of-repo self-contained `git bundle` by streaming `git bundle create -` directly
/// into an Atlas-owned `LockedStagingFile` (`CREATE_NEW`, `FILE_SHARE_READ` ONLY — ZERO staging
/// subdir, ZERO `remove_dir_all` inside `bound_dir`), independently reopening it via
/// `VOLUME_NAME_GUID` + `FileId128` verification, and feeding that EXACT verified open handle
/// directly as Win32 `hStdInput` into `git bundle list-heads -`, `bundle verify -`, and
/// `bundle unbundle -` inside a pinned `ExclusiveTempDir` empty bare repository (ZERO DOS path
/// indirection for the staged bundle! Fixes R3 P0 Finding 2, Finding 8, Finding 9, Finding 11!).
pub async fn build_and_verify_git_bundle_locked(
    scheduler: &GitScheduler,
    target: &PlannedTarget,
    bound_dir: &BoundOutputDir,
    temp_name: &str,
    cancel: &CancellationToken,
) -> Result<(LockedStagingFile, BundleBuildResult)> {
    if cancel.is_cancelled() {
        return Err(AtlasError::Cancelled);
    }

    let common_dir_s = target.common_dir_path.as_deref().ok_or_else(|| {
        AtlasError::InvalidArgument(format!(
            "project {} has no verified git common_dir",
            target.project_id
        ))
    })?;
    let expected_common_id = target.common_identity.ok_or_else(|| {
        AtlasError::InvalidArgument(format!(
            "project {} lacks verified git common_dir FileId128 identity in plan",
            target.project_id
        ))
    })?;
    let common_dir = Path::new(common_dir_s);

    let probe = probe_location(common_dir, false);
    if probe.is_cloud_placeholder
        || probe.is_reparse_point
        || probe.state != LocationState::Present
        || !probe.is_dir
    {
        return Err(AtlasError::InvalidArgument(format!(
            "git common_dir is not accessible/present: {common_dir_s}"
        )));
    }
    if probe.identity != Some(expected_common_id) {
        return Err(AtlasError::InvalidArgument(format!(
            "git common_dir physical identity changed since plan creation: {common_dir_s}"
        )));
    }
    if let Err(reason) = gate_git_metadata_before_git(common_dir, true) {
        return Err(AtlasError::InvalidArgument(format!(
            "git common_dir failed metadata gate ({reason}): {common_dir_s}"
        )));
    }
    // Also verify planned root & gitdir identities when present so checkout/repo retargeting is caught (Fixes R4 Finding 8!).
    if let (Some(exp_rid), false) = (target.root_identity, target.display_path.is_empty()) {
        let rp = probe_location(Path::new(&target.display_path), false);
        if rp.state != LocationState::Present
            || !rp.is_dir
            || rp.is_reparse_point
            || rp.is_cloud_placeholder
            || rp.identity != Some(exp_rid)
        {
            return Err(AtlasError::InvalidArgument(format!(
                "source project root physical identity changed since plan creation: {}",
                target.display_path
            )));
        }
    }
    if let (Some(gd), Some(exp_gid)) = (target.gitdir_path.as_deref(), target.gitdir_identity) {
        let gp = probe_location(Path::new(gd), false);
        if gp.state != LocationState::Present
            || !gp.is_dir
            || gp.is_reparse_point
            || gp.is_cloud_placeholder
            || gp.identity != Some(exp_gid)
        {
            return Err(AtlasError::InvalidArgument(format!(
                "source gitdir physical identity changed since plan creation: {gd}"
            )));
        }
    }
    if target.locked_bundle_refs.is_empty() {
        return Err(AtlasError::InvalidArgument(
            "plan has 0 locked refs to bundle".to_string(),
        ));
    }

    let expected_format = target
        .object_format
        .clone()
        .unwrap_or_else(|| "sha1".to_string());
    let vol_key = CrossProcessQuota::volume_key_for_path(common_dir);
    let repo_key = format!("bundle:{}", target.project_id);

    // 1. Pre-check non-shallow & object format with safe readonly flags + GIT_NO_LAZY_FETCH=1.
    let mut meta_args = Vec::new();
    push_safe_readonly_git_flags(&mut meta_args);
    meta_args.extend([
        "-C".to_string(),
        common_dir_s.to_string(),
        "rev-parse".to_string(),
        "--is-shallow-repository".to_string(),
        "--show-object-format".to_string(),
    ]);
    let mut meta_req = GitJobRequest::simple(
        GitOpKey {
            common_id: repo_key.clone(),
            op: "bundle_precheck".to_string(),
            args: meta_args.clone(),
        },
        meta_args,
        vol_key.clone(),
        QuotaPriority::Foreground,
        QuotaWeight::Light,
        Duration::from_secs(10),
        cancel.clone(),
    );
    if let Some(parent) = common_dir.parent() {
        meta_req.env_extra.insert(
            "GIT_CEILING_DIRECTORIES".to_string(),
            parent.to_string_lossy().into_owned(),
        );
    }
    let meta_out = scheduler.execute(meta_req).await?;
    if meta_out.exit_code != 0 {
        return Err(AtlasError::Git(format!(
            "bundle precheck rev-parse failed: {}",
            String::from_utf8_lossy(&meta_out.stderr)
        )));
    }
    let meta_lines: Vec<&str> = std::str::from_utf8(&meta_out.stdout)
        .unwrap_or("")
        .lines()
        .map(str::trim)
        .collect();
    if meta_lines
        .first()
        .is_some_and(|s| s.eq_ignore_ascii_case("true"))
    {
        return Err(AtlasError::InvalidArgument(
            "shallow repository cannot produce a self-contained complete bundle".to_string(),
        ));
    }
    let actual_format = meta_lines
        .get(1)
        .filter(|s| !s.is_empty())
        .map(|s| (*s).to_string())
        .unwrap_or_else(|| "sha1".to_string());
    if actual_format != expected_format {
        return Err(AtlasError::InvalidArgument(format!(
            "repository object format changed: planned {expected_format}, actual {actual_format}"
        )));
    }

    // Re-verify locked refs -> OIDs match live repository via strict NUL+LF framed parser (Fixes Finding 9!).
    let live_refs =
        read_refs_map_complete(scheduler, &repo_key, common_dir, &actual_format, false, cancel)
            .await?;
    let mut expected_map: BTreeMap<String, String> = BTreeMap::new();
    for lr in &target.locked_bundle_refs {
        if lr.refname.starts_with('^') || lr.refname.contains("..") || lr.refname.starts_with('-') {
            return Err(AtlasError::InvalidArgument(format!(
                "invalid refname in bundle plan: {}",
                lr.refname
            )));
        }
        match live_refs.get(&lr.refname) {
            Some(live_oid) if live_oid == &lr.oid => {
                expected_map.insert(lr.refname.clone(), lr.oid.clone());
            }
            Some(live_oid) => {
                return Err(AtlasError::InvalidArgument(format!(
                    "ref {} moved since plan creation (planned {}, live {}); create a new plan",
                    lr.refname, lr.oid, live_oid
                )));
            }
            None => {
                return Err(AtlasError::InvalidArgument(format!(
                    "ref {} disappeared since plan creation; create a new plan",
                    lr.refname
                )));
            }
        }
    }

    // 2. Exclusively create an Atlas-owned `LockedStagingFile` directly inside `bound_dir`
    //    (`CREATE_NEW` + `FILE_SHARE_READ` ONLY — ZERO staging subdir, ZERO `remove_dir_all`!).
    let mut staged = LockedStagingFile::create_exclusive(bound_dir, temp_name)?;

    // Stream `git bundle create - <refs...>` binary stdout directly into our locked file handle
    // under a Foreground Heavy quota slot!
    let mut create_args = Vec::new();
    push_safe_readonly_git_flags(&mut create_args);
    create_args.extend([
        "--git-dir".to_string(),
        common_dir_s.to_string(),
        "bundle".to_string(),
        "create".to_string(),
        "-".to_string(),
    ]);
    for lr in &target.locked_bundle_refs {
        create_args.push(lr.refname.clone());
    }

    let runner = scheduler.runner().clone();
    let quota = scheduler.quota().clone();
    let cancel_c = cancel.clone();
    let sink_file = match staged.file().try_clone() {
        Ok(f) => f,
        Err(e) => {
            staged.delete_self();
            return Err(AtlasError::Io(e));
        }
    };
    let stream_res = tokio::task::spawn_blocking(move || -> Result<()> {
        let _lease = loop {
            if cancel_c.is_cancelled() {
                return Err(AtlasError::Cancelled);
            }
            match quota.try_acquire(QuotaPriority::Foreground, &vol_key, QuotaWeight::Heavy)? {
                Some(l) => break l,
                None => std::thread::sleep(Duration::from_millis(20)),
            }
        };
        let out = runner.run_git_stdout_to_file(
            &create_args,
            None,
            &BTreeMap::new(),
            BUNDLE_TIMEOUT,
            &sink_file,
            &cancel_c,
        )?;
        if out.exit_code != 0 {
            return Err(AtlasError::Git(format!(
                "git bundle create - failed: {}",
                String::from_utf8_lossy(&out.stderr)
            )));
        }
        if out.stdout_bytes == 0 {
            return Err(AtlasError::Git(
                "git bundle create - produced 0 bytes".to_string(),
            ));
        }
        Ok(())
    })
    .await
    .map_err(|e| AtlasError::Platform(format!("bundle stream task panicked: {e}")))?;

    if let Err(e) = stream_res {
        staged.delete_self();
        return Err(e);
    }
    if let Err(e) = staged.file_mut().sync_all() {
        staged.delete_self();
        return Err(AtlasError::Io(e));
    }

    // 3. Independently reopen `temp_name` via `bound_dir`'s `VOLUME_NAME_GUID` path and prove
    //    `FileId128 == staged.identity()` while `staged` holds `FILE_SHARE_READ` ONLY.
    //    Then feed THAT EXACT open handle directly into Git via Win32 `hStdInput` (`-`) —
    //    Git NEVER opens a DOS path for the staged bundle! (Fixes R3 P0 Finding 2!)
    let mut reopened = match staged.reopen_readonly_verified(bound_dir, temp_name) {
        Ok(f) => f,
        Err(e) => {
            staged.delete_self();
            return Err(e);
        }
    };

    let verify_res = verify_locked_bundle_from_handle(
        scheduler,
        &reopened,
        &actual_format,
        &expected_map,
        cancel,
    )
    .await;

    if let Err(e) = verify_res {
        drop(reopened);
        staged.delete_self();
        return Err(e);
    }

    // Compute SHA-256 directly from the EXACT SAME identity-verified `reopened` handle that Git just verified!
    let (bundle_sha256, bundle_bytes) = match hash_open_file_from_start(&mut reopened) {
        Ok(pair) => pair,
        Err(e) => {
            drop(reopened);
            staged.delete_self();
            return Err(e);
        }
    };
    drop(reopened);

    let result = BundleBuildResult {
        bundle_sha256,
        bundle_bytes,
        object_format: actual_format,
        verified_ref_count: expected_map.len(),
        verified_refs: target.locked_bundle_refs.clone(),
        fsck_passed: true,
        not_covered: vec![
            "working_tree_uncommitted_changes".to_string(),
            "git_index_staged_changes".to_string(),
            "unselected_refs_and_stashes".to_string(),
            "git_lfs_objects".to_string(),
            "submodule_repositories".to_string(),
            "local_git_config_and_hooks".to_string(),
        ],
    };

    Ok((staged, result))
}

struct PinnedBareCleanupGuard {
    pinned_bare: Option<BoundOutputDir>,
    expected_refs: Vec<String>,
}

impl Drop for PinnedBareCleanupGuard {
    fn drop(&mut self) {
        if let Some(pinned) = self.pinned_bare.take() {
            ExclusiveTempDir::remove_pinned_bare_repo(pinned, &self.expected_refs);
        }
    }
}

async fn verify_locked_bundle_from_handle(
    scheduler: &GitScheduler,
    reopened_bundle: &File,
    actual_format: &str,
    expected_map: &BTreeMap<String, String>,
    cancel: &CancellationToken,
) -> Result<()> {
    let isolated_env = isolated_git_env();

    // A. Exclusively create a pinned temp directory (`DELETE` + NO `FILE_SHARE_DELETE`) for the
    //    isolated empty bare verification repository.
    let verify_tmp = ExclusiveTempDir::new("atlas-bundle-verify")?;
    let expected_ref_list: Vec<String> = expected_map.keys().cloned().collect();
    let verify_dir_path = verify_tmp.display_path();
    let verify_vol = CrossProcessQuota::volume_key_for_path(&verify_dir_path);

    // B. `git bundle list-heads -` reading directly from our identity-verified `reopened_bundle` handle!
    let mut list_args = Vec::new();
    push_safe_readonly_git_flags(&mut list_args);
    list_args.extend(["bundle".to_string(), "list-heads".to_string(), "-".to_string()]);
    let list_out = run_git_stdin_file_scheduled(
        scheduler,
        list_args,
        isolated_env.clone(),
        verify_vol.clone(),
        QuotaWeight::Light,
        Duration::from_secs(20),
        GIT_MANIFEST_MAX_OUT,
        reopened_bundle,
        cancel,
    )
    .await?;
    if list_out.exit_code != 0 {
        return Err(AtlasError::Git(format!(
            "git bundle list-heads - failed: {}",
            String::from_utf8_lossy(&list_out.stderr)
        )));
    }
    if list_out.stdout_truncated {
        return Err(AtlasError::Git(
            "git bundle list-heads - output truncated; refusing unverified bundle".to_string(),
        ));
    }
    let listed_heads = parse_bundle_list_heads(&list_out.stdout)?;
    if &listed_heads != expected_map {
        return Err(AtlasError::Git(format!(
            "bundle list-heads mismatch: expected {} refs, got {} refs",
            expected_map.len(),
            listed_heads.len()
        )));
    }

    // C. EXCLUSIVELY create `verify.bare` via `create_dir`, IMMEDIATELY pin it with `DELETE` access
    //    and NO `FILE_SHARE_DELETE`, prove it is 100% EMPTY BEFORE calling `git init --bare`, and
    //    ONLY THEN arm `PinnedBareCleanupGuard` bound directly to that pinned handle (ZERO cleanup on
    //    `AlreadyExists`, ZERO unpin-before-delete race! Fixes R5 Item 7 & empty-store proof!).
    let bare_dir = verify_dir_path.join("verify.bare");
    std::fs::create_dir(&bare_dir)?;
    let pinned_bare = BoundOutputDir::open_and_pin(&bare_dir, None)?;
    if !enumerate_dir(&bare_dir)
        .map_err(|st| AtlasError::Git(format!("failed to enumerate verify.bare (state={st:?})")))?
        .is_empty()
    {
        return Err(AtlasError::Git(
            "verification bare directory was not empty before git init --bare".to_string(),
        ));
    }
    let bare_identity = Some(pinned_bare.identity());
    let bare_str = pinned_bare.final_path().to_string();
    let _bare_cleanup = PinnedBareCleanupGuard {
        pinned_bare: Some(pinned_bare),
        expected_refs: expected_ref_list,
    };

    let mut init_args = Vec::new();
    push_safe_readonly_git_flags(&mut init_args);
    init_args.extend([
        "init".to_string(),
        "--bare".to_string(),
        "--template=".to_string(),
        format!("--object-format={actual_format}"),
        bare_str.clone(),
    ]);
    let mut init_req = GitJobRequest::simple(
        GitOpKey {
            common_id: format!("verify_bare:{bare_str}"),
            op: "init_bare".to_string(),
            args: init_args.clone(),
        },
        init_args,
        verify_vol.clone(),
        QuotaPriority::Foreground,
        QuotaWeight::Light,
        Duration::from_secs(15),
        cancel.clone(),
    );
    init_req.env_extra = isolated_env.clone();
    let init_out = scheduler.execute(init_req).await?;
    if init_out.exit_code != 0 {
        return Err(AtlasError::Git(format!(
            "verify bare init failed: {}",
            String::from_utf8_lossy(&init_out.stderr)
        )));
    }

    let bare_probe = probe_location(&bare_dir, false);
    if bare_probe.state != LocationState::Present
        || !bare_probe.is_dir
        || bare_probe.is_reparse_point
        || bare_probe.is_cloud_placeholder
        || bare_probe.identity != bare_identity
    {
        return Err(AtlasError::Git(
            "isolated verification bare repo identity drifted after git init --bare".to_string(),
        ));
    }

    // Prove the newly initialized object store has ZERO pre-existing objects and NO alternates!
    let alternates = bare_dir.join("objects").join("info").join("alternates");
    let alt_probe = probe_location(&alternates, false);
    if alt_probe.state != LocationState::Missing {
        return Err(AtlasError::Git(format!(
            "isolated verification bare repo failed alternates absence check (state={:?})",
            alt_probe.state
        )));
    }
    let objects_dir = bare_dir.join("objects");
    for entry in enumerate_dir(&objects_dir)
        .map_err(|st| AtlasError::Git(format!("failed to enumerate verify.bare/objects (state={st:?})")))?
    {
        let name = entry.name.to_string_lossy();
        if name.eq_ignore_ascii_case("info") || name.eq_ignore_ascii_case("pack") {
            let sub_entries = enumerate_dir(&objects_dir.join(&entry.name)).map_err(|st| {
                AtlasError::Git(format!(
                    "failed to enumerate verify.bare/objects/{name} (state={st:?})"
                ))
            })?;
            if !sub_entries.is_empty() {
                return Err(AtlasError::Git(format!(
                    "isolated verification bare repo objects/{name} is not empty before unbundle"
                )));
            }
        } else {
            return Err(AtlasError::Git(format!(
                "isolated verification bare repo has unexpected pre-existing objects entry: {name}"
            )));
        }
    }

    // D. `git --git-dir <bare> bundle verify -` reading directly from `reopened_bundle`!
    let mut verify_args = Vec::new();
    push_safe_readonly_git_flags(&mut verify_args);
    verify_args.extend([
        "--git-dir".to_string(),
        bare_str.clone(),
        "bundle".to_string(),
        "verify".to_string(),
        "-".to_string(),
    ]);
    let verify_out = run_git_stdin_file_scheduled(
        scheduler,
        verify_args,
        isolated_env.clone(),
        verify_vol.clone(),
        QuotaWeight::Heavy,
        VERIFY_TIMEOUT,
        256 * 1024,
        reopened_bundle,
        cancel,
    )
    .await?;
    if verify_out.exit_code != 0 {
        return Err(AtlasError::Git(format!(
            "empty bare repo `git bundle verify -` failed: {}",
            String::from_utf8_lossy(&verify_out.stderr)
        )));
    }

    // E. Unpack all objects directly from `reopened_bundle` via `git --git-dir <bare> bundle unbundle -`!
    let mut unbundle_args = Vec::new();
    push_safe_readonly_git_flags(&mut unbundle_args);
    unbundle_args.extend([
        "--git-dir".to_string(),
        bare_str.clone(),
        "bundle".to_string(),
        "unbundle".to_string(),
        "-".to_string(),
    ]);
    let unbundle_out = run_git_stdin_file_scheduled(
        scheduler,
        unbundle_args,
        isolated_env.clone(),
        verify_vol.clone(),
        QuotaWeight::Heavy,
        VERIFY_TIMEOUT,
        GIT_MANIFEST_MAX_OUT,
        reopened_bundle,
        cancel,
    )
    .await?;
    if unbundle_out.exit_code != 0 {
        return Err(AtlasError::Git(format!(
            "empty bare repo `git bundle unbundle -` failed: {}",
            String::from_utf8_lossy(&unbundle_out.stderr)
        )));
    }
    if unbundle_out.stdout_truncated {
        return Err(AtlasError::Git(
            "git bundle unbundle - output truncated; refusing unverified bundle".to_string(),
        ));
    }
    let unbundled_heads = parse_bundle_list_heads(&unbundle_out.stdout)?;
    if &unbundled_heads != expected_map {
        return Err(AtlasError::Git(format!(
            "bundle unbundle ref map mismatch: expected {} refs, got {} refs",
            expected_map.len(),
            unbundled_heads.len()
        )));
    }

    // F. Materialize EVERY ref inside the isolated bare repo via NUL-delimited `update-ref --stdin -z`
    //    (proving every ref target OID exists in `<bare>`!).
    let mut update_payload = Vec::new();
    for (refname, oid) in expected_map {
        update_payload.extend_from_slice(b"create ");
        update_payload.extend_from_slice(refname.as_bytes());
        update_payload.push(0);
        update_payload.extend_from_slice(oid.as_bytes());
        update_payload.push(0);
    }
    let mut upd_args = Vec::new();
    push_safe_readonly_git_flags(&mut upd_args);
    upd_args.extend([
        "--git-dir".to_string(),
        bare_str.clone(),
        "update-ref".to_string(),
        "--stdin".to_string(),
        "-z".to_string(),
    ]);
    let upd_out = run_git_stdin_bytes_scheduled(
        scheduler,
        upd_args,
        isolated_env.clone(),
        verify_vol.clone(),
        QuotaWeight::Light,
        Duration::from_secs(30),
        256 * 1024,
        update_payload,
        cancel,
    )
    .await?;
    if upd_out.exit_code != 0 {
        return Err(AtlasError::Git(format!(
            "empty bare repo `git update-ref --stdin -z` failed: {}",
            String::from_utf8_lossy(&upd_out.stderr)
        )));
    }

    // Re-check bare repo identity & alternates absence before final ref/fsck checks!
    if probe_location(&bare_dir, false).identity != bare_identity
        || probe_location(&alternates, false).state != LocationState::Missing
    {
        return Err(AtlasError::Git(
            "isolated verification bare repo changed unexpectedly during verification".to_string(),
        ));
    }

    // G. Verify EVERY restored ref -> OID matches 1:1 via shared strict NUL+LF framed parser!
    let restored_refs = read_refs_map_complete(
        scheduler,
        &format!("verify_bare:{bare_str}"),
        &bare_dir,
        actual_format,
        true,
        cancel,
    )
    .await?;
    if &restored_refs != expected_map {
        return Err(AtlasError::Git(format!(
            "restored bare repo refs mismatch: expected {}, got {}",
            expected_map.len(),
            restored_refs.len()
        )));
    }

    // H. Run `git fsck --full` over all restored refs and objects!
    let mut fsck_args = Vec::new();
    push_safe_readonly_git_flags(&mut fsck_args);
    fsck_args.extend([
        "--git-dir".to_string(),
        bare_str.clone(),
        "fsck".to_string(),
        "--full".to_string(),
    ]);
    let mut fsck_req = GitJobRequest::simple(
        GitOpKey {
            common_id: format!("verify_bare:{bare_str}"),
            op: "bundle_fsck".to_string(),
            args: fsck_args.clone(),
        },
        fsck_args,
        verify_vol,
        QuotaPriority::Foreground,
        QuotaWeight::Heavy,
        VERIFY_TIMEOUT,
        cancel.clone(),
    );
    fsck_req.env_extra = isolated_env;
    let fsck_out = scheduler.execute(fsck_req).await?;
    if fsck_out.exit_code != 0 {
        return Err(AtlasError::Git(format!(
            "restored bare repo `git fsck --full` failed: {}",
            String::from_utf8_lossy(&fsck_out.stderr)
        )));
    }

    // `_bare_cleanup` drops first (deleting strict allowlisted bare artifacts while STILL holding
    // `pinned_bare`, then marking `pinned_bare` with `FileDispositionInfo`), followed by `verify_tmp`!
    drop(_bare_cleanup);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_git_stdin_file_scheduled(
    scheduler: &GitScheduler,
    args: Vec<String>,
    env_extra: BTreeMap<String, String>,
    vol_key: String,
    weight: QuotaWeight,
    timeout: Duration,
    max_stdout_bytes: usize,
    stdin_file: &File,
    cancel: &CancellationToken,
) -> Result<ProcessOutput> {
    let runner = scheduler.runner().clone();
    let quota = scheduler.quota().clone();
    let cancel_c = cancel.clone();
    let file_clone = stdin_file.try_clone()?;
    tokio::task::spawn_blocking(move || -> Result<ProcessOutput> {
        let _lease = loop {
            if cancel_c.is_cancelled() {
                return Err(AtlasError::Cancelled);
            }
            match quota.try_acquire(QuotaPriority::Foreground, &vol_key, weight)? {
                Some(l) => break l,
                None => std::thread::sleep(Duration::from_millis(20)),
            }
        };
        runner.run_git_with_stdin_file(
            &args,
            None,
            &env_extra,
            timeout,
            max_stdout_bytes,
            &file_clone,
            &cancel_c,
        )
    })
    .await
    .map_err(|e| AtlasError::Platform(format!("git stdin-file task panicked: {e}")))?
}

#[allow(clippy::too_many_arguments)]
async fn run_git_stdin_bytes_scheduled(
    scheduler: &GitScheduler,
    args: Vec<String>,
    env_extra: BTreeMap<String, String>,
    vol_key: String,
    weight: QuotaWeight,
    timeout: Duration,
    max_stdout_bytes: usize,
    stdin_bytes: Vec<u8>,
    cancel: &CancellationToken,
) -> Result<ProcessOutput> {
    let runner = scheduler.runner().clone();
    let quota = scheduler.quota().clone();
    let cancel_c = cancel.clone();
    tokio::task::spawn_blocking(move || -> Result<ProcessOutput> {
        let _lease = loop {
            if cancel_c.is_cancelled() {
                return Err(AtlasError::Cancelled);
            }
            match quota.try_acquire(QuotaPriority::Foreground, &vol_key, weight)? {
                Some(l) => break l,
                None => std::thread::sleep(Duration::from_millis(20)),
            }
        };
        runner.run_git_with_stdin_bytes(
            &args,
            None,
            &env_extra,
            timeout,
            max_stdout_bytes,
            &stdin_bytes,
            &cancel_c,
        )
    })
    .await
    .map_err(|e| AtlasError::Platform(format!("git stdin-bytes task panicked: {e}")))?
}

fn isolated_git_env() -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    m.insert("GIT_CONFIG_GLOBAL".to_string(), "NUL".to_string());
    m.insert("GIT_CONFIG_SYSTEM".to_string(), "NUL".to_string());
    m.insert("GIT_CONFIG_NOSYSTEM".to_string(), "1".to_string());
    m
}

async fn read_refs_map_complete(
    scheduler: &GitScheduler,
    common_id: &str,
    git_dir: &Path,
    object_format: &str,
    isolated: bool,
    cancel: &CancellationToken,
) -> Result<BTreeMap<String, String>> {
    let mut args = Vec::new();
    push_safe_readonly_git_flags(&mut args);
    args.extend([
        "--git-dir".to_string(),
        git_dir.to_string_lossy().into_owned(),
        "for-each-ref".to_string(),
        "--format=%(refname)%00%(objectname)%00".to_string(),
    ]);
    let mut req = GitJobRequest::simple(
        GitOpKey {
            common_id: common_id.to_string(),
            op: "read_refs_map".to_string(),
            args: args.clone(),
        },
        args,
        CrossProcessQuota::volume_key_for_path(git_dir),
        QuotaPriority::Foreground,
        QuotaWeight::Light,
        Duration::from_secs(20),
        cancel.clone(),
    );
    req.max_stdout_bytes = GIT_MANIFEST_MAX_OUT;
    if isolated {
        req.env_extra = isolated_git_env();
    }
    let out = scheduler.execute(req).await?;
    if out.exit_code != 0 {
        return Err(AtlasError::Git(format!(
            "for-each-ref failed: {}",
            String::from_utf8_lossy(&out.stderr)
        )));
    }
    if out.stdout_truncated {
        return Err(AtlasError::Git(
            "for-each-ref output truncated; refusing incomplete ref map".to_string(),
        ));
    }

    let pairs = parse_for_each_ref_nul_records(&out.stdout, object_format)?;
    let mut map = BTreeMap::new();
    for (refname, oid) in pairs {
        map.insert(refname, oid);
    }
    Ok(map)
}

fn parse_bundle_list_heads(bytes: &[u8]) -> Result<BTreeMap<String, String>> {
    let mut map = BTreeMap::new();
    for line in String::from_utf8_lossy(bytes).lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.splitn(2, char::is_whitespace);
        let (Some(oid), Some(refname)) = (parts.next(), parts.next()) else {
            return Err(AtlasError::Git(format!(
                "malformed git bundle list-heads line: {trimmed}"
            )));
        };
        map.insert(refname.trim().to_string(), oid.trim().to_string());
    }
    Ok(map)
}
