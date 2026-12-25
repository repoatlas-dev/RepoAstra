use crate::error::{AtlasError, Result};
use crate::git::probe::{
    GIT_MANIFEST_MAX_OUT, gate_git_metadata_before_git, push_safe_readonly_git_flags,
    read_commondir_target, read_small_gitfile_target,
};
use crate::git::scheduler::{GitJobRequest, GitOpKey, GitScheduler};
use crate::model::{FileIdentity, LocationState, ProjectKind};
use crate::plan::{PlanPolicy, PlannedTarget};
use crate::platform::{
    BoundOutputDir, CrossProcessQuota, LockedStagingFile, QuotaPriority, QuotaWeight,
    SafeDescendantOpen, enumerate_dir, open_verified_descendant_file, probe_location,
};
use crate::storage::publish::hash_open_file_from_start;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio_util::sync::CancellationToken;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

const MANIFEST_NAME: &str = "ARCHIVE_MANIFEST.md";
const ZIP64_THRESHOLD_BYTES: u64 = 0xFFFF_FFFE;

const NON_GIT_SKIP_DIRS: &[&str] = &[
    "node_modules",
    "target",
    ".venv",
    "venv",
    "__pycache__",
    ".next",
    ".nuxt",
    ".cache",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IncludedZipEntry {
    pub rel_path: String,
    pub bytes: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExcludedZipEntry {
    pub rel_path: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanZipBuildResult {
    pub sampling_mode: String,
    pub zip_sha256: String,
    pub zip_bytes: u64,
    pub included_count: usize,
    pub excluded_count: usize,
    pub total_uncompressed_bytes: u64,
    pub manifest_sha256: String,
    pub not_included: Vec<String>,
}

/// Build a selective clean working-tree ZIP + `ARCHIVE_MANIFEST.md` inside an exclusively created
/// `LockedStagingFile` pinned to `bound_dir` (Fixes P0-1, P0-2, P0-3, P1-4, P1-5, P2-4!).
///
/// The returned `LockedStagingFile` stays exclusively write/delete-locked through independent
/// re-open SHA-256 verification and handle-bound publication!
pub async fn build_and_verify_clean_zip_locked(
    scheduler: Option<&GitScheduler>,
    target: &PlannedTarget,
    policy: &PlanPolicy,
    run_id: &str,
    plan_id: &str,
    bound_dir: &BoundOutputDir,
    temp_name: &str,
    cancel: &CancellationToken,
) -> Result<(LockedStagingFile, CleanZipBuildResult)> {
    if cancel.is_cancelled() {
        return Err(AtlasError::Cancelled);
    }

    // Refuse fallback to directory walking when target has a Git marker with unverified trust (Fixes P1-4!).
    if target.git_detected && target.git_trust != "verified" {
        return Err(AtlasError::InvalidArgument(format!(
            "refusing clean ZIP export for {} because Git trust is '{}'",
            target.project_name, target.git_trust
        )));
    }

    let root = PathBuf::from(&target.display_path);
    let root_probe = probe_location(&root, false);
    if root_probe.is_cloud_placeholder
        || root_probe.is_reparse_point
        || root_probe.state != LocationState::Present
        || !root_probe.is_dir
    {
        return Err(AtlasError::InvalidArgument(format!(
            "cannot export clean ZIP from {} (state={:?})",
            target.display_path, root_probe.state
        )));
    }
    // Require a planned trustworthy root FileIdentity (fail-closed, Fixes Finding 3 & Finding 8!).
    let expected_root_id = target.root_identity.ok_or_else(|| {
        AtlasError::InvalidArgument(format!(
            "cannot export clean ZIP for {}: missing verified root FileId128 identity in plan",
            target.project_name
        ))
    })?;
    if root_probe.identity != Some(expected_root_id) {
        return Err(AtlasError::InvalidArgument(format!(
            "source project root physical identity changed since plan creation: {}",
            target.display_path
        )));
    }

    let mut excluded: Vec<ExcludedZipEntry> = Vec::new();
    let (sampling_mode, candidates): (String, Vec<String>) =
        if target.project_kind == ProjectKind::Git {
            // Re-verify planned common_dir and gitdir physical identities before running git ls-files (Fixes R3 Finding 8!).
            if let (Some(cd), Some(exp_cid)) = (target.common_dir_path.as_deref(), target.common_identity) {
                let cp = probe_location(Path::new(cd), false);
                if cp.is_cloud_placeholder
                    || cp.is_reparse_point
                    || cp.state != LocationState::Present
                    || !cp.is_dir
                    || cp.identity != Some(exp_cid)
                {
                    return Err(AtlasError::InvalidArgument(format!(
                        "source Git common_dir physical identity changed since plan creation: {cd}"
                    )));
                }
            } else {
                return Err(AtlasError::InvalidArgument(format!(
                    "Git project {} missing verified common_dir identity in plan",
                    target.project_name
                )));
            }
            if let (Some(gd), Some(exp_gid)) = (target.gitdir_path.as_deref(), target.gitdir_identity) {
                let gd_path = Path::new(gd);
                let gp = probe_location(gd_path, false);
                if gp.is_cloud_placeholder
                    || gp.is_reparse_point
                    || gp.state != LocationState::Present
                    || !gp.is_dir
                    || gp.identity != Some(exp_gid)
                {
                    return Err(AtlasError::InvalidArgument(format!(
                        "source Git gitdir physical identity changed since plan creation: {gd}"
                    )));
                }
                if let Err(reason) = gate_git_metadata_before_git(gd_path, true) {
                    return Err(AtlasError::InvalidArgument(format!(
                        "source Git gitdir failed metadata gate ({reason}): {gd}"
                    )));
                }
                // Verify checkout's live `.git` (dir OR `gitdir:` pointer file) STILL resolves to `exp_gid`
                // so retargeting `.git` between plan and exec cannot switch Git's index! (Fixes R4 Finding 8!)
                let dot_git = root.join(".git");
                let dg = probe_location(&dot_git, false);
                if dg.is_cloud_placeholder || dg.is_reparse_point || dg.state != LocationState::Present {
                    return Err(AtlasError::InvalidArgument(format!(
                        "source checkout .git marker changed or became unsafe: {}",
                        dot_git.display()
                    )));
                }
                let live_gitdir_id = if dg.is_dir {
                    dg.identity
                } else {
                    let pointed = read_small_gitfile_target(&dot_git, &root).map_err(|r| {
                        AtlasError::InvalidArgument(format!("failed to parse checkout .git pointer: {r}"))
                    })?;
                    let pp = probe_location(&pointed, false);
                    if pp.is_cloud_placeholder || pp.is_reparse_point || pp.state != LocationState::Present || !pp.is_dir {
                        None
                    } else {
                        pp.identity
                    }
                };
                if live_gitdir_id != Some(exp_gid) {
                    return Err(AtlasError::InvalidArgument(format!(
                        "source checkout .git no longer points to planned gitdir identity: {}",
                        target.display_path
                    )));
                }
                // Verify `gitdir`'s live `commondir` pointer STILL resolves to the EXACT planned
                // `common_identity` so a linked worktree cannot be retargeted to another repo's config/excludes! (Fixes R5 Item 4!)
                let exp_cid = target.common_identity.unwrap();
                let live_common_id = match read_commondir_target(gd_path).map_err(|r| {
                    AtlasError::InvalidArgument(format!("failed to verify gitdir commondir: {r}"))
                })? {
                    None => Some(exp_gid),
                    Some(resolved_common) => {
                        let rcp = probe_location(&resolved_common, false);
                        if rcp.is_cloud_placeholder
                            || rcp.is_reparse_point
                            || rcp.state != LocationState::Present
                            || !rcp.is_dir
                        {
                            None
                        } else {
                            rcp.identity
                        }
                    }
                };
                if live_common_id != Some(exp_cid) {
                    return Err(AtlasError::InvalidArgument(format!(
                        "source gitdir commondir pointer no longer resolves to planned common_dir identity: {gd}"
                    )));
                }
            } else {
                return Err(AtlasError::InvalidArgument(format!(
                    "Git project {} missing verified gitdir identity in plan",
                    target.project_name
                )));
            }

            let sched = scheduler.ok_or_else(|| {
                AtlasError::Git("git is unavailable for tracked-file ZIP sampling".to_string())
            })?;
            let gitdir_str = target.gitdir_path.as_deref().unwrap();
            let tracked = git_ls_files_complete(sched, target, gitdir_str, false, cancel).await?;
            let mut all = tracked;
            if policy.include_untracked {
                let untracked = git_ls_files_complete(sched, target, gitdir_str, true, cancel).await?;
                all.extend(untracked);
                ("git_tracked_plus_untracked".to_string(), all)
            } else {
                ("git_tracked_only".to_string(), all)
            }
        } else {
            // Re-verify non-Git directory has NOT acquired `.git` OR become a bare Git repository in place
            // since planning (Fixes R3 Finding 8!).
            let dot_git_probe = probe_location(&root.join(".git"), false);
            if dot_git_probe.state != LocationState::Missing {
                return Err(AtlasError::InvalidArgument(format!(
                    "directory {} now has a .git marker (state={:?}); rescan and replan as a Git project to avoid archiving untracked files",
                    target.display_path, dot_git_probe.state
                )));
            }
            let head_probe = probe_location(&root.join("HEAD"), false);
            let objects_probe = probe_location(&root.join("objects"), false);
            let refs_probe = probe_location(&root.join("refs"), false);
            if head_probe.state != LocationState::Missing
                && (objects_probe.state != LocationState::Missing
                    || refs_probe.state != LocationState::Missing)
            {
                return Err(AtlasError::InvalidArgument(format!(
                    "directory {} now appears to be a bare Git repository (HEAD={:?}, objects={:?}, refs={:?}); refusing non-Git clean ZIP export",
                    target.display_path, head_probe.state, objects_probe.state, refs_probe.state
                )));
            }
            let root_c = root.clone();
            let cancel_c = cancel.clone();
            let (files, mut walk_excluded) =
                tokio::task::spawn_blocking(move || collect_non_git_files(&root_c, &cancel_c))
                    .await
                    .map_err(|e| AtlasError::Platform(format!("zip walk panicked: {e}")))??;
            excluded.append(&mut walk_excluded);
            ("non_git_working_tree".to_string(), files)
        };

    // Exclusively create staging file inside `bound_dir` (CREATE_NEW, FILE_SHARE_READ only!).
    let staged = LockedStagingFile::create_exclusive(bound_dir, temp_name)?;

    let override_set: HashSet<String> = policy
        .include_sensitive_override
        .iter()
        .map(|s| normalize_zip_rel_path_raw(s))
        .collect();
    let project_name = target.project_name.clone();
    let run_id_s = run_id.to_string();
    let plan_id_s = plan_id.to_string();
    let sampling_mode_c = sampling_mode.clone();
    let cancel_c = cancel.clone();

    let (staged, included, excluded_len, total_uncompressed, manifest_sha256) =
        tokio::task::spawn_blocking(move || {
            write_zip_locked_sync(
                staged,
                &root,
                expected_root_id,
                &project_name,
                &run_id_s,
                &plan_id_s,
                &sampling_mode_c,
                candidates,
                excluded,
                &override_set,
                &cancel_c,
            )
        })
        .await
        .map_err(|e| AtlasError::Platform(format!("zip builder panicked: {e}")))??;

    // Independent identity-verified re-open verification via bound_dir's native VOLUME_NAME_GUID path
    // proving the reopened handle is the EXACT same FileId128 as `staged` while lock stays held (Fixes Finding 2!).
    let reopened = match staged.reopen_readonly_verified(bound_dir, temp_name) {
        Ok(f) => f,
        Err(e) => {
            staged.delete_self();
            return Err(e);
        }
    };

    let included_count = included.len();
    let manifest_sha_c = manifest_sha256.clone();
    let cancel_v = cancel.clone();
    let verify_res = tokio::task::spawn_blocking(move || -> Result<(String, u64)> {
        let mut reopened_file = reopened;
        verify_reopened_zip(&mut reopened_file, &included, &manifest_sha_c, &cancel_v)?;
        hash_open_file_from_start(&mut reopened_file)
    })
    .await
    .map_err(|e| AtlasError::Platform(format!("zip verify panicked: {e}")))?;

    let (zip_sha256, zip_bytes) = match verify_res {
        Ok(pair) => pair,
        Err(e) => {
            staged.delete_self();
            return Err(e);
        }
    };

    Ok((
        staged,
        CleanZipBuildResult {
            sampling_mode,
            zip_sha256,
            zip_bytes,
            included_count,
            excluded_count: excluded_len,
            total_uncompressed_bytes: total_uncompressed,
            manifest_sha256,
            not_included: vec![
                "git_history_and_objects".to_string(),
                "ntfs_alternate_data_streams".to_string(),
                "windows_acls_and_security_descriptors".to_string(),
                "symlinks_and_junctions".to_string(),
                "cloud_placeholder_files".to_string(),
                "excluded_sensitive_files".to_string(),
            ],
        },
    ))
}

/// Enumerate Git tracked/untracked files with 64 MiB manifest cap and HARD rejection on truncation
/// or trailing unterminated record (Fixes P1-5!).
async fn git_ls_files_complete(
    scheduler: &GitScheduler,
    target: &PlannedTarget,
    verified_gitdir: &str,
    untracked: bool,
    cancel: &CancellationToken,
) -> Result<Vec<String>> {
    let root = Path::new(&target.display_path);
    let vol_key = CrossProcessQuota::volume_key_for_path(root);
    let mut args = Vec::new();
    push_safe_readonly_git_flags(&mut args);
    // Pass EXPLICIT verified `--git-dir` + `--work-tree` instead of `-C` auto-discovery so a concurrent
    // `.git` file retarget cannot make Git read a different index! (Fixes R4 Finding 8!)
    args.extend([
        "--git-dir".to_string(),
        verified_gitdir.to_string(),
        "--work-tree".to_string(),
        target.display_path.clone(),
        "ls-files".to_string(),
    ]);
    if untracked {
        args.push("--others".to_string());
        args.push("--exclude-standard".to_string());
    }
    args.push("-z".to_string());

    let mut req = GitJobRequest::simple(
        GitOpKey {
            common_id: format!("zip:{}:{}", target.project_id, untracked),
            op: "ls_files".to_string(),
            args: args.clone(),
        },
        args,
        vol_key,
        QuotaPriority::Foreground,
        QuotaWeight::Light,
        Duration::from_secs(30),
        cancel.clone(),
    );
    req.cwd = Some(root.to_path_buf());
    req.max_stdout_bytes = GIT_MANIFEST_MAX_OUT;

    let out = scheduler.execute(req).await?;
    if out.exit_code != 0 {
        let err_s = String::from_utf8_lossy(&out.stderr);
        return Err(AtlasError::Git(format!("git ls-files failed: {err_s}")));
    }
    if out.stdout_truncated {
        return Err(AtlasError::Git(
            "git ls-files output exceeded manifest limit (truncated); refusing incomplete ZIP export"
                .to_string(),
        ));
    }
    // Every non-empty NUL-delimited ls-files output MUST terminate with `\0`!
    if !out.stdout.is_empty() && *out.stdout.last().unwrap() != 0 {
        return Err(AtlasError::Git(
            "git ls-files output ended with an incomplete non-NUL-terminated record".to_string(),
        ));
    }

    let mut out_paths = Vec::new();
    for tok in out.stdout.split(|&b| b == 0) {
        if tok.is_empty() {
            continue;
        }
        // Reject non-UTF-8 paths explicitly instead of silently coalescing lossy U+FFFD names (Fixes Finding 21!).
        let s = std::str::from_utf8(tok).map_err(|_| {
            AtlasError::InvalidArgument(
                "git ls-files returned a non-UTF-8 filename that cannot be losslessly archived in ZIP"
                    .to_string(),
            )
        })?;
        out_paths.push(s.to_string());
    }
    Ok(out_paths)
}

fn collect_non_git_files(
    root: &Path,
    cancel: &CancellationToken,
) -> Result<(Vec<String>, Vec<ExcludedZipEntry>)> {
    let mut files = Vec::new();
    let mut excluded = Vec::new();
    let mut stack: Vec<(PathBuf, String)> = vec![(root.to_path_buf(), String::new())];

    while let Some((dir, rel_prefix)) = stack.pop() {
        if cancel.is_cancelled() {
            return Err(AtlasError::Cancelled);
        }
        let dp = probe_location(&dir, false);
        if dp.is_cloud_placeholder || dp.is_reparse_point || dp.state != LocationState::Present {
            excluded.push(ExcludedZipEntry {
                rel_path: if rel_prefix.is_empty() {
                    ".".to_string()
                } else {
                    rel_prefix
                },
                reason: "unsafe_or_offline_dir".to_string(),
            });
            continue;
        }
        let Ok(entries) = enumerate_dir(&dir) else {
            excluded.push(ExcludedZipEntry {
                rel_path: if rel_prefix.is_empty() {
                    ".".to_string()
                } else {
                    rel_prefix
                },
                reason: "inaccessible_dir".to_string(),
            });
            continue;
        };

        if !rel_prefix.is_empty() {
            if entries
                .iter()
                .any(|e| e.name.to_string_lossy().eq_ignore_ascii_case(".git"))
            {
                excluded.push(ExcludedZipEntry {
                    rel_path: rel_prefix,
                    reason: "nested_git_repo".to_string(),
                });
                continue;
            }
            // Also detect nested BARE repositories (`HEAD` + (`objects` or `refs`)) so bare Git history
            // is NEVER archived while the receipt claims `git_history_and_objects` excluded! (Fixes R4 P1!)
            let has_head = entries
                .iter()
                .any(|e| !e.is_dir && e.name.to_string_lossy().eq_ignore_ascii_case("HEAD"));
            let has_objects_or_refs = entries.iter().any(|e| {
                e.is_dir
                    && (e.name.to_string_lossy().eq_ignore_ascii_case("objects")
                        || e.name.to_string_lossy().eq_ignore_ascii_case("refs"))
            });
            if has_head && has_objects_or_refs {
                excluded.push(ExcludedZipEntry {
                    rel_path: rel_prefix,
                    reason: "nested_bare_git_repo".to_string(),
                });
                continue;
            }
        }

        for entry in entries {
            // Reject non-UTF-8/unpaired-surrogate Windows filenames explicitly instead of lossy coalescing (Fixes Finding 21!).
            let Some(name_str) = entry.name.to_str() else {
                return Err(AtlasError::InvalidArgument(format!(
                    "directory contains a non-UTF-8 filename that cannot be losslessly archived in ZIP under {}",
                    dir.display()
                )));
            };
            let name = name_str.to_string();
            let rel = if rel_prefix.is_empty() {
                name.clone()
            } else {
                format!("{rel_prefix}/{name}")
            };

            if name.eq_ignore_ascii_case(".git") {
                excluded.push(ExcludedZipEntry {
                    rel_path: rel,
                    reason: "git_admin_dir".to_string(),
                });
                continue;
            }
            if entry.is_cloud_placeholder {
                excluded.push(ExcludedZipEntry {
                    rel_path: rel,
                    reason: "cloud_placeholder".to_string(),
                });
                continue;
            }
            if entry.is_symlink_or_junction || entry.is_reparse_point {
                excluded.push(ExcludedZipEntry {
                    rel_path: rel,
                    reason: "reparse_point".to_string(),
                });
                continue;
            }
            let child = dir.join(&entry.name);
            if entry.is_dir {
                if NON_GIT_SKIP_DIRS
                    .iter()
                    .any(|s| name.eq_ignore_ascii_case(s))
                {
                    excluded.push(ExcludedZipEntry {
                        rel_path: rel,
                        reason: "regenerable_cache_dir".to_string(),
                    });
                    continue;
                }
                stack.push((child, rel));
            } else {
                files.push(rel);
            }
        }
    }

    files.sort();
    Ok((files, excluded))
}

#[allow(clippy::too_many_arguments)]
fn write_zip_locked_sync(
    mut staged: LockedStagingFile,
    root: &Path,
    expected_root_id: FileIdentity,
    project_name: &str,
    run_id: &str,
    plan_id: &str,
    sampling_mode: &str,
    mut candidates: Vec<String>,
    mut excluded: Vec<ExcludedZipEntry>,
    override_set: &HashSet<String>,
    cancel: &CancellationToken,
) -> Result<(LockedStagingFile, Vec<IncludedZipEntry>, usize, u64, String)> {
    let build_res = (|| -> Result<(Vec<IncludedZipEntry>, usize, u64, String)> {
        candidates.sort();

        let mut validated: Vec<String> = Vec::with_capacity(candidates.len());
        let mut seen_exact: HashSet<String> = HashSet::new();
        // Check BOTH uppercase AND lowercase Unicode folding across BOTH file names AND every
        // intermediate directory prefix so neither file-vs-file nor file-vs-directory collisions
        // (e.g. `ARCHIVE_MANIFEST.md/notes.txt` vs `ARCHIVE_MANIFEST.md`) can pass! (Fixes R3 Finding 21!)
        let mut seen_files_upper: HashMap<String, String> = HashMap::new();
        let mut seen_files_lower: HashMap<String, String> = HashMap::new();
        let mut seen_dirs_upper: HashMap<String, String> = HashMap::new();
        let mut seen_dirs_lower: HashMap<String, String> = HashMap::new();
        let mut nested_bare_cache: HashMap<String, bool> = HashMap::new();
        seen_files_upper.insert(MANIFEST_NAME.to_uppercase(), MANIFEST_NAME.to_string());
        seen_files_lower.insert(MANIFEST_NAME.to_lowercase(), MANIFEST_NAME.to_string());

        for raw in candidates {
            let rel = validate_safe_zip_rel_path(&raw)?;
            if !seen_exact.insert(rel.clone()) {
                continue;
            }
            if rel
                .split('/')
                .any(|seg| seg.eq_ignore_ascii_case(".git"))
            {
                excluded.push(ExcludedZipEntry {
                    rel_path: rel,
                    reason: "git_admin_dir".to_string(),
                });
                continue;
            }
            // Shared nested-bare-repository exclusion applied across BOTH Git-backed AND plain-dir ZIPs
            // so tracked files inside a nested bare repo (`HEAD` + `objects`/`refs`) NEVER slip into a
            // clean ZIP while its manifest claims `git_history_and_objects` excluded! (Fixes R5 Item 13b!)
            let mut inside_nested_bare = false;
            {
                let mut parent_rel = String::new();
                let mut parent_os = root.to_path_buf();
                let mut p_segs = rel.split('/').peekable();
                while let Some(seg) = p_segs.next() {
                    if p_segs.peek().is_none() {
                        break;
                    }
                    if !parent_rel.is_empty() {
                        parent_rel.push('/');
                    }
                    parent_rel.push_str(seg);
                    parent_os.push(seg);
                    let is_bare = *nested_bare_cache.entry(parent_rel.clone()).or_insert_with(|| {
                        let hp = probe_location(&parent_os.join("HEAD"), false);
                        let head_matches = match hp.state {
                            LocationState::Missing => false,
                            LocationState::Present => {
                                !hp.is_dir || hp.is_reparse_point || hp.is_cloud_placeholder
                            }
                            _ => true,
                        };
                        if !head_matches {
                            return false;
                        }
                        let op = probe_location(&parent_os.join("objects"), false);
                        let rp = probe_location(&parent_os.join("refs"), false);
                        let objects_matches = match op.state {
                            LocationState::Missing => false,
                            LocationState::Present => {
                                op.is_dir || op.is_reparse_point || op.is_cloud_placeholder
                            }
                            _ => true,
                        };
                        let refs_matches = match rp.state {
                            LocationState::Missing => false,
                            LocationState::Present => {
                                rp.is_dir || rp.is_reparse_point || rp.is_cloud_placeholder
                            }
                            _ => true,
                        };
                        objects_matches || refs_matches
                    });
                    if is_bare {
                        inside_nested_bare = true;
                        break;
                    }
                }
            }
            if inside_nested_bare {
                excluded.push(ExcludedZipEntry {
                    rel_path: rel,
                    reason: "nested_bare_git_repo".to_string(),
                });
                continue;
            }
            if is_default_sensitive_path(&rel) && !override_set.contains(&rel) {
                excluded.push(ExcludedZipEntry {
                    rel_path: rel,
                    reason: "default_sensitive_file".to_string(),
                });
                continue;
            }

            let rel_up = rel.to_uppercase();
            let rel_lo = rel.to_lowercase();
            if let Some(other) = seen_files_upper.get(&rel_up) {
                return Err(AtlasError::InvalidArgument(format!(
                    "Windows case-insensitive ZIP file collision between '{other}' and '{rel}'"
                )));
            }
            if let Some(other) = seen_files_lower.get(&rel_lo) {
                return Err(AtlasError::InvalidArgument(format!(
                    "Windows case-insensitive ZIP file collision between '{other}' and '{rel}'"
                )));
            }
            if let Some(other) = seen_dirs_upper.get(&rel_up) {
                return Err(AtlasError::InvalidArgument(format!(
                    "ZIP file-vs-directory collision: '{rel}' collides with directory prefix of '{other}'"
                )));
            }
            if let Some(other) = seen_dirs_lower.get(&rel_lo) {
                return Err(AtlasError::InvalidArgument(format!(
                    "ZIP file-vs-directory collision: '{rel}' collides with directory prefix of '{other}'"
                )));
            }

            // Check every parent directory prefix of `rel` against existing files (including ARCHIVE_MANIFEST.md)!
            let mut prefix = String::new();
            let mut segs = rel.split('/').peekable();
            while let Some(seg) = segs.next() {
                if segs.peek().is_none() {
                    break;
                }
                if !prefix.is_empty() {
                    prefix.push('/');
                }
                prefix.push_str(seg);
                let p_up = prefix.to_uppercase();
                let p_lo = prefix.to_lowercase();
                if let Some(other) = seen_files_upper.get(&p_up) {
                    return Err(AtlasError::InvalidArgument(format!(
                        "ZIP directory-vs-file collision: directory '{prefix}' of '{rel}' collides with file '{other}'"
                    )));
                }
                if let Some(other) = seen_files_lower.get(&p_lo) {
                    return Err(AtlasError::InvalidArgument(format!(
                        "ZIP directory-vs-file collision: directory '{prefix}' of '{rel}' collides with file '{other}'"
                    )));
                }
                seen_dirs_upper.entry(p_up).or_insert_with(|| rel.clone());
                seen_dirs_lower.entry(p_lo).or_insert_with(|| rel.clone());
            }

            seen_files_upper.insert(rel_up, rel.clone());
            seen_files_lower.insert(rel_lo, rel.clone());
            validated.push(rel);
        }

        let mut included: Vec<IncludedZipEntry> = Vec::new();
        let mut total_uncompressed: u64 = 0;

        let manifest_sha256 = {
            // Write into `&mut File` owned by `staged` so the exclusive handle NEVER closes!
            let mut writer = ZipWriter::new(staged.file_mut());

            for rel in &validated {
                if cancel.is_cancelled() {
                    return Err(AtlasError::Cancelled);
                }

                // Walk & pin root + EVERY intermediate dir + fail-closed leaf handle (Fixes P0-3 & Finding 3!).
                let mut file = match open_verified_descendant_file(root, expected_root_id, rel)? {
                    SafeDescendantOpen::File(f) => f,
                    SafeDescendantOpen::Skip(reason) => {
                        excluded.push(ExcludedZipEntry {
                            rel_path: rel.clone(),
                            reason,
                        });
                        continue;
                    }
                };

                let file_len = file.metadata().map(|m| m.len()).unwrap_or(0);
                let need_zip64 = file_len >= ZIP64_THRESHOLD_BYTES
                    || total_uncompressed.saturating_add(file_len) >= ZIP64_THRESHOLD_BYTES;
                let opts = SimpleFileOptions::default()
                    .compression_method(CompressionMethod::Deflated)
                    .large_file(need_zip64);

                writer
                    .start_file(rel.as_str(), opts)
                    .map_err(|e| AtlasError::Platform(format!("zip start_file {rel}: {e}")))?;

                let mut hasher = Sha256::new();
                let mut buf = [0u8; 64 * 1024];
                let mut bytes_written = 0u64;
                loop {
                    let n = file.read(&mut buf)?;
                    if n == 0 {
                        break;
                    }
                    hasher.update(&buf[..n]);
                    writer.write_all(&buf[..n])?;
                    bytes_written += n as u64;
                }
                let sha_hex = format_sha256(&hasher.finalize());
                total_uncompressed = total_uncompressed.saturating_add(bytes_written);
                included.push(IncludedZipEntry {
                    rel_path: rel.clone(),
                    bytes: bytes_written,
                    sha256: sha_hex,
                });
            }

            let manifest_md = render_archive_manifest(
                project_name,
                run_id,
                plan_id,
                sampling_mode,
                &included,
                &excluded,
            );
            let manifest_bytes = manifest_md.as_bytes();
            let manifest_sha = format_sha256(&Sha256::digest(manifest_bytes));
            let manifest_opts = SimpleFileOptions::default()
                .compression_method(CompressionMethod::Deflated)
                .large_file(total_uncompressed >= ZIP64_THRESHOLD_BYTES);
            writer
                .start_file(MANIFEST_NAME, manifest_opts)
                .map_err(|e| AtlasError::Platform(format!("zip start_file manifest: {e}")))?;
            writer.write_all(manifest_bytes)?;

            let inner_file = writer
                .finish()
                .map_err(|e| AtlasError::Platform(format!("zip finish failed: {e}")))?;
            inner_file.flush()?;
            inner_file.sync_all()?;
            manifest_sha
        };

        Ok((included, excluded.len(), total_uncompressed, manifest_sha256))
    })();

    match build_res {
        Ok((inc, exc_len, tot, msha)) => Ok((staged, inc, exc_len, tot, msha)),
        Err(err) => {
            staged.delete_self();
            Err(err)
        }
    }
}

fn verify_reopened_zip(
    reopened_file: &mut File,
    expected_entries: &[IncludedZipEntry],
    expected_manifest_sha256: &str,
    cancel: &CancellationToken,
) -> Result<()> {
    reopened_file.seek(SeekFrom::Start(0))?;
    let mut archive = ZipArchive::new(reopened_file)
        .map_err(|e| AtlasError::Platform(format!("re-open ZIP verification failed: {e}")))?;

    let expected_total = expected_entries.len() + 1;
    if archive.len() != expected_total {
        return Err(AtlasError::Platform(format!(
            "re-open ZIP entry count mismatch: expected {expected_total}, found {}",
            archive.len()
        )));
    }

    let mut expected_map: HashMap<&str, (&str, Option<u64>)> =
        HashMap::with_capacity(expected_total);
    for e in expected_entries {
        expected_map.insert(e.rel_path.as_str(), (e.sha256.as_str(), Some(e.bytes)));
    }
    expected_map.insert(MANIFEST_NAME, (expected_manifest_sha256, None));

    let mut buf = [0u8; 64 * 1024];
    for i in 0..archive.len() {
        if cancel.is_cancelled() {
            return Err(AtlasError::Cancelled);
        }
        let mut entry = archive
            .by_index(i)
            .map_err(|e| AtlasError::Platform(format!("ZIP verify entry #{i} failed: {e}")))?;
        let name = entry.name().to_string();
        let Some((exp_sha, exp_len)) = expected_map.remove(name.as_str()) else {
            return Err(AtlasError::Platform(format!(
                "unexpected ZIP entry during re-open verification: {name}"
            )));
        };

        let mut hasher = Sha256::new();
        let mut actual_len = 0u64;
        loop {
            let n = entry.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            actual_len += n as u64;
        }
        let actual_sha = format_sha256(&hasher.finalize());
        if actual_sha != exp_sha {
            return Err(AtlasError::Platform(format!(
                "ZIP SHA-256 mismatch for {name}: expected {exp_sha}, got {actual_sha}"
            )));
        }
        if let Some(len) = exp_len {
            if actual_len != len {
                return Err(AtlasError::Platform(format!(
                    "ZIP byte length mismatch for {name}: expected {len}, got {actual_len}"
                )));
            }
        }
    }

    if !expected_map.is_empty() {
        return Err(AtlasError::Platform(format!(
            "ZIP verification missing {} expected entries",
            expected_map.len()
        )));
    }
    Ok(())
}

fn render_archive_manifest(
    project_name: &str,
    run_id: &str,
    plan_id: &str,
    sampling_mode: &str,
    included: &[IncludedZipEntry],
    excluded: &[ExcludedZipEntry],
) -> String {
    let mut md = String::new();
    md.push_str("# Atlas Archive Manifest\n\n");
    md.push_str(&format!("- **Project**: `{project_name}`\n"));
    md.push_str(&format!("- **Plan ID**: `{plan_id}`\n"));
    md.push_str(&format!("- **Run ID**: `{run_id}`\n"));
    md.push_str(&format!("- **Sampling Mode**: `{sampling_mode}`\n"));
    md.push_str(&format!("- **Included Files**: {}\n", included.len()));
    md.push_str(&format!("- **Excluded Items**: {}\n\n", excluded.len()));

    md.push_str("## Explicitly Not Included\n\n");
    md.push_str("- Git history / `.git` object store (use `export_bundle` for full Git history)\n");
    md.push_str("- NTFS Alternate Data Streams (ADS)\n");
    md.push_str("- Windows ACLs / security descriptors\n");
    md.push_str("- Symlinks / NTFS junctions / cloud placeholders\n\n");

    md.push_str("## Included Files (SHA-256 Verified)\n\n");
    md.push_str("| Path | Bytes | SHA-256 |\n");
    md.push_str("| :--- | ---: | :--- |\n");
    for inc in included {
        md.push_str(&format!(
            "| `{}` | {} | `{}` |\n",
            inc.rel_path, inc.bytes, inc.sha256
        ));
    }

    md.push_str("\n## Excluded Items\n\n");
    if excluded.is_empty() {
        md.push_str("_None_\n");
    } else {
        md.push_str("| Path | Reason |\n");
        md.push_str("| :--- | :--- |\n");
        for exc in excluded {
            md.push_str(&format!("| `{}` | `{}` |\n", exc.rel_path, exc.reason));
        }
    }
    md
}

fn normalize_zip_rel_path_raw(raw: &str) -> String {
    raw.replace('\\', "/").trim_start_matches("./").to_string()
}

pub fn validate_safe_zip_rel_path(raw: &str) -> Result<String> {
    if raw.contains('\0') {
        return Err(AtlasError::InvalidArgument(
            "unsafe ZIP path containing NUL byte".to_string(),
        ));
    }
    let norm = raw.replace('\\', "/");
    if norm.is_empty() || norm.starts_with('/') || norm.ends_with('/') {
        return Err(AtlasError::InvalidArgument(format!(
            "unsafe ZIP relative path: '{raw}'"
        )));
    }
    let bytes = norm.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(AtlasError::InvalidArgument(format!(
            "absolute drive path forbidden in ZIP: '{raw}'"
        )));
    }
    for seg in norm.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(AtlasError::InvalidArgument(format!(
                "unsafe traversal segment in ZIP path: '{raw}'"
            )));
        }
        // Reject Windows path-normalization hazards: trailing dot or space (e.g. `ARCHIVE_MANIFEST.md.`
        // aliasing `ARCHIVE_MANIFEST.md` on extraction!), illegal Win32 chars, and reserved device names (Fixes R4 Finding 21!).
        if seg.ends_with('.') || seg.ends_with(' ') {
            return Err(AtlasError::InvalidArgument(format!(
                "Windows trailing dot/space segment forbidden in ZIP path: '{raw}'"
            )));
        }
        if seg.bytes().any(|b| b < 0x20 || matches!(b, b'<' | b'>' | b':' | b'"' | b'|' | b'?' | b'*')) {
            return Err(AtlasError::InvalidArgument(format!(
                "Windows illegal filename character in ZIP path: '{raw}'"
            )));
        }
        // Reject ALL Windows DOS device names recognized by `RtlIsDosDeviceName_U`, including
        // `COM0`-`COM9`, superscript `COM¹`/`COM²`/`COM³`, `LPT0`-`LPT9`, superscript `LPT¹`/`LPT²`/`LPT³`,
        // `CON`, `PRN`, `AUX`, `NUL`, `CONIN$`, `CONOUT$`, and `CLOCK$` (with or without extensions)! (Fixes R5 Item 12!)
        let stem = seg
            .split('.')
            .next()
            .unwrap_or(seg)
            .trim_end_matches(' ')
            .to_ascii_uppercase();
        let is_dos_digit = |c: char| {
            c.is_ascii_digit() || matches!(c, '\u{00B9}' | '\u{00B2}' | '\u{00B3}')
        };
        let is_reserved_device = matches!(
            stem.as_str(),
            "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$" | "CLOCK$"
        ) || stem.strip_prefix("COM").is_some_and(|rest| {
            let mut chars = rest.chars();
            matches!((chars.next(), chars.next()), (Some(c), None) if is_dos_digit(c))
        }) || stem.strip_prefix("LPT").is_some_and(|rest| {
            let mut chars = rest.chars();
            matches!((chars.next(), chars.next()), (Some(c), None) if is_dos_digit(c))
        });
        if is_reserved_device {
            return Err(AtlasError::InvalidArgument(format!(
                "Windows reserved device name forbidden in ZIP path: '{raw}'"
            )));
        }
    }
    Ok(norm)
}

pub fn is_default_sensitive_path(rel_posix: &str) -> bool {
    let fname = rel_posix
        .rsplit('/')
        .next()
        .unwrap_or(rel_posix)
        .to_ascii_lowercase();

    if matches!(
        fname.as_str(),
        ".env.example" | ".env.sample" | ".env.template" | ".env.dist"
    ) {
        return false;
    }
    if fname == ".env" || fname.starts_with(".env.") {
        return true;
    }
    if matches!(
        fname.as_str(),
        "id_rsa"
            | "id_ed25519"
            | "id_ecdsa"
            | "id_dsa"
            | ".npmrc"
            | ".pypirc"
            | ".netrc"
            | "credentials.json"
            | "secrets.json"
            | "secrets.yaml"
            | "secrets.yml"
    ) {
        return true;
    }
    for ext in [".pem", ".key", ".p12", ".pfx", ".jks", ".kdbx", ".ppk"] {
        if fname.ends_with(ext) {
            return true;
        }
    }
    if fname.contains("secret") || fname.contains("credential") || fname.contains("private_key") {
        return true;
    }
    false
}

fn format_sha256(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(64);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_unsafe_zip_paths() {
        assert!(validate_safe_zip_rel_path("../secret.txt").is_err());
        assert!(validate_safe_zip_rel_path("a/../b.txt").is_err());
        assert!(validate_safe_zip_rel_path("/etc/passwd").is_err());
        assert!(validate_safe_zip_rel_path(r"C:\Windows\win.ini").is_err());
        assert_eq!(validate_safe_zip_rel_path("src/main.rs").unwrap(), "src/main.rs");
    }

    #[test]
    fn sensitive_file_filter_matches_expected_patterns() {
        assert!(is_default_sensitive_path(".env"));
        assert!(is_default_sensitive_path("config/.env.production"));
        assert!(!is_default_sensitive_path(".env.example"));
        assert!(is_default_sensitive_path("keys/server.pem"));
        assert!(is_default_sensitive_path("my_secret_token.txt"));
        assert!(!is_default_sensitive_path("src/lib.rs"));
    }
}
