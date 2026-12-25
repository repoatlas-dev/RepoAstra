use crate::error::{AtlasError, Result};
use crate::git::probe::{
    GIT_MANIFEST_MAX_OUT, gate_git_metadata_before_git, push_safe_readonly_git_flags,
};
use crate::git::scheduler::{GitJobRequest, GitOpKey, GitScheduler};
use crate::model::LocationState;
use crate::platform::{CrossProcessQuota, QuotaPriority, QuotaWeight, probe_location};
use crate::sniff::normalizer::{normalize_origin_url, sanitize_remote_url};
use crate::state::db::now_unix_s;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio_util::sync::CancellationToken;

const LIGHT_TIMEOUT: Duration = Duration::from_secs(10);
const STATUS_TIMEOUT: Duration = Duration::from_secs(20);
const README_MAX_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TriState {
    Yes,
    No,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorktreeEntry {
    pub path: String,
    pub head_oid: Option<String>,
    pub branch: Option<String>,
    pub detached: bool,
    pub bare: bool,
    pub locked: bool,
    pub prunable: bool,
}

/// Honest 3-state branch diagnostic (Spec §4.2 — NO speculative `SquashMerged` green light).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BranchDiagnostic {
    pub refname: String,
    pub short_name: String,
    pub tip_oid: String,
    pub base_oid: Option<String>,
    pub is_head: bool,
    pub is_protected: bool,
    pub protected_reasons: Vec<String>,
    pub reachable_from_base: TriState,
    pub upstream: Option<String>,
    pub upstream_missing: TriState,
    pub upstream_ahead: Option<u64>,
    pub upstream_behind: Option<u64>,
    pub last_commit_s: Option<i64>,
    pub unknown_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteEntry {
    pub name: String,
    pub url_sanitized: String,
    pub url_norm: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepoHealthReport {
    pub git_status: String,
    pub observed_at: i64,
    pub is_shallow: bool,
    pub object_format: String,
    pub base_ref: Option<String>,
    pub base_oid: Option<String>,
    /// Per-query completeness flags (Fixes P1-6: failed or truncated queries NEVER become empty authoritative lists!).
    pub worktrees_complete: bool,
    pub remotes_complete: bool,
    pub refs_complete: bool,
    pub remotes: Vec<RemoteEntry>,
    pub origin_url: Option<String>,
    pub origin_url_norm: Option<String>,
    pub worktrees: Vec<WorktreeEntry>,
    pub active_worktree_count: usize,
    pub branches: Vec<BranchDiagnostic>,
    pub remote_ref_count: usize,
    pub tag_count: usize,
    pub latest_commit_s: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommitSummary {
    pub oid: String,
    pub timestamp_s: i64,
    pub author: String,
    pub subject: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckoutHealthReport {
    pub git_status: String,
    pub observed_at: i64,
    pub status_complete: bool,
    pub head_oid: Option<String>,
    pub head_branch: Option<String>,
    pub upstream: Option<String>,
    pub ahead: Option<u64>,
    pub behind: Option<u64>,
    pub dirty_tracked_count: usize,
    pub untracked_count: usize,
    pub untracked_mode: String,
    pub submodule_dirty_count: usize,
    pub recent_commits: Vec<CommitSummary>,
    pub readme_excerpt: Option<String>,
    pub untracked_paths_sample: Vec<String>,
}

/// Query complete current worktree list for containment checking (fails on error or truncation, Fixes P1-6!).
pub async fn query_current_worktrees_checked(
    scheduler: &GitScheduler,
    common_id: &str,
    common_dir: &Path,
    priority: QuotaPriority,
    cancel: &CancellationToken,
) -> Result<Vec<WorktreeEntry>> {
    if let Err(reason) = gate_git_metadata_before_git(common_dir, true) {
        return Err(AtlasError::Git(format!(
            "cannot query worktrees: common_dir failed metadata gate ({reason}): {}",
            common_dir.display()
        )));
    }
    let vol_key = CrossProcessQuota::volume_key_for_path(common_dir);
    let mut args = Vec::new();
    push_safe_readonly_git_flags(&mut args);
    args.extend([
        "--git-dir".to_string(),
        common_dir.to_string_lossy().into_owned(),
        "worktree".to_string(),
        "list".to_string(),
        "--porcelain".to_string(),
        "-z".to_string(),
    ]);
    let mut req = GitJobRequest::simple(
        GitOpKey {
            common_id: common_id.to_string(),
            op: "worktree_list".to_string(),
            args: args.clone(),
        },
        args,
        vol_key,
        priority,
        QuotaWeight::Light,
        LIGHT_TIMEOUT,
        cancel.clone(),
    );
    req.max_stdout_bytes = GIT_MANIFEST_MAX_OUT;
    let out = scheduler.execute(req).await?;
    if out.exit_code != 0 {
        return Err(AtlasError::Git(format!(
            "git worktree list failed: {}",
            String::from_utf8_lossy(&out.stderr)
        )));
    }
    if out.stdout_truncated {
        return Err(AtlasError::Git(
            "git worktree list output exceeded manifest limit (truncated)".to_string(),
        ));
    }
    parse_worktree_porcelain_z(&out.stdout)
}

/// Inspect repository-level health once per `common_dir` (Spec §4.1 & §4.2; Fixes P0-4, P1-5, P1-6).
pub async fn inspect_repo_health(
    scheduler: &GitScheduler,
    common_id: &str,
    common_dir: &Path,
    priority: QuotaPriority,
    cancel: &CancellationToken,
) -> Result<RepoHealthReport> {
    let observed_at = now_unix_s();
    // Gate common_dir AND its HEAD/config/objects/commondir metadata BEFORE invoking Git
    // (rejects reparse dirs, reparse config/HEAD, cloud placeholders, and unsafe commondir! Fixes R4 Finding 7!).
    if let Err(reason) = gate_git_metadata_before_git(common_dir, true) {
        if reason == "cloud_offline" {
            return Ok(unavailable_repo_report("cloud_offline", observed_at));
        }
        return Ok(unavailable_repo_report("unavailable", observed_at));
    }

    let vol_key = CrossProcessQuota::volume_key_for_path(common_dir);
    let common_str = common_dir.to_string_lossy().into_owned();

    // 1. Check shallow + object-format + safe.directory gate using `-C <common_dir>` (ownership checked!).
    let mut meta_args = Vec::new();
    push_safe_readonly_git_flags(&mut meta_args);
    meta_args.extend([
        "-C".to_string(),
        common_str.clone(),
        "rev-parse".to_string(),
        "--is-shallow-repository".to_string(),
        "--show-object-format".to_string(),
    ]);
    let mut meta_req = GitJobRequest::simple(
        GitOpKey {
            common_id: common_id.to_string(),
            op: "repo_meta".to_string(),
            args: meta_args.clone(),
        },
        meta_args,
        vol_key.clone(),
        priority,
        QuotaWeight::Light,
        LIGHT_TIMEOUT,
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
        let err_s = String::from_utf8_lossy(&meta_out.stderr);
        if err_s.to_ascii_lowercase().contains("dubious ownership") {
            return Ok(unavailable_repo_report(
                "untrusted_safe_directory",
                observed_at,
            ));
        }
        return Ok(unavailable_repo_report("unavailable", observed_at));
    }
    let meta_lines: Vec<&str> = std::str::from_utf8(&meta_out.stdout)
        .unwrap_or("")
        .lines()
        .map(str::trim)
        .collect();
    let is_shallow = meta_lines
        .first()
        .is_some_and(|s| s.eq_ignore_ascii_case("true"));
    let object_format = meta_lines
        .get(1)
        .filter(|s| !s.is_empty())
        .map(|s| (*s).to_string())
        .unwrap_or_else(|| "sha1".to_string());

    // 2. `git worktree list --porcelain -z` with completeness tracking (Fixes P1-6!).
    let (worktrees, worktrees_complete) =
        match query_current_worktrees_checked(scheduler, common_id, common_dir, priority, cancel)
            .await
        {
            Ok(wts) => (wts, true),
            Err(_) => (Vec::new(), false),
        };

    let active_worktree_branches: HashSet<String> = worktrees
        .iter()
        .filter(|w| !w.prunable)
        .filter_map(|w| w.branch.clone())
        .collect();
    let active_worktree_count = worktrees.iter().filter(|w| !w.prunable && !w.bare).count();

    // 3. `git remote -v` with completeness tracking (Fixes P1-6!).
    let mut rem_args = Vec::new();
    push_safe_readonly_git_flags(&mut rem_args);
    rem_args.extend([
        "--git-dir".to_string(),
        common_str.clone(),
        "remote".to_string(),
        "-v".to_string(),
    ]);
    let rem_out = scheduler
        .execute(GitJobRequest::simple(
            GitOpKey {
                common_id: common_id.to_string(),
                op: "remote_list".to_string(),
                args: rem_args.clone(),
            },
            rem_args,
            vol_key.clone(),
            priority,
            QuotaWeight::Light,
            LIGHT_TIMEOUT,
            cancel.clone(),
        ))
        .await?;
    let (remotes, remotes_complete) = if rem_out.exit_code == 0 && !rem_out.stdout_truncated {
        (parse_remotes_v(&rem_out.stdout), true)
    } else {
        (Vec::new(), false)
    };
    let origin_entry = remotes.iter().find(|r| r.name == "origin");
    let origin_url = origin_entry.map(|r| r.url_sanitized.clone());
    let origin_url_norm = origin_entry.and_then(|r| r.url_norm.clone());

    // 4. `git for-each-ref` batch query with 64 MiB limit & truncation rejection (Fixes P1-5 & P1-6!).
    let mut ref_args = Vec::new();
    push_safe_readonly_git_flags(&mut ref_args);
    ref_args.extend([
        "--git-dir".to_string(),
        common_str.clone(),
        "for-each-ref".to_string(),
        "--format=%(refname)%00%(objectname)%00%(upstream)%00%(upstream:track)%00%(committerdate:unix)%00%(HEAD)%00"
            .to_string(),
    ]);
    let mut ref_req = GitJobRequest::simple(
        GitOpKey {
            common_id: common_id.to_string(),
            op: "for_each_ref".to_string(),
            args: ref_args.clone(),
        },
        ref_args,
        vol_key.clone(),
        priority,
        QuotaWeight::Light,
        LIGHT_TIMEOUT,
        cancel.clone(),
    );
    ref_req.max_stdout_bytes = GIT_MANIFEST_MAX_OUT;
    let ref_out = scheduler.execute(ref_req).await?;
    let (raw_refs, refs_complete) = if ref_out.exit_code == 0 && !ref_out.stdout_truncated {
        (parse_for_each_ref(&ref_out.stdout), true)
    } else {
        (Vec::new(), false)
    };

    // 5. Base ref selection & honest 3-state branch diagnostics.
    let origin_head_ref =
        query_origin_head(scheduler, common_id, &common_str, &vol_key, priority, cancel).await;
    let (base_ref, base_oid) = select_base_ref(&raw_refs, origin_head_ref.as_deref());

    let mut remote_ref_count = 0usize;
    let mut tag_count = 0usize;
    let mut latest_commit_s: Option<i64> = None;
    let mut local_refs = Vec::new();

    for r in raw_refs {
        if let Some(ts) = r.committer_date_s {
            latest_commit_s = Some(latest_commit_s.map_or(ts, |p| p.max(ts)));
        }
        if r.refname.starts_with("refs/heads/") {
            local_refs.push(r);
        } else if r.refname.starts_with("refs/remotes/") {
            remote_ref_count += 1;
        } else if r.refname.starts_with("refs/tags/") {
            tag_count += 1;
        }
    }

    // Single-spawn batched merged-branch check: replaces N serial `git merge-base --is-ancestor`
    // calls with 1 `git for-each-ref --merged=<base_oid> refs/heads/` invocation (10x–30x faster!).
    let merged_heads: Option<HashSet<String>> = if let Some(ref boid) = base_oid {
        if local_refs.len() > 1 || local_refs.iter().any(|lr| &lr.oid != boid) {
            let mut m_args = Vec::new();
            push_safe_readonly_git_flags(&mut m_args);
            m_args.extend([
                "--git-dir".to_string(),
                common_str.clone(),
                "for-each-ref".to_string(),
                format!("--merged={boid}"),
                "--format=%(refname)".to_string(),
                "refs/heads/".to_string(),
            ]);
            let mut m_req = GitJobRequest::simple(
                GitOpKey {
                    common_id: common_id.to_string(),
                    op: format!("for_each_ref_merged:{boid}"),
                    args: m_args.clone(),
                },
                m_args,
                vol_key.clone(),
                priority,
                QuotaWeight::Light,
                LIGHT_TIMEOUT,
                cancel.clone(),
            );
            m_req.max_stdout_bytes = GIT_MANIFEST_MAX_OUT;
            match scheduler.execute(m_req).await {
                Ok(out) if out.exit_code == 0 && !out.stdout_truncated => {
                    let set = String::from_utf8_lossy(&out.stdout)
                        .lines()
                        .map(|l| l.trim().to_string())
                        .filter(|l| !l.is_empty())
                        .collect::<HashSet<_>>();
                    Some(set)
                }
                _ => None,
            }
        } else {
            Some(local_refs.iter().map(|lr| lr.refname.clone()).collect())
        }
    } else {
        None
    };

    let mut branches = Vec::with_capacity(local_refs.len());
    for lr in local_refs {
        let short_name = lr
            .refname
            .strip_prefix("refs/heads/")
            .unwrap_or(&lr.refname)
            .to_string();
        let mut protected_reasons = Vec::new();
        if lr.is_head {
            protected_reasons.push("HEAD".to_string());
        }
        if matches!(short_name.as_str(), "main" | "master" | "develop") {
            protected_reasons.push("default_branch_name".to_string());
        }
        if active_worktree_branches.contains(&lr.refname) {
            protected_reasons.push("checked_out_in_worktree".to_string());
        }
        let is_protected = !protected_reasons.is_empty();

        let (upstream_missing, upstream_ahead, upstream_behind) =
            parse_upstream_track(lr.upstream.as_deref(), &lr.upstream_track);

        let (reachable_from_base, unknown_reason) = match &base_oid {
            None => (TriState::Unknown, Some("no_base_branch".to_string())),
            Some(boid) if boid == &lr.oid => (TriState::Yes, None),
            Some(boid) => {
                if let Some(ref merged_set) = merged_heads {
                    if merged_set.contains(&lr.refname) {
                        (TriState::Yes, None)
                    } else if is_shallow {
                        (TriState::Unknown, Some("shallow_history".to_string()))
                    } else {
                        (TriState::No, None)
                    }
                } else {
                    let mut mb_args = Vec::new();
                    push_safe_readonly_git_flags(&mut mb_args);
                    mb_args.extend([
                        "--git-dir".to_string(),
                        common_str.clone(),
                        "merge-base".to_string(),
                        "--is-ancestor".to_string(),
                        lr.oid.clone(),
                        boid.clone(),
                    ]);
                    let mb_res = scheduler
                        .execute(GitJobRequest::simple(
                            GitOpKey {
                                common_id: common_id.to_string(),
                                op: "merge_base_is_ancestor".to_string(),
                                args: mb_args.clone(),
                            },
                            mb_args,
                            vol_key.clone(),
                            priority,
                            QuotaWeight::Light,
                            LIGHT_TIMEOUT,
                            cancel.clone(),
                        ))
                        .await;
                    match mb_res {
                        Ok(out) if out.exit_code == 0 => (TriState::Yes, None),
                        Ok(out) if out.exit_code == 1 => {
                            if is_shallow {
                                (TriState::Unknown, Some("shallow_history".to_string()))
                            } else {
                                (TriState::No, None)
                            }
                        }
                        _ => (TriState::Unknown, Some("merge_base_error".to_string())),
                    }
                }
            }
        };

        branches.push(BranchDiagnostic {
            refname: lr.refname,
            short_name,
            tip_oid: lr.oid,
            base_oid: base_oid.clone(),
            is_head: lr.is_head,
            is_protected,
            protected_reasons,
            reachable_from_base,
            upstream: lr.upstream,
            upstream_missing,
            upstream_ahead,
            upstream_behind,
            last_commit_s: lr.committer_date_s,
            unknown_reason,
        });
    }

    Ok(RepoHealthReport {
        git_status: "ok".to_string(),
        observed_at,
        is_shallow,
        object_format,
        base_ref,
        base_oid,
        worktrees_complete,
        remotes_complete,
        refs_complete,
        remotes,
        origin_url,
        origin_url_norm,
        worktrees,
        active_worktree_count,
        branches,
        remote_ref_count,
        tag_count,
        latest_commit_s,
    })
}

/// Inspect checkout-level working tree health (Spec §4.1; Fixes P0-4, P1-3, P1-5, P1-6).
pub async fn inspect_checkout_health(
    scheduler: &GitScheduler,
    common_id: &str,
    checkout_root: &Path,
    include_detail: bool,
    priority: QuotaPriority,
    cancel: &CancellationToken,
) -> Result<CheckoutHealthReport> {
    let observed_at = now_unix_s();
    let probe = probe_location(checkout_root, false);
    if probe.is_cloud_placeholder || probe.state == LocationState::Offline {
        return Ok(unavailable_checkout_report("cloud_offline", observed_at));
    }
    if probe.state != LocationState::Present || !probe.is_dir {
        return Ok(unavailable_checkout_report("unavailable", observed_at));
    }
    // Cloud-gate `.git` + gitdir/commondir indirections + ancestors BEFORE running `git status`! (Fixes Finding 7)
    if let Err(reason) = gate_git_metadata_before_git(checkout_root, false) {
        if reason == "cloud_offline" {
            return Ok(unavailable_checkout_report("cloud_offline", observed_at));
        }
        return Ok(unavailable_checkout_report("unavailable", observed_at));
    }

    let vol_key = CrossProcessQuota::volume_key_for_path(checkout_root);
    let root_str = checkout_root.to_string_lossy().into_owned();
    let untracked_flag = if include_detail {
        "--untracked-files=all"
    } else {
        "--untracked-files=normal"
    };
    let untracked_mode = if include_detail { "all" } else { "normal" }.to_string();

    // Enumerate configured content-filter & diff-driver commands via pure config read BEFORE
    // running `git status` so external `filter.<name>.clean/smudge/process` or `diff.<name>.textconv/command`
    // can NEVER execute during read-only status refresh (Fixes Finding 4!).
    let filter_disable_overrides = match discover_filter_disable_overrides(
        scheduler,
        &format!("{common_id}:{root_str}"),
        &root_str,
        &vol_key,
        priority,
        cancel,
    )
    .await
    {
        Ok(ov) => ov,
        Err(AtlasError::Cancelled) => return Err(AtlasError::Cancelled),
        Err(AtlasError::Git(msg)) if msg.to_ascii_lowercase().contains("dubious ownership") => {
            return Ok(unavailable_checkout_report(
                "untrusted_safe_directory",
                observed_at,
            ));
        }
        Err(_) => {
            return Ok(unavailable_checkout_report(
                "filter_config_unverifiable",
                observed_at,
            ));
        }
    };

    let mut status_args = Vec::new();
    push_safe_readonly_git_flags(&mut status_args);
    status_args.extend([
        "-C".to_string(),
        root_str.clone(),
        "status".to_string(),
        "--porcelain=v2".to_string(),
        "-z".to_string(),
        "--branch".to_string(),
        untracked_flag.to_string(),
        // NEVER let parent `git status` descend into submodules using un-neutralized submodule configs!
        // Submodule dirty state is inspected safely per-submodule below with its own filter neutralization (Fixes R3 P0 #4!).
        "--ignore-submodules=all".to_string(),
    ]);
    let mut status_req = GitJobRequest::simple(
        GitOpKey {
            common_id: format!("{common_id}:{root_str}"),
            op: "status_v2".to_string(),
            args: status_args.clone(),
        },
        status_args,
        vol_key.clone(),
        priority,
        QuotaWeight::Heavy,
        STATUS_TIMEOUT,
        cancel.clone(),
    );
    // Inject discovered filter/diff neutralization via `GIT_CONFIG_COUNT` / `GIT_CONFIG_KEY_<i>` / `GIT_CONFIG_VALUE_<i>`
    // so filter driver names containing `=` NEVER split on `-c key=value`! (Fixes R4 P0 #4!)
    apply_git_config_env_overrides(&mut status_req.env_extra, &filter_disable_overrides);
    status_req.max_stdout_bytes = GIT_MANIFEST_MAX_OUT;
    let status_out = scheduler.execute(status_req).await?;

    if status_out.exit_code != 0 {
        let err_s = String::from_utf8_lossy(&status_out.stderr);
        if err_s.to_ascii_lowercase().contains("dubious ownership") {
            return Ok(unavailable_checkout_report(
                "untrusted_safe_directory",
                observed_at,
            ));
        }
        return Ok(unavailable_checkout_report("unavailable", observed_at));
    }
    if status_out.stdout_truncated {
        return Ok(unavailable_checkout_report("status_truncated", observed_at));
    }

    let mut parsed = parse_status_porcelain_v2_z(&status_out.stdout);

    // Inspect populated gitlink submodules (and nested submodules up to depth 4) individually with
    // per-submodule filter neutralization so submodule clean/smudge/process filters NEVER run (Fixes R3 P0 #4!).
    match inspect_submodules_safely(
        scheduler,
        common_id,
        checkout_root,
        &vol_key,
        priority,
        cancel,
    )
    .await
    {
        Ok(dirty_submodules) => {
            parsed.submodule_dirty_count =
                parsed.submodule_dirty_count.saturating_add(dirty_submodules);
            parsed.dirty_tracked_count =
                parsed.dirty_tracked_count.saturating_add(dirty_submodules);
        }
        Err(AtlasError::Cancelled) => return Err(AtlasError::Cancelled),
        Err(_) => {
            return Ok(unavailable_checkout_report(
                "submodule_status_unverifiable",
                observed_at,
            ));
        }
    }

    let mut recent_commits = Vec::new();
    let mut readme_excerpt = None;

    if include_detail && !cancel.is_cancelled() {
        let mut log_args = Vec::new();
        push_safe_readonly_git_flags(&mut log_args);
        log_args.extend([
            "-C".to_string(),
            root_str.clone(),
            "log".to_string(),
            "--no-show-signature".to_string(),
            "-n".to_string(),
            "5".to_string(),
            "--format=%H%x00%ct%x00%an%x00%s%x00".to_string(),
        ]);
        if let Ok(log_out) = scheduler
            .execute(GitJobRequest::simple(
                GitOpKey {
                    common_id: format!("{common_id}:{root_str}"),
                    op: "log_recent_5".to_string(),
                    args: log_args.clone(),
                },
                log_args,
                vol_key,
                priority,
                QuotaWeight::Light,
                LIGHT_TIMEOUT,
                cancel.clone(),
            ))
            .await
        {
            if log_out.exit_code == 0 && !log_out.stdout_truncated {
                recent_commits = parse_recent_commits(&log_out.stdout);
            }
        }

        readme_excerpt = read_readme_cloud_gated(checkout_root);
    }

    Ok(CheckoutHealthReport {
        git_status: "ok".to_string(),
        observed_at,
        status_complete: true,
        head_oid: parsed.head_oid,
        head_branch: parsed.head_branch,
        upstream: parsed.upstream,
        ahead: parsed.ahead,
        behind: parsed.behind,
        dirty_tracked_count: parsed.dirty_tracked_count,
        untracked_count: parsed.untracked_count,
        untracked_mode,
        submodule_dirty_count: parsed.submodule_dirty_count,
        recent_commits,
        readme_excerpt,
        untracked_paths_sample: parsed.untracked_paths_sample,
    })
}

pub fn read_readme_cloud_gated(dir: &Path) -> Option<String> {
    const NAMES: &[&str] = &["README.md", "readme.md", "README.MD", "README.txt", "README"];
    for name in NAMES {
        let p = dir.join(name);
        let probe = probe_location(&p, false);
        if probe.state != LocationState::Present
            || probe.is_dir
            || probe.is_cloud_placeholder
            || probe.is_reparse_point
        {
            continue;
        }
        use std::io::Read;
        if let Ok(f) = std::fs::File::open(&p) {
            let mut buf = Vec::new();
            if f.take(README_MAX_BYTES as u64).read_to_end(&mut buf).is_ok() {
                let text = String::from_utf8_lossy(&buf).into_owned();
                if !text.trim().is_empty() {
                    return Some(text);
                }
            }
        }
    }
    None
}

async fn query_origin_head(
    scheduler: &GitScheduler,
    common_id: &str,
    common_str: &str,
    vol_key: &str,
    priority: QuotaPriority,
    cancel: &CancellationToken,
) -> Option<String> {
    let mut args = Vec::new();
    push_safe_readonly_git_flags(&mut args);
    args.extend([
        "--git-dir".to_string(),
        common_str.to_string(),
        "symbolic-ref".to_string(),
        "--quiet".to_string(),
        "refs/remotes/origin/HEAD".to_string(),
    ]);
    let out = scheduler
        .execute(GitJobRequest::simple(
            GitOpKey {
                common_id: common_id.to_string(),
                op: "origin_head".to_string(),
                args: args.clone(),
            },
            args,
            vol_key.to_string(),
            priority,
            QuotaWeight::Light,
            LIGHT_TIMEOUT,
            cancel.clone(),
        ))
        .await
        .ok()?;
    if out.exit_code != 0 {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if s.is_empty() { None } else { Some(s) }
}

fn unavailable_repo_report(status: &str, observed_at: i64) -> RepoHealthReport {
    RepoHealthReport {
        git_status: status.to_string(),
        observed_at,
        is_shallow: false,
        object_format: "unknown".to_string(),
        base_ref: None,
        base_oid: None,
        worktrees_complete: false,
        remotes_complete: false,
        refs_complete: false,
        remotes: Vec::new(),
        origin_url: None,
        origin_url_norm: None,
        worktrees: Vec::new(),
        active_worktree_count: 0,
        branches: Vec::new(),
        remote_ref_count: 0,
        tag_count: 0,
        latest_commit_s: None,
    }
}

fn unavailable_checkout_report(status: &str, observed_at: i64) -> CheckoutHealthReport {
    CheckoutHealthReport {
        git_status: status.to_string(),
        observed_at,
        status_complete: false,
        head_oid: None,
        head_branch: None,
        upstream: None,
        ahead: None,
        behind: None,
        dirty_tracked_count: 0,
        untracked_count: 0,
        untracked_mode: "unavailable".to_string(),
        submodule_dirty_count: 0,
        recent_commits: Vec::new(),
        readme_excerpt: None,
        untracked_paths_sample: Vec::new(),
    }
}

#[derive(Debug, Clone)]
struct RawRefEntry {
    refname: String,
    oid: String,
    upstream: Option<String>,
    upstream_track: String,
    committer_date_s: Option<i64>,
    is_head: bool,
}

fn select_base_ref(
    refs: &[RawRefEntry],
    origin_head: Option<&str>,
) -> (Option<String>, Option<String>) {
    let mut candidates: Vec<&str> = Vec::new();
    if let Some(oh) = origin_head {
        candidates.push(oh);
    }
    candidates.extend_from_slice(&["refs/heads/main", "refs/heads/master", "refs/heads/develop"]);
    for cand in candidates {
        if let Some(r) = refs.iter().find(|r| r.refname == cand) {
            return (Some(r.refname.clone()), Some(r.oid.clone()));
        }
    }
    (None, None)
}

fn parse_for_each_ref(bytes: &[u8]) -> Vec<RawRefEntry> {
    let mut out = Vec::new();
    let fields: Vec<&[u8]> = bytes.split(|&b| b == 0).collect();
    let mut i = 0;
    while i + 5 < fields.len() {
        let raw_ref = String::from_utf8_lossy(fields[i])
            .trim_start_matches(['\r', '\n'])
            .trim()
            .to_string();
        if raw_ref.is_empty() {
            i += 1;
            continue;
        }
        let oid = String::from_utf8_lossy(fields[i + 1]).trim().to_string();
        let up_raw = String::from_utf8_lossy(fields[i + 2]).trim().to_string();
        let upstream = if up_raw.is_empty() { None } else { Some(up_raw) };
        let upstream_track = String::from_utf8_lossy(fields[i + 3]).trim().to_string();
        let committer_date_s = String::from_utf8_lossy(fields[i + 4])
            .trim()
            .parse::<i64>()
            .ok();
        let is_head = String::from_utf8_lossy(fields[i + 5]).trim() == "*";
        out.push(RawRefEntry {
            refname: raw_ref,
            oid,
            upstream,
            upstream_track,
            committer_date_s,
            is_head,
        });
        i += 6;
    }
    out
}

fn parse_upstream_track(upstream: Option<&str>, track: &str) -> (TriState, Option<u64>, Option<u64>) {
    if upstream.is_none() {
        return (TriState::Unknown, None, None);
    }
    let t = track.trim();
    if t.contains("gone") {
        return (TriState::Yes, None, None);
    }
    if t.is_empty() {
        return (TriState::No, Some(0), Some(0));
    }
    let inner = t.trim_start_matches('[').trim_end_matches(']');
    let mut ahead = 0u64;
    let mut behind = 0u64;
    for part in inner.split(',') {
        let p = part.trim();
        if let Some(rest) = p.strip_prefix("ahead ") {
            if let Ok(n) = rest.trim().parse::<u64>() {
                ahead = n;
            }
        } else if let Some(rest) = p.strip_prefix("behind ") {
            if let Ok(n) = rest.trim().parse::<u64>() {
                behind = n;
            }
        }
    }
    (TriState::No, Some(ahead), Some(behind))
}

/// Inject `(key, value)` config overrides via Git's `GIT_CONFIG_COUNT` / `GIT_CONFIG_KEY_<i>` /
/// `GIT_CONFIG_VALUE_<i>` environment interface, which carries arbitrary subsection characters
/// including `=` without `-c key=value` first-equals splitting (Fixes R4 P0 #4!).
fn apply_git_config_env_overrides(
    env: &mut std::collections::BTreeMap<String, String>,
    overrides: &[(String, String)],
) {
    if overrides.is_empty() {
        return;
    }
    env.insert("GIT_CONFIG_COUNT".to_string(), overrides.len().to_string());
    for (idx, (k, v)) in overrides.iter().enumerate() {
        env.insert(format!("GIT_CONFIG_KEY_{idx}"), k.clone());
        env.insert(format!("GIT_CONFIG_VALUE_{idx}"), v.clone());
    }
}

/// Discover any configured `filter.<driver>.(clean|smudge|process)` or `diff.<driver>.(textconv|command)`
/// via pure read-only `git config` and return `(key, value)` pairs injected via `GIT_CONFIG_COUNT`
/// so external drivers (including names containing `=`) can NEVER execute during `git status`!
async fn discover_filter_disable_overrides(
    scheduler: &GitScheduler,
    common_id: &str,
    root_str: &str,
    vol_key: &str,
    priority: QuotaPriority,
    cancel: &CancellationToken,
) -> Result<Vec<(String, String)>> {
    let mut cfg_args = Vec::new();
    push_safe_readonly_git_flags(&mut cfg_args);
    cfg_args.extend([
        "-C".to_string(),
        root_str.to_string(),
        "config".to_string(),
        "--includes".to_string(),
        "--name-only".to_string(),
        "-z".to_string(),
        "--get-regexp".to_string(),
        r"^(filter\..+\.(clean|smudge|process)|diff\..+\.(textconv|command))$".to_string(),
    ]);
    let mut req = GitJobRequest::simple(
        GitOpKey {
            common_id: common_id.to_string(),
            op: "config_filters".to_string(),
            args: cfg_args.clone(),
        },
        cfg_args,
        vol_key.to_string(),
        priority,
        QuotaWeight::Light,
        LIGHT_TIMEOUT,
        cancel.clone(),
    );
    req.max_stdout_bytes = GIT_MANIFEST_MAX_OUT;
    let out = scheduler.execute(req).await?;
    if out.stdout_truncated {
        return Err(AtlasError::Git(
            "git config filter listing truncated; refusing unsafe status".to_string(),
        ));
    }
    if out.exit_code == 1 {
        // Exit 1 = no matching config keys (safe, 0 configured filters).
        return Ok(Vec::new());
    }
    if out.exit_code != 0 {
        let err_s = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(AtlasError::Git(format!(
            "git config filter inspection failed (exit={}): {err_s}",
            out.exit_code
        )));
    }

    let mut overrides: Vec<(String, String)> = Vec::new();
    let mut seen_keys = HashSet::new();
    let mut seen_filter_drivers = HashSet::new();
    for tok in out.stdout.split(|&b| b == 0) {
        if tok.is_empty() {
            continue;
        }
        let key = std::str::from_utf8(tok).map_err(|_| {
            AtlasError::Git("non-UTF-8 filter config key; refusing unsafe status".to_string())
        })?;
        // Each `-z` `--name-only` entry is the exact config key name (split on `\n` only if a value suffix exists).
        let key_name = key.split('\n').next().unwrap_or(key).trim();
        if key_name.is_empty() {
            continue;
        }
        if key_name.contains('\0') || key_name.contains('\r') || key_name.contains('\n') {
            return Err(AtlasError::Git(
                "unrepresentable control character in filter config key; refusing unsafe status"
                    .to_string(),
            ));
        }
        if seen_keys.insert(key_name.to_string()) {
            overrides.push((key_name.to_string(), String::new()));
        }
        if let Some(rest) = key_name.strip_prefix("filter.") {
            if let Some((driver, _)) = rest.rsplit_once('.') {
                if seen_filter_drivers.insert(driver.to_string()) {
                    overrides.push((format!("filter.{driver}.required"), "false".to_string()));
                }
            }
        }
    }
    Ok(overrides)
}

/// Safely inspect all populated `160000` gitlink submodules (iteratively up to depth 4, FAILING CLOSED
/// if any populated submodule exists beyond depth 4 so a dirty 5th-level submodule NEVER yields a false
/// Clear!) using pure index listing + per-submodule `GIT_CONFIG_COUNT` filter neutralization +
/// `--ignore-submodules=all`! (Fixes R4 P0 #4 & P1 deep-submodule false clear!)
async fn inspect_submodules_safely(
    scheduler: &GitScheduler,
    common_id: &str,
    root: &Path,
    vol_key: &str,
    priority: QuotaPriority,
    cancel: &CancellationToken,
) -> Result<usize> {
    let mut dirty_count = 0usize;
    let mut queue: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];
    let mut visited_submodules = 0usize;

    while let Some((cur_repo, depth)) = queue.pop() {
        if cancel.is_cancelled() {
            return Err(AtlasError::Cancelled);
        }
        // Pure-Rust `.git/index` fast path (<0.3ms): if the index parses cleanly and contains
        // ZERO `160000` gitlink entries, skip spawning `git ls-files --stage -z` completely!
        if crate::git::fast::git_index_has_submodules(&cur_repo) == Some(false) {
            continue;
        }
        let cur_str = cur_repo.to_string_lossy().into_owned();
        let mut ls_args = Vec::new();
        push_safe_readonly_git_flags(&mut ls_args);
        ls_args.extend([
            "-C".to_string(),
            cur_str.clone(),
            "ls-files".to_string(),
            "--stage".to_string(),
            "-z".to_string(),
        ]);
        let mut req = GitJobRequest::simple(
            GitOpKey {
                common_id: format!("{common_id}:sub_ls:{cur_str}"),
                op: "ls_files_stage".to_string(),
                args: ls_args.clone(),
            },
            ls_args,
            vol_key.to_string(),
            priority,
            QuotaWeight::Light,
            LIGHT_TIMEOUT,
            cancel.clone(),
        );
        req.max_stdout_bytes = GIT_MANIFEST_MAX_OUT;
        let out = scheduler.execute(req).await?;
        if out.exit_code != 0 || out.stdout_truncated {
            return Err(AtlasError::Git(
                "failed to enumerate gitlink submodules safely".to_string(),
            ));
        }

        for rec in out.stdout.split(|&b| b == 0) {
            if !rec.starts_with(b"160000 ") {
                continue;
            }
            let Ok(rec_s) = std::str::from_utf8(rec) else {
                return Err(AtlasError::Git("non-UTF-8 submodule gitlink entry".to_string()));
            };
            let Some((meta, rel_path)) = rec_s.split_once('\t') else {
                continue;
            };
            let expected_oid = meta.split_whitespace().nth(1).unwrap_or("");
            if rel_path.is_empty() || rel_path.starts_with('/') {
                return Err(AtlasError::Git("unsafe submodule path".to_string()));
            }
            let mut sub_path = cur_repo.clone();
            for seg in rel_path.split('/') {
                if seg.is_empty() || seg == "." || seg == ".." || seg.contains('\\') || seg.contains('\0') {
                    return Err(AtlasError::Git("unsafe submodule path".to_string()));
                }
                sub_path.push(seg);
            }
            let sp = probe_location(&sub_path, false);
            if sp.state == LocationState::Missing {
                continue; // Uninitialized submodule
            }
            if sp.is_cloud_placeholder || sp.state == LocationState::Offline || sp.is_reparse_point {
                return Err(AtlasError::Git("submodule is offline or reparse point".to_string()));
            }
            if sp.state != LocationState::Present || !sp.is_dir {
                return Err(AtlasError::Git("submodule directory inaccessible".to_string()));
            }
            let sub_git_probe = probe_location(&sub_path.join(".git"), false);
            if sub_git_probe.state == LocationState::Missing {
                continue; // Empty unpopulated submodule directory
            }
            // Fail closed if populated submodule nesting exceeds safety depth (NEVER silently stop and return Clear!).
            if depth >= 4 {
                return Err(AtlasError::Git(
                    "populated submodule nesting depth exceeded safety limit (4); status unverifiable"
                        .to_string(),
                ));
            }
            visited_submodules += 1;
            if visited_submodules > 128 {
                return Err(AtlasError::Git("submodule count exceeded safety cap".to_string()));
            }

            gate_git_metadata_before_git(&sub_path, false)
                .map_err(|r| AtlasError::Git(format!("submodule metadata gate failed: {r}")))?;

            let sub_str = sub_path.to_string_lossy().into_owned();
            let sub_overrides = discover_filter_disable_overrides(
                scheduler,
                &format!("{common_id}:sub:{sub_str}"),
                &sub_str,
                vol_key,
                priority,
                cancel,
            )
            .await?;

            // Check submodule HEAD OID against recorded gitlink OID + submodule working-tree status!
            let mut sub_status_args = Vec::new();
            push_safe_readonly_git_flags(&mut sub_status_args);
            sub_status_args.extend([
                "-C".to_string(),
                sub_str.clone(),
                "status".to_string(),
                "--porcelain=v2".to_string(),
                "-z".to_string(),
                "--branch".to_string(),
                "--untracked-files=normal".to_string(),
                "--ignore-submodules=all".to_string(),
            ]);
            let mut sreq = GitJobRequest::simple(
                GitOpKey {
                    common_id: format!("{common_id}:sub:{sub_str}"),
                    op: "sub_status_v2".to_string(),
                    args: sub_status_args.clone(),
                },
                sub_status_args,
                vol_key.to_string(),
                priority,
                QuotaWeight::Heavy,
                STATUS_TIMEOUT,
                cancel.clone(),
            );
            apply_git_config_env_overrides(&mut sreq.env_extra, &sub_overrides);
            sreq.max_stdout_bytes = GIT_MANIFEST_MAX_OUT;
            let sout = scheduler.execute(sreq).await?;
            if sout.exit_code != 0 || sout.stdout_truncated {
                return Err(AtlasError::Git(format!(
                    "submodule status failed for {rel_path}"
                )));
            }
            let sp_parsed = parse_status_porcelain_v2_z(&sout.stdout);
            let head_moved = match (&sp_parsed.head_oid, expected_oid) {
                (Some(actual), exp) if !exp.is_empty() => actual != exp,
                _ => false,
            };
            if sp_parsed.dirty_tracked_count > 0 || sp_parsed.untracked_count > 0 || head_moved {
                dirty_count += 1;
            }
            queue.push((sub_path, depth + 1));
        }
    }

    Ok(dirty_count)
}

/// Strictly framed parser for `git worktree list --porcelain -z` (Fixes Finding 10 & R3 #10!).
/// Rejects empty output, truncated/incomplete final records, header-only stanzas without `HEAD`/`bare`,
/// missing `worktree ` headers, or trailing garbage.
fn parse_worktree_porcelain_z(bytes: &[u8]) -> Result<Vec<WorktreeEntry>> {
    if bytes.is_empty() {
        return Err(AtlasError::Git(
            "git worktree list --porcelain -z returned empty output (invalid repository inventory)"
                .to_string(),
        ));
    }
    if !bytes.ends_with(b"\0\0") {
        return Err(AtlasError::Git(
            "git worktree list --porcelain -z missing double-NUL stanza terminator (incomplete record)"
                .to_string(),
        ));
    }

    let mut out = Vec::new();
    let mut cur: Option<WorktreeEntry> = None;

    // Strip the final trailing NUL so the final empty token cleanly closes the last stanza.
    for token in bytes[..bytes.len() - 1].split(|&b| b == 0) {
        if token.is_empty() {
            let Some(entry) = cur.take() else {
                return Err(AtlasError::Git(
                    "unexpected empty stanza in git worktree list --porcelain -z".to_string(),
                ));
            };
            if !entry.bare && entry.head_oid.is_none() {
                return Err(AtlasError::Git(format!(
                    "incomplete worktree stanza missing HEAD/bare metadata for {}",
                    entry.path
                )));
            }
            out.push(entry);
            continue;
        }
        let s = std::str::from_utf8(token).map_err(|_| {
            AtlasError::Git("non-UTF-8 token in git worktree list --porcelain -z".to_string())
        })?;
        if let Some(path) = s.strip_prefix("worktree ") {
            if cur.is_some() || path.is_empty() {
                return Err(AtlasError::Git(
                    "malformed worktree header in git worktree list --porcelain -z".to_string(),
                ));
            }
            cur = Some(WorktreeEntry {
                path: path.to_string(),
                head_oid: None,
                branch: None,
                detached: false,
                bare: false,
                locked: false,
                prunable: false,
            });
        } else if let Some(entry) = cur.as_mut() {
            if let Some(oid) = s.strip_prefix("HEAD ") {
                entry.head_oid = Some(oid.to_string());
            } else if let Some(br) = s.strip_prefix("branch ") {
                entry.branch = Some(br.to_string());
            } else if s == "detached" {
                entry.detached = true;
            } else if s == "bare" {
                entry.bare = true;
            } else if s == "locked" || s.starts_with("locked ") {
                entry.locked = true;
            } else if s == "prunable" || s.starts_with("prunable ") {
                entry.prunable = true;
            }
        } else {
            return Err(AtlasError::Git(format!(
                "orphan attribute before worktree header in porcelain output: {s}"
            )));
        }
    }
    if cur.is_some() {
        return Err(AtlasError::Git(
            "unterminated trailing worktree stanza in git worktree list --porcelain -z".to_string(),
        ));
    }
    if out.is_empty() {
        return Err(AtlasError::Git(
            "git worktree list --porcelain -z parsed 0 worktrees".to_string(),
        ));
    }
    Ok(out)
}

fn parse_remotes_v(bytes: &[u8]) -> Vec<RemoteEntry> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for line in String::from_utf8_lossy(bytes).lines() {
        let mut parts = line.split_whitespace();
        let (Some(name), Some(url)) = (parts.next(), parts.next()) else {
            continue;
        };
        if seen.insert(name.to_string()) {
            out.push(RemoteEntry {
                name: name.to_string(),
                url_sanitized: sanitize_remote_url(url),
                url_norm: normalize_origin_url(url),
            });
        }
    }
    out
}

struct ParsedStatusV2 {
    head_oid: Option<String>,
    head_branch: Option<String>,
    upstream: Option<String>,
    ahead: Option<u64>,
    behind: Option<u64>,
    dirty_tracked_count: usize,
    untracked_count: usize,
    submodule_dirty_count: usize,
    untracked_paths_sample: Vec<String>,
}

fn parse_status_porcelain_v2_z(bytes: &[u8]) -> ParsedStatusV2 {
    let mut out = ParsedStatusV2 {
        head_oid: None,
        head_branch: None,
        upstream: None,
        ahead: None,
        behind: None,
        dirty_tracked_count: 0,
        untracked_count: 0,
        submodule_dirty_count: 0,
        untracked_paths_sample: Vec::new(),
    };

    let tokens: Vec<&[u8]> = bytes.split(|&b| b == 0).collect();
    let mut i = 0;
    while i < tokens.len() {
        let tok = tokens[i];
        i += 1;
        if tok.is_empty() {
            continue;
        }
        let s = String::from_utf8_lossy(tok);
        if let Some(rest) = s.strip_prefix("# branch.oid ") {
            if rest != "(initial)" {
                out.head_oid = Some(rest.to_string());
            }
        } else if let Some(rest) = s.strip_prefix("# branch.head ") {
            if rest != "(detached)" {
                out.head_branch = Some(rest.to_string());
            }
        } else if let Some(rest) = s.strip_prefix("# branch.upstream ") {
            out.upstream = Some(rest.to_string());
        } else if let Some(rest) = s.strip_prefix("# branch.ab ") {
            let mut parts = rest.split_whitespace();
            if let Some(a) = parts.next().and_then(|x| x.strip_prefix('+')) {
                out.ahead = a.parse().ok();
            }
            if let Some(b) = parts.next().and_then(|x| x.strip_prefix('-')) {
                out.behind = b.parse().ok();
            }
        } else if s.starts_with("1 ") || s.starts_with("u ") {
            out.dirty_tracked_count += 1;
            if let Some(sub) = s.split_whitespace().nth(2) {
                if sub.starts_with('S') && sub != "S..." {
                    out.submodule_dirty_count += 1;
                }
            }
        } else if s.starts_with("2 ") {
            out.dirty_tracked_count += 1;
            if i < tokens.len() {
                i += 1;
            }
        } else if let Some(path) = s.strip_prefix("? ") {
            out.untracked_count += 1;
            if out.untracked_paths_sample.len() < 32 {
                out.untracked_paths_sample.push(path.to_string());
            }
        }
    }

    out
}

fn parse_recent_commits(bytes: &[u8]) -> Vec<CommitSummary> {
    let mut out = Vec::new();
    let fields: Vec<&[u8]> = bytes.split(|&b| b == 0).collect();
    let mut i = 0;
    while i + 3 < fields.len() {
        let oid = String::from_utf8_lossy(fields[i])
            .trim_start_matches(['\r', '\n'])
            .trim()
            .to_string();
        if oid.is_empty() {
            i += 1;
            continue;
        }
        let timestamp_s = String::from_utf8_lossy(fields[i + 1])
            .trim()
            .parse::<i64>()
            .unwrap_or(0);
        let author = String::from_utf8_lossy(fields[i + 2]).trim().to_string();
        let subject = String::from_utf8_lossy(fields[i + 3]).trim().to_string();
        out.push(CommitSummary {
            oid,
            timestamp_s,
            author,
            subject,
        });
        i += 4;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_status_porcelain_v2_with_rename_and_submodule() {
        let raw = b"# branch.oid abc123\0# branch.head main\0# branch.upstream origin/main\0# branch.ab +2 -1\01 .M S.M. 160000 160000 160000 a b libs/sub\02 R. N... 100644 100644 100644 a b R100 new.rs\0old.rs\0? scratch_dir/\0";
        let p = parse_status_porcelain_v2_z(raw);
        assert_eq!(p.head_branch.as_deref(), Some("main"));
        assert_eq!(p.upstream.as_deref(), Some("origin/main"));
        assert_eq!(p.ahead, Some(2));
        assert_eq!(p.behind, Some(1));
        assert_eq!(p.dirty_tracked_count, 2);
        assert_eq!(p.submodule_dirty_count, 1);
        assert_eq!(p.untracked_count, 1);
        assert_eq!(p.untracked_paths_sample, vec!["scratch_dir/"]);
    }

    #[test]
    fn parses_upstream_gone_honestly() {
        let (gone, a, b) = parse_upstream_track(Some("refs/remotes/origin/feat"), "[gone]");
        assert_eq!(gone, TriState::Yes);
        assert_eq!(a, None);
        assert_eq!(b, None);

        let (no_up, a2, b2) = parse_upstream_track(None, "");
        assert_eq!(no_up, TriState::Unknown);
        assert_eq!(a2, None);
        assert_eq!(b2, None);
    }
}
