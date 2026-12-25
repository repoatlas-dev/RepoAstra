use crate::error::{AtlasError, Result};
use crate::git::probe::{GitProbeOutcome, GitRepoVerification, GitRunner};
use crate::model::{
    FileIdentity, LocationState, ProjectKind, ScanCoverage, ScanScope, ScanSummary, SourceCoverage,
    UncoveredPath,
};
use crate::platform::path::{
    NormalizedLocator, display_name_from_path, is_strict_descendant_exact_case,
    normalize_raw_locator, utf16le_bytes_to_osstring,
};
use crate::platform::{CrossProcessQuota, ProbeResult, probe_location};
use crate::sniff::agy::{CollectorOutput, collect_agy};
use crate::sniff::auto_roots::discover_auto_disk_roots;
use crate::sniff::claude::{ClaudeRoots, collect_claude};
use crate::sniff::codex::collect_codex;
use crate::sniff::disk::{
    DEFAULT_MAX_ENTRIES_PER_ROOT, DiskCandidate, DiskCandidateKind, DiskWalkRoot, walk_disk_roots,
};
use crate::sniff::ide::{IdeRoots, collect_ide};
use crate::state::db::{now_unix_s, open_reader_db};
use crate::warmup_cache::list_whitelist_entries;
use crate::state::lease::{
    LEASE_RENEW_INTERVAL_S, LeaseAcquireResult, LeaseToken, is_scan_cancel_requested,
};
use crate::state::repo::{
    EvidenceUpsert, LocationInput, list_scan_roots, reconcile_candidate_edges,
};
use crate::state::writer::{DbWriter, ObservationOp};
use rusqlite::Transaction;
use serde_json::json;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio_util::sync::CancellationToken;

#[derive(Debug, Clone, Default)]
pub struct SourceOverrides {
    pub agy_root: Option<PathBuf>,
    pub codex_root: Option<PathBuf>,
    pub claude_roots: Option<ClaudeRoots>,
    pub ide_roots: Option<IdeRoots>,
    pub auto_discover_disk: Option<bool>,
    pub disable_git: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum CacheKey {
    Id(FileIdentity),
    Path16(Vec<u8>),
}

#[derive(Debug, Clone)]
struct ResolvedTarget {
    project_key: String,
    project_name: String,
    project_kind: ProjectKind,
    git_detected: bool,
    git_trust: String,
    root: LocationInput,
    repo_common: Option<LocationInput>,
    checkout_gitdir: Option<LocationInput>,
    repo_facts_json: Option<String>,
    checkout_facts_json: Option<String>,
    specific_loc: Option<LocationInput>,
    basis_detail: String,
}

struct ResolutionContext<'a> {
    git: Option<&'a GitRunner>,
    quota: Option<&'a CrossProcessQuota>,
    now_s: i64,
    probe_cache: HashMap<Vec<u8>, ProbeResult>,
    git_cache: HashMap<(CacheKey, bool), GitProbeOutcome>,
    origin_cache: HashMap<Vec<u8>, Option<(String, Option<String>)>>,
    uncovered_seen: HashSet<(String, String)>,
    uncovered: Vec<UncoveredPath>,
}

impl<'a> ResolutionContext<'a> {
    fn new(
        git: Option<&'a GitRunner>,
        quota: Option<&'a CrossProcessQuota>,
        now_s: i64,
    ) -> Self {
        Self {
            git,
            quota,
            now_s,
            probe_cache: HashMap::new(),
            git_cache: HashMap::new(),
            origin_cache: HashMap::new(),
            uncovered_seen: HashSet::new(),
            uncovered: Vec::new(),
        }
    }

    fn record_uncovered(&mut self, path: String, reason: String) {
        if self.uncovered_seen.insert((path.clone(), reason.clone())) {
            self.uncovered.push(UncoveredPath { path, reason });
        }
    }

    fn probe_cached(&mut self, loc: &NormalizedLocator) -> ProbeResult {
        if let Some(p) = self.probe_cache.get(&loc.path16) {
            return p.clone();
        }
        let p = if loc.is_non_local {
            ProbeResult {
                state: LocationState::Unresolved,
                identity: None,
                is_dir: false,
                is_reparse_point: false,
                is_symlink_or_junction: false,
                is_cloud_placeholder: false,
                reparse_tag: 0,
                attrs: 0,
                detail_reason: Some("non_local_uri".to_string()),
            }
        } else {
            probe_location(&loc.os_path, false)
        };
        self.probe_cache.insert(loc.path16.clone(), p.clone());
        p
    }

    fn make_location_input(&mut self, loc: &NormalizedLocator) -> (LocationInput, ProbeResult) {
        let probe = self.probe_cached(loc);
        let input = LocationInput {
            path16: loc.path16.clone(),
            display_path: loc.display_path.clone(),
            state: probe.state,
            identity: probe.identity,
            observed_s: self.now_s,
        };
        (input, probe)
    }

    fn probe_git_cached(
        &mut self,
        loc: &NormalizedLocator,
        probe: &ProbeResult,
        as_bare: bool,
        cancel: &CancellationToken,
    ) -> GitProbeOutcome {
        let Some(git) = self.git else {
            return GitProbeOutcome::Unavailable("git_not_found".to_string());
        };
        let key = match probe.identity {
            Some(id) => CacheKey::Id(id),
            None => CacheKey::Path16(loc.path16.clone()),
        };
        if let Some(res) = self.git_cache.get(&(key.clone(), as_bare)) {
            return res.clone();
        }
        let outcome = git.probe_repo(&loc.os_path, as_bare, self.quota, cancel);
        self.git_cache.insert((key, as_bare), outcome.clone());
        outcome
    }

    fn read_origin_cached(
        &mut self,
        common_dir: &NormalizedLocator,
        cancel: &CancellationToken,
    ) -> Option<(String, Option<String>)> {
        if let Some(cached) = self.origin_cache.get(&common_dir.path16) {
            return cached.clone();
        }
        let val = self
            .git
            .and_then(|g| g.read_origin_url(&common_dir.os_path, self.quota, cancel));
        self.origin_cache
            .insert(common_dir.path16.clone(), val.clone());
        val
    }

    /// Detect structural `.git` marker or bare marker without invoking Git (Fixes P1-4!).
    fn has_structural_git_marker(&self, dir: &Path, as_bare_hint: bool) -> bool {
        if as_bare_hint {
            let h = probe_location(&dir.join("HEAD"), false);
            let o = probe_location(&dir.join("objects"), false);
            return h.state == LocationState::Present
                && !h.is_dir
                && o.state == LocationState::Present
                && o.is_dir;
        }
        let dg = probe_location(&dir.join(".git"), false);
        dg.state == LocationState::Present || dg.state == LocationState::Offline
    }

    fn resolve_locator(
        &mut self,
        loc: &NormalizedLocator,
        as_bare_candidate: bool,
        cancel: &CancellationToken,
    ) -> ResolvedTarget {
        let (loc_input, probe) = self.make_location_input(loc);

        if loc.is_wsl {
            self.record_uncovered(loc.display_path.clone(), "wsl_not_woken".to_string());
            return ResolvedTarget {
                project_key: format!("ghost:{}", hex_key(&loc.path16)),
                project_name: display_name_from_path(&loc.display_path),
                project_kind: ProjectKind::Ghost,
                git_detected: false,
                git_trust: "na".to_string(),
                root: loc_input,
                repo_common: None,
                checkout_gitdir: None,
                repo_facts_json: None,
                checkout_facts_json: None,
                specific_loc: None,
                basis_detail: "wsl_not_woken".to_string(),
            };
        }

        if probe.is_cloud_placeholder || probe.state == LocationState::Offline {
            self.record_uncovered(loc.display_path.clone(), "cloud_placeholder".to_string());
            return ResolvedTarget {
                project_key: format!("ghost:{}", hex_key(&loc.path16)),
                project_name: display_name_from_path(&loc.display_path),
                project_kind: ProjectKind::Ghost,
                git_detected: false,
                git_trust: "cloud_offline".to_string(),
                root: loc_input,
                repo_common: None,
                checkout_gitdir: None,
                repo_facts_json: None,
                checkout_facts_json: None,
                specific_loc: None,
                basis_detail: "cloud_placeholder".to_string(),
            };
        }

        if probe.state != LocationState::Present || !probe.is_dir {
            return ResolvedTarget {
                project_key: format!("ghost:{}", hex_key(&loc.path16)),
                project_name: display_name_from_path(&loc.display_path),
                project_kind: ProjectKind::Ghost,
                git_detected: false,
                git_trust: "na".to_string(),
                root: loc_input,
                repo_common: None,
                checkout_gitdir: None,
                repo_facts_json: None,
                checkout_facts_json: None,
                specific_loc: None,
                basis_detail: format!("location_{}", probe.state.as_str()),
            };
        }

        let structural_git = self.has_structural_git_marker(&loc.os_path, as_bare_candidate);

        match self.probe_git_cached(loc, &probe, as_bare_candidate, cancel) {
            GitProbeOutcome::Verified(ver) => {
                self.build_verified_git_target(loc, loc_input, ver, cancel)
            }
            GitProbeOutcome::UntrustedSafeDirectory(msg) => {
                self.record_uncovered(
                    loc.display_path.clone(),
                    "git_untrusted_safe_directory".to_string(),
                );
                let key = make_id_or_path_key("dir", probe.identity, &loc.path16);
                ResolvedTarget {
                    project_key: key,
                    project_name: display_name_from_path(&loc.display_path),
                    project_kind: ProjectKind::Directory,
                    // Persist structural Git detection & untrusted state independently (Fixes P1-4!).
                    git_detected: true,
                    git_trust: "untrusted".to_string(),
                    root: loc_input,
                    repo_common: None,
                    checkout_gitdir: None,
                    repo_facts_json: None,
                    checkout_facts_json: Some(
                        json!({
                            "git_status": "untrusted_safe_directory",
                            "detail": msg,
                        })
                        .to_string(),
                    ),
                    specific_loc: None,
                    basis_detail: "git_untrusted_safe_directory".to_string(),
                }
            }
            GitProbeOutcome::CloudOffline => {
                self.record_uncovered(loc.display_path.clone(), "cloud_placeholder".to_string());
                let mut offline_input = loc_input;
                offline_input.state = LocationState::Offline;
                offline_input.identity = None;
                ResolvedTarget {
                    project_key: format!("ghost:{}", hex_key(&loc.path16)),
                    project_name: display_name_from_path(&loc.display_path),
                    project_kind: ProjectKind::Ghost,
                    git_detected: structural_git,
                    git_trust: "cloud_offline".to_string(),
                    root: offline_input,
                    repo_common: None,
                    checkout_gitdir: None,
                    repo_facts_json: None,
                    checkout_facts_json: None,
                    specific_loc: None,
                    basis_detail: "cloud_placeholder".to_string(),
                }
            }
            GitProbeOutcome::Unavailable(_) => {
                let key = make_id_or_path_key("dir", probe.identity, &loc.path16);
                ResolvedTarget {
                    project_key: key,
                    project_name: display_name_from_path(&loc.display_path),
                    project_kind: ProjectKind::Directory,
                    git_detected: structural_git,
                    git_trust: if structural_git {
                        "unavailable".to_string()
                    } else {
                        "na".to_string()
                    },
                    root: loc_input,
                    repo_common: None,
                    checkout_gitdir: None,
                    repo_facts_json: None,
                    checkout_facts_json: None,
                    specific_loc: None,
                    basis_detail: if structural_git {
                        "git_marker_git_unavailable".to_string()
                    } else {
                        "directory_git_unavailable".to_string()
                    },
                }
            }
            GitProbeOutcome::NotAGitRepo => {
                let key = make_id_or_path_key("dir", probe.identity, &loc.path16);
                ResolvedTarget {
                    project_key: key,
                    project_name: display_name_from_path(&loc.display_path),
                    project_kind: ProjectKind::Directory,
                    git_detected: structural_git,
                    git_trust: if structural_git {
                        "unavailable".to_string()
                    } else {
                        "na".to_string()
                    },
                    root: loc_input,
                    repo_common: None,
                    checkout_gitdir: None,
                    repo_facts_json: None,
                    checkout_facts_json: None,
                    specific_loc: None,
                    basis_detail: "directory_non_git".to_string(),
                }
            }
        }
    }

    fn build_verified_git_target(
        &mut self,
        input_loc: &NormalizedLocator,
        input_loc_db: LocationInput,
        ver: GitRepoVerification,
        cancel: &CancellationToken,
    ) -> ResolvedTarget {
        let (common_loc_in, common_probe) = self.make_location_input(&ver.common_dir);
        let origin = self.read_origin_cached(&ver.common_dir, cancel);
        let (origin_sanitized, origin_norm) = match origin {
            Some((s, n)) => (Some(s), n),
            None => (None, None),
        };

        let repo_facts = json!({
            "origin_url": origin_sanitized,
            "origin_url_norm": origin_norm,
            "is_bare": ver.is_bare,
        })
        .to_string();

        if ver.is_bare {
            let key = make_id_or_path_key("bare", common_probe.identity, &ver.common_dir.path16);
            return ResolvedTarget {
                project_key: key,
                project_name: display_name_from_path(&ver.common_dir.display_path),
                project_kind: ProjectKind::Bare,
                git_detected: true,
                git_trust: "verified".to_string(),
                root: common_loc_in.clone(),
                repo_common: Some(common_loc_in),
                checkout_gitdir: None,
                repo_facts_json: Some(repo_facts),
                checkout_facts_json: None,
                specific_loc: None,
                basis_detail: "git_bare_verified".to_string(),
            };
        }

        let (gitdir_loc_in, gitdir_probe) = self.make_location_input(&ver.git_dir);
        let top_loc = ver.toplevel.as_ref().unwrap_or(input_loc);
        let (root_loc_in, root_probe) = self.make_location_input(top_loc);

        let is_subdir = match (input_loc_db.identity, root_probe.identity) {
            (Some(a), Some(b)) => a != b,
            _ => input_loc.path16 != top_loc.path16,
        };

        let checkout_facts = json!({
            "is_linked_worktree": ver.is_linked_worktree,
            "is_submodule": ver.is_submodule,
            "is_separate_git_dir": ver.is_separate_git_dir,
            "submodule_parent_root": ver.submodule_parent_root,
            "git_status": "verified",
        })
        .to_string();

        let key = make_id_or_path_key("co", gitdir_probe.identity, &ver.git_dir.path16);
        let basis_detail = if ver.is_submodule {
            "git_submodule_verified"
        } else if ver.is_linked_worktree {
            "git_worktree_verified"
        } else if is_subdir {
            "git_enclosing_repo"
        } else {
            "git_repo_verified"
        };

        ResolvedTarget {
            project_key: key,
            project_name: display_name_from_path(&top_loc.display_path),
            project_kind: ProjectKind::Git,
            git_detected: true,
            git_trust: "verified".to_string(),
            root: root_loc_in,
            repo_common: Some(common_loc_in),
            checkout_gitdir: Some(gitdir_loc_in),
            repo_facts_json: Some(repo_facts),
            checkout_facts_json: Some(checkout_facts),
            specific_loc: if is_subdir { Some(input_loc_db) } else { None },
            basis_detail: basis_detail.to_string(),
        }
    }
}

/// Drop guard ensuring the lease renewal watcher stops immediately even if `run_scan`'s future
/// is dropped/cancelled mid-await (Fixes P1-10!).
struct WatcherDropGuard(CancellationToken);
impl Drop for WatcherDropGuard {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

pub async fn run_scan(
    db_path: &Path,
    writer: &DbWriter,
    quota: &CrossProcessQuota,
    scope: ScanScope,
    overrides: SourceOverrides,
    cancel: CancellationToken,
) -> Result<ScanSummary> {
    let scope_json = serde_json::to_string(&scope)?;
    let lease = match writer.acquire_lease(scope_json).await? {
        LeaseAcquireResult::Acquired(tok) => tok,
        LeaseAcquireResult::AlreadyRunning { scan_id, until_s } => {
            return Err(AtlasError::ScanAlreadyRunning { scan_id, until_s });
        }
    };

    let renew_cancel = CancellationToken::new();
    let _watcher_guard = WatcherDropGuard(renew_cancel.clone());
    let renew_handle = spawn_lease_watcher(
        db_path.to_path_buf(),
        writer.clone(),
        lease.clone(),
        cancel.clone(),
        renew_cancel.clone(),
    );

    let scan_res = execute_scan_body(
        db_path, writer, quota, &lease, &scope, &overrides, &cancel,
    )
    .await;

    renew_cancel.cancel();
    let _ = renew_handle.await;

    match scan_res {
        Ok((final_state, coverage)) => {
            let coverage_json = serde_json::to_string(&coverage)?;
            let db_rev = writer
                .release_lease(lease.clone(), final_state.clone(), coverage_json)
                .await?;
            Ok(ScanSummary {
                scan_id: lease.scan_id,
                state: final_state,
                db_revision: db_rev.to_string(),
                coverage,
            })
        }
        Err(err) => {
            let err_state = if matches!(err, AtlasError::Cancelled) {
                "cancelled"
            } else {
                "failed"
            };
            let _ = writer
                .release_lease(
                    lease,
                    err_state.to_string(),
                    json!({ "error": err.to_string() }).to_string(),
                )
                .await;
            Err(err)
        }
    }
}

fn spawn_lease_watcher(
    db_path: PathBuf,
    writer: DbWriter,
    lease: LeaseToken,
    scan_cancel: CancellationToken,
    watcher_stop: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut renew_tick = tokio::time::interval(Duration::from_secs(LEASE_RENEW_INTERVAL_S));
        renew_tick.tick().await;
        let mut cancel_poll = tokio::time::interval(Duration::from_secs(1));
        cancel_poll.tick().await;

        loop {
            tokio::select! {
                _ = watcher_stop.cancelled() => break,
                _ = renew_tick.tick() => {
                    if let Err(err) = writer.renew_lease(lease.clone()).await {
                        tracing::warn!(error = %err, "scan lease renewal failed; cancelling scan");
                        scan_cancel.cancel();
                        break;
                    }
                }
                _ = cancel_poll.tick() => {
                    let db_p = db_path.clone();
                    let sid = lease.scan_id.clone();
                    let cancelled = tokio::task::spawn_blocking(move || {
                        open_reader_db(&db_p)
                            .and_then(|c| is_scan_cancel_requested(&c, &sid))
                            .unwrap_or(false)
                    })
                    .await
                    .unwrap_or(false);
                    if cancelled {
                        scan_cancel.cancel();
                        break;
                    }
                }
            }
        }
    })
}

async fn execute_scan_body(
    db_path: &Path,
    writer: &DbWriter,
    quota: &CrossProcessQuota,
    lease: &LeaseToken,
    scope: &ScanScope,
    overrides: &SourceOverrides,
    cancel: &CancellationToken,
) -> Result<(String, ScanCoverage)> {
    let now_s = now_unix_s();

    let git_runner = if overrides.disable_git {
        None
    } else {
        let c = cancel.clone();
        let q = quota.clone();
        tokio::task::spawn_blocking(move || GitRunner::discover(Some(&q), &c))
            .await
            .unwrap_or(None)
    };

    let mut coverage = ScanCoverage {
        git_available: git_runner.is_some(),
        git_version: git_runner.as_ref().map(|g| g.version().to_string()),
        ..Default::default()
    };

    let db_roots = {
        let db_p = db_path.to_path_buf();
        tokio::task::spawn_blocking(move || {
            let conn = open_reader_db(&db_p)?;
            list_scan_roots(&conn)
        })
        .await
        .map_err(|e| AtlasError::Platform(format!("join db_roots task: {e}")))??
    };

    let mut ai_outputs: Vec<CollectorOutput> = Vec::new();
    let mut disk_roots: Vec<DiskWalkRoot> = Vec::new();

    // Strict hermetic test isolation:
    // - If ANY AI path override is specified (`agy_root` / `codex_root` / `claude_roots`), host-level
    //   IDE sniffing and auto-discover disk roots default to `false` unless explicitly passed.
    // - If all AI scopes are disabled AND explicit disk roots (`db_roots` or `extra_roots`) were
    //   provided (targeted disk-only scan), host-level IDE and auto-discover also default to `false`.
    // - In production (`ScanScope::all()`, `SourceOverrides::default()`), both default to `true`.
    let has_ai_override = overrides.agy_root.is_some()
        || overrides.codex_root.is_some()
        || overrides.claude_roots.is_some();
    let any_ai_scope = scope.include_agy || scope.include_codex || scope.include_claude;
    let has_explicit_disk_roots =
        !scope.extra_roots.is_empty() || db_roots.iter().any(|r| r.enabled);

    let should_run_ide =
        overrides.ide_roots.is_some() || (!has_ai_override && any_ai_scope);
    let should_auto_discover_disk = scope.include_disk
        && match overrides.auto_discover_disk {
            Some(v) => v,
            None => !has_ai_override && (any_ai_scope || !has_explicit_disk_roots),
        };

    if scope.include_agy && !cancel.is_cancelled() {
        let ov = overrides.agy_root.clone();
        let c = cancel.clone();
        let out = tokio::task::spawn_blocking(move || collect_agy(ov.as_deref(), &c))
            .await
            .map_err(|e| AtlasError::Platform(format!("agy collector panicked: {e}")))?;
        // Gate broad disk container walking on `scope.include_disk` (Fixes P2-11!).
        if scope.include_disk {
            disk_roots.extend(out.extra_disk_roots.clone());
        }
        ai_outputs.push(out);
    }
    if scope.include_codex && !cancel.is_cancelled() {
        let ov = overrides.codex_root.clone();
        let c = cancel.clone();
        let out = tokio::task::spawn_blocking(move || collect_codex(ov.as_deref(), &c))
            .await
            .map_err(|e| AtlasError::Platform(format!("codex collector panicked: {e}")))?;
        ai_outputs.push(out);
    }
    if scope.include_claude && !cancel.is_cancelled() {
        let ov = overrides.claude_roots.clone();
        let out = tokio::task::spawn_blocking(move || collect_claude(ov.as_ref()))
            .await
            .map_err(|e| AtlasError::Platform(format!("claude collector panicked: {e}")))?;
        ai_outputs.push(out);
    }
    if should_run_ide && !cancel.is_cancelled() {
        let ov = overrides.ide_roots.clone();
        let c = cancel.clone();
        let out = tokio::task::spawn_blocking(move || collect_ide(ov.as_ref(), &c))
            .await
            .map_err(|e| AtlasError::Platform(format!("ide collector panicked: {e}")))?;
        ai_outputs.push(out);
    }

    if scope.include_disk {
        let db_roots_for_auto = db_roots.clone();
        for r in db_roots.into_iter().filter(|r| r.enabled) {
            let path = PathBuf::from(utf16le_bytes_to_osstring(&r.path16));
            disk_roots.push(DiskWalkRoot {
                path,
                label: if r.label.is_empty() {
                    format!("root:{}", r.id)
                } else {
                    r.label
                },
                follow_symlinks: r.follow_symlinks,
                max_depth: r.max_depth.max(0) as usize,
                max_entries: DEFAULT_MAX_ENTRIES_PER_ROOT,
                emit_leaf_containers: false,
                detect_manifest_projects: false,
                is_auto_root: false,
            });
        }
        for extra in &scope.extra_roots {
            if let Some(norm) = normalize_raw_locator(extra) {
                disk_roots.push(DiskWalkRoot {
                    path: norm.os_path,
                    label: "cli:extra_root".to_string(),
                    follow_symlinks: false,
                    max_depth: 5,
                    max_entries: DEFAULT_MAX_ENTRIES_PER_ROOT,
                    emit_leaf_containers: false,
                    detect_manifest_projects: false,
                    is_auto_root: false,
                });
            }
        }
        if should_auto_discover_disk && !cancel.is_cancelled() {
            let mut known_project_paths: Vec<PathBuf> = Vec::new();
            for col in &ai_outputs {
                for ev in &col.evidences {
                    for raw in &ev.raw_locators {
                        if let Some(norm) = normalize_raw_locator(raw) {
                            if !norm.is_non_local && !norm.is_wsl {
                                known_project_paths.push(norm.os_path);
                            }
                        }
                    }
                }
            }
            let db_p = db_path.to_path_buf();
            let auto_roots = tokio::task::spawn_blocking(move || {
                let excluded_keys: Vec<String> = list_whitelist_entries(&db_p)
                    .into_iter()
                    .map(|w| w.path_key)
                    .collect();
                discover_auto_disk_roots(&known_project_paths, &db_roots_for_auto, &excluded_keys)
            })
            .await
            .map_err(|e| AtlasError::Platform(format!("auto_roots discovery panicked: {e}")))?;
            disk_roots.extend(auto_roots);
        }
    }

    let disk_output = if scope.include_disk && !disk_roots.is_empty() && !cancel.is_cancelled() {
        let c = cancel.clone();
        tokio::task::spawn_blocking(move || walk_disk_roots(&disk_roots, &c))
            .await
            .map_err(|e| AtlasError::Platform(format!("disk walker panicked: {e}")))?
    } else {
        Default::default()
    };

    let writer_c = writer.clone();
    let quota_c = quota.clone();
    let lease_c = lease.clone();
    let cancel_c = cancel.clone();
    let include_disk = scope.include_disk;

    let (source_coverages, uncovered_from_resolve, any_partial) =
        tokio::task::spawn_blocking(
            move || -> Result<(BTreeMap<String, SourceCoverage>, Vec<UncoveredPath>, bool)> {
                let mut ctx = ResolutionContext::new(git_runner.as_ref(), Some(&quota_c), now_s);
                for u in &disk_output.uncovered {
                    ctx.record_uncovered(u.path.clone(), u.reason.clone());
                }

                // Pre-warm `ctx.git_cache` in parallel across up to 3 background slots (respecting `CrossProcessQuota`),
                // cutting multi-repo Git discovery wall-clock time ~3x without altering resolution order or DB writes!
                if let Some(git) = git_runner.as_ref() {
                    let mut unique_jobs: Vec<(CacheKey, PathBuf, bool)> = Vec::new();
                    let mut seen_jobs: HashSet<(CacheKey, bool)> = HashSet::new();

                    let mut enqueue_loc = |ctx: &mut ResolutionContext<'_>,
                                           loc: &NormalizedLocator,
                                           as_bare: bool| {
                        if loc.is_wsl || loc.is_non_local {
                            return;
                        }
                        let probe = ctx.probe_cached(loc);
                        if probe.is_cloud_placeholder
                            || probe.state != LocationState::Present
                            || !probe.is_dir
                        {
                            return;
                        }
                        let key = match probe.identity {
                            Some(id) => CacheKey::Id(id),
                            None => CacheKey::Path16(loc.path16.clone()),
                        };
                        if seen_jobs.insert((key.clone(), as_bare)) {
                            unique_jobs.push((key, loc.os_path.clone(), as_bare));
                        }
                    };

                    for col in &ai_outputs {
                        for ev in &col.evidences {
                            for raw_loc in &ev.raw_locators {
                                if let Some(norm) = normalize_raw_locator(raw_loc) {
                                    enqueue_loc(&mut ctx, &norm, false);
                                }
                            }
                        }
                    }
                    if include_disk {
                        for cand in &disk_output.candidates {
                            if matches!(cand.kind, DiskCandidateKind::ManifestProject { .. }) {
                                continue;
                            }
                            let as_bare = matches!(cand.kind, DiskCandidateKind::BareCandidate);
                            enqueue_loc(&mut ctx, &cand.locator, as_bare);
                        }
                    }

                    if unique_jobs.len() >= 2 && !cancel_c.is_cancelled() {
                        let worker_count = unique_jobs.len().min(3);
                        let next_idx = std::sync::atomic::AtomicUsize::new(0);
                        let results: Mutex<Vec<((CacheKey, bool), GitProbeOutcome)>> =
                            Mutex::new(Vec::with_capacity(unique_jobs.len()));
                        std::thread::scope(|s| {
                            for _ in 0..worker_count {
                                s.spawn(|| loop {
                                    if cancel_c.is_cancelled() {
                                        break;
                                    }
                                    let idx = next_idx
                                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                    let Some((key, path, as_bare)) = unique_jobs.get(idx) else {
                                        break;
                                    };
                                    let outcome =
                                        git.probe_repo(path, *as_bare, Some(&quota_c), &cancel_c);
                                    results
                                        .lock()
                                        .unwrap()
                                        .push(((key.clone(), *as_bare), outcome));
                                });
                            }
                        });
                        for (k, v) in results.into_inner().unwrap() {
                            ctx.git_cache.insert(k, v);
                        }
                    }
                }

                let mut coverages: BTreeMap<String, SourceCoverage> = BTreeMap::new();
                let mut any_partial = false;

                // --- A. Resolve and emit each AI collector independently ---
                for col in ai_outputs {
                    if cancel_c.is_cancelled() {
                        coverages.insert(
                            col.source.clone(),
                            SourceCoverage {
                                source: col.source,
                                status: "cancelled".to_string(),
                                evidence_count: 0,
                                unknown_count: col.unknown_count,
                                warnings: col.warnings,
                                stale_marked: 0,
                            },
                        );
                        continue;
                    }

                    let ev_count = col.evidences.len();
                    type EvTuple = (EvidenceUpsert, Option<LocationInput>, Option<Vec<u8>>, String);
                    let mut grouped: HashMap<String, (ResolvedTarget, Vec<EvTuple>)> =
                        HashMap::new();

                    for ev in col.evidences {
                        if cancel_c.is_cancelled() {
                            break;
                        }
                        let meta_json =
                            serde_json::to_string(&ev.meta).unwrap_or_else(|_| "{}".to_string());
                        if ev.raw_locators.is_empty() {
                            writer_c.push_obs(ObservationOp::UpsertStandaloneEvidence {
                                lease: lease_c.clone(),
                                location: None,
                                evidence: EvidenceUpsert {
                                    source: ev.source,
                                    native_id: ev.native_id,
                                    raw_locator: None,
                                    loc_id: None,
                                    seen_s: ev.seen_s,
                                    last_scan: lease_c.scan_id.clone(),
                                    meta_json,
                                },
                            })?;
                            continue;
                        }

                        for raw_loc in &ev.raw_locators {
                            let Some(norm) = normalize_raw_locator(raw_loc) else {
                                continue;
                            };
                            let resolved = ctx.resolve_locator(&norm, false, &cancel_c);
                            let basis = format!("{}:{}", ev.source, resolved.basis_detail);
                            let ev_upsert = EvidenceUpsert {
                                source: ev.source.clone(),
                                native_id: ev.native_id.clone(),
                                raw_locator: Some(norm.raw_locator.clone()),
                                loc_id: None,
                                seen_s: ev.seen_s,
                                last_scan: lease_c.scan_id.clone(),
                                meta_json: meta_json.clone(),
                            };
                            let specific_loc = resolved.specific_loc.clone();
                            let binding_raw = Some(norm.raw_locator.clone());
                            let key = resolved.project_key.clone();
                            grouped
                                .entry(key)
                                .or_insert_with(|| (resolved, Vec::new()))
                                .1
                                .push((ev_upsert, specific_loc, binding_raw, basis));
                        }
                    }

                    for (_key, (target, evs)) in grouped {
                        for chunk in evs.chunks(64) {
                            writer_c.push_obs(ObservationOp::UpsertResolvedProject {
                                lease: lease_c.clone(),
                                root: target.root.clone(),
                                repo_common: target.repo_common.clone(),
                                checkout_gitdir: target.checkout_gitdir.clone(),
                                project_name: target.project_name.clone(),
                                project_kind: target.project_kind,
                                git_detected: target.git_detected,
                                git_trust: target.git_trust.clone(),
                                repo_facts_json: target.repo_facts_json.clone(),
                                checkout_facts_json: target.checkout_facts_json.clone(),
                                evidences: chunk.to_vec(),
                            })?;
                        }
                    }

                    let stale_slot = Arc::new(Mutex::new(None));
                    if col.complete && !cancel_c.is_cancelled() {
                        writer_c.push_obs(ObservationOp::MarkSourceAbsent {
                            lease: lease_c.clone(),
                            source: col.source.clone(),
                            now_s,
                            scoped_root_path16s: None,
                            reply: Some(Arc::clone(&stale_slot)),
                        })?;
                    }
                    if col.status == "partial" {
                        any_partial = true;
                    }

                    coverages.insert(
                        col.source.clone(),
                        SourceCoverage {
                            source: col.source,
                            status: if cancel_c.is_cancelled() {
                                "cancelled".to_string()
                            } else {
                                col.status
                            },
                            evidence_count: ev_count,
                            unknown_count: col.unknown_count,
                            warnings: col.warnings,
                            stale_marked: 0,
                        },
                    );
                }

                // --- B. Resolve and emit Disk candidates ---
                if include_disk && !cancel_c.is_cancelled() {
                    // Deduplicate overlapping disk candidates by exact path16 (preferring Git/Bare > Manifest > Container).
                    let mut deduped: HashMap<Vec<u8>, DiskCandidate> = HashMap::new();
                    for cand in disk_output.candidates {
                        let prio = disk_candidate_priority(&cand.kind);
                        let key = cand.locator.path16.clone();
                        match deduped.get(&key) {
                            Some(existing) if disk_candidate_priority(&existing.kind) >= prio => {}
                            _ => {
                                deduped.insert(key, cand);
                            }
                        }
                    }

                    let (git_bare_manifest, container_dirs): (Vec<DiskCandidate>, Vec<DiskCandidate>) =
                        deduped
                            .into_values()
                            .partition(|c| !matches!(c.kind, DiskCandidateKind::ContainerProjectDir));

                    let mut git_root_os_paths: Vec<PathBuf> =
                        Vec::with_capacity(git_bare_manifest.len());
                    let mut disk_ev_count = 0usize;

                    for cand in git_bare_manifest {
                        if cancel_c.is_cancelled() {
                            break;
                        }
                        let as_bare = matches!(cand.kind, DiskCandidateKind::BareCandidate);
                        let resolved = ctx.resolve_locator(&cand.locator, as_bare, &cancel_c);
                        if !matches!(cand.kind, DiskCandidateKind::ManifestProject { .. }) {
                            // Push BOTH the walked locator path and the Git-resolved toplevel path.
                            // On Windows, `git rev-parse --show-toplevel` expands 8.3 short paths
                            // (e.g. `C:\Users\RUNNER~1\...` -> `C:\Users\runneradmin\...`), so comparing
                            // only the resolved path against walked `container_dirs` would fail to
                            // suppress parent containers that hold a nested Git repo!
                            git_root_os_paths.push(cand.locator.os_path.clone());
                            let resolved_os =
                                PathBuf::from(utf16le_bytes_to_osstring(&resolved.root.path16));
                            if resolved_os != cand.locator.os_path {
                                git_root_os_paths.push(resolved_os);
                            }
                        }

                        let (basis_kind, record_kind, manifest_file) = match &cand.kind {
                            DiskCandidateKind::GitMarker { git_is_file: true } => {
                                ("disk:git_file_marker", "disk_candidate", None)
                            }
                            DiskCandidateKind::GitMarker { git_is_file: false } => {
                                ("disk:git_dir_marker", "disk_candidate", None)
                            }
                            DiskCandidateKind::BareCandidate => {
                                ("disk:bare_candidate", "disk_candidate", None)
                            }
                            DiskCandidateKind::ManifestProject { manifest_name } => (
                                "disk:manifest_project",
                                "disk_manifest_project",
                                Some(manifest_name.as_str()),
                            ),
                            DiskCandidateKind::ContainerProjectDir => {
                                ("disk:container_dir", "disk_container_project", None)
                            }
                        };
                        let seen_s = dir_mtime_or_now(&cand.locator.os_path, now_s);
                        let meta_json = if let Some(mf) = manifest_file {
                            json!({
                                "record_kind": record_kind,
                                "root_label": cand.root_label,
                                "basis_detail": resolved.basis_detail,
                                "manifest_file": mf,
                            })
                            .to_string()
                        } else {
                            json!({
                                "record_kind": record_kind,
                                "root_label": cand.root_label,
                                "basis_detail": resolved.basis_detail,
                            })
                            .to_string()
                        };
                        let ev = EvidenceUpsert {
                            source: "disk".to_string(),
                            native_id: cand.locator.path16.clone(),
                            raw_locator: Some(cand.locator.raw_locator.clone()),
                            loc_id: None,
                            seen_s,
                            last_scan: lease_c.scan_id.clone(),
                            meta_json,
                        };
                        writer_c.push_obs(ObservationOp::UpsertResolvedProject {
                            lease: lease_c.clone(),
                            root: resolved.root,
                            repo_common: resolved.repo_common,
                            checkout_gitdir: resolved.checkout_gitdir,
                            project_name: resolved.project_name,
                            project_kind: resolved.project_kind,
                            git_detected: resolved.git_detected,
                            git_trust: resolved.git_trust,
                            repo_facts_json: resolved.repo_facts_json,
                            checkout_facts_json: resolved.checkout_facts_json,
                            evidences: vec![(
                                ev,
                                resolved.specific_loc,
                                Some(cand.locator.raw_locator),
                                basis_kind.to_string(),
                            )],
                        })?;
                        disk_ev_count += 1;
                    }

                    // Exact case component check so sibling case-sensitive dirs `Foo` & `foo` never suppress each other (Fixes P2-4!).
                    for cand in container_dirs {
                        if cancel_c.is_cancelled() {
                            break;
                        }
                        let has_nested_git = git_root_os_paths
                            .iter()
                            .any(|gp| is_strict_descendant_exact_case(gp, &cand.locator.os_path));
                        if has_nested_git {
                            continue;
                        }
                        let resolved = ctx.resolve_locator(&cand.locator, false, &cancel_c);
                        let ev = EvidenceUpsert {
                            source: "disk".to_string(),
                            native_id: cand.locator.path16.clone(),
                            raw_locator: Some(cand.locator.raw_locator.clone()),
                            loc_id: None,
                            seen_s: now_s,
                            last_scan: lease_c.scan_id.clone(),
                            meta_json: json!({
                                "record_kind": "disk_container_project",
                                "root_label": cand.root_label,
                            })
                            .to_string(),
                        };
                        writer_c.push_obs(ObservationOp::UpsertResolvedProject {
                            lease: lease_c.clone(),
                            root: resolved.root,
                            repo_common: resolved.repo_common,
                            checkout_gitdir: resolved.checkout_gitdir,
                            project_name: resolved.project_name,
                            project_kind: resolved.project_kind,
                            git_detected: resolved.git_detected,
                            git_trust: resolved.git_trust,
                            repo_facts_json: resolved.repo_facts_json,
                            checkout_facts_json: resolved.checkout_facts_json,
                            evidences: vec![(
                                ev,
                                resolved.specific_loc,
                                Some(cand.locator.raw_locator),
                                "disk:container_dir".to_string(),
                            )],
                        })?;
                        disk_ev_count += 1;
                    }

                    // Mark absent ONLY within positively completely walked roots using exact-case native path16 (Fixes P1-12 & Finding 14!).
                    let disk_all_complete = !disk_output.cancelled
                        && !cancel_c.is_cancelled()
                        && disk_output.uncovered.is_empty();
                    if !cancel_c.is_cancelled() && !disk_output.complete_root_path16s.is_empty() {
                        writer_c.push_obs(ObservationOp::MarkSourceAbsent {
                            lease: lease_c.clone(),
                            source: "disk".to_string(),
                            now_s,
                            scoped_root_path16s: Some(disk_output.complete_root_path16s),
                            reply: None,
                        })?;
                    }
                    if !disk_all_complete && !cancel_c.is_cancelled() {
                        any_partial = true;
                    }

                    coverages.insert(
                        "disk".to_string(),
                        SourceCoverage {
                            source: "disk".to_string(),
                            status: if cancel_c.is_cancelled() {
                                "cancelled".to_string()
                            } else if disk_all_complete {
                                "complete".to_string()
                            } else {
                                "partial".to_string()
                            },
                            evidence_count: disk_ev_count,
                            unknown_count: ctx.uncovered.len(),
                            warnings: Vec::new(),
                            stale_marked: 0,
                        },
                    );
                }

                Ok((coverages, ctx.uncovered, any_partial))
            },
        )
        .await
        .map_err(|e| AtlasError::Platform(format!("resolver task panicked: {e}")))??;

    // Wait for SQLite writer to commit all queued observation batches and check for lease-scoped batch failures (Fixes P1-11 & Finding 13!).
    let flush = writer.flush_obs(lease.clone()).await?;
    if flush.lease_lost {
        cancel.cancel();
        return Err(AtlasError::LeaseLost);
    }
    if let Some(err_msg) = flush.batch_error {
        return Err(AtlasError::Platform(format!(
            "observation persistence batch failed: {err_msg}"
        )));
    }

    // Stage 3.5: Reconcile candidate project_edges against current supported set inside fenced tx (Fixes P2-8!).
    if !cancel.is_cancelled() {
        writer
            .run_in_lease_tx(lease.clone(), |tx| synthesize_and_reconcile_edges(tx))
            .await?;
    }

    let (projects_total, ghosts_total, edges_total) = {
        let db_p = db_path.to_path_buf();
        tokio::task::spawn_blocking(move || -> Result<(usize, usize, usize)> {
            let conn = open_reader_db(&db_p)?;
            let p_tot: i64 = conn.query_row("SELECT COUNT(*) FROM projects", [], |r| r.get(0))?;
            let g_tot: i64 = conn.query_row(
                "SELECT COUNT(*) FROM projects WHERE kind = 'ghost'",
                [],
                |r| r.get(0),
            )?;
            let e_tot: i64 =
                conn.query_row("SELECT COUNT(*) FROM project_edges", [], |r| r.get(0))?;
            Ok((p_tot as usize, g_tot as usize, e_tot as usize))
        })
        .await
        .map_err(|e| AtlasError::Platform(format!("count task panicked: {e}")))??
    };

    coverage.sources = source_coverages;
    coverage.uncovered_paths = uncovered_from_resolve;
    coverage.projects_total = projects_total;
    coverage.ghosts_total = ghosts_total;
    coverage.edges_total = edges_total;

    let final_state = if cancel.is_cancelled() {
        "cancelled".to_string()
    } else if any_partial {
        "partial".to_string()
    } else {
        "completed".to_string()
    };

    Ok((final_state, coverage))
}

fn synthesize_and_reconcile_edges(tx: &Transaction<'_>) -> Result<bool> {
    let mut supported: HashSet<(String, String, String)> = HashSet::new();

    struct PresentProj {
        id: String,
        name_lower: String,
        display_path_lower: String,
        repo_id: Option<i64>,
        origin_norm: Option<String>,
        is_worktree: bool,
    }
    let mut present_projects: Vec<PresentProj> = Vec::new();
    {
        let mut stmt = tx.prepare(
            "SELECT p.id, p.name, COALESCE(l.display_path, ''), p.repo, ro.facts, co_obs.facts
             FROM projects p
             JOIN locations l ON l.id = p.root
             LEFT JOIN repo_obs ro ON ro.repo = p.repo
             LEFT JOIN checkout_obs co_obs ON co_obs.co = p.co
             WHERE p.kind <> 'ghost' AND l.state = 'present'",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, Option<i64>>(3)?,
                r.get::<_, Option<String>>(4)?,
                r.get::<_, Option<String>>(5)?,
            ))
        })?;
        for row in rows {
            let (id, name, display_path, repo_id, ro_s, co_s) = row?;
            let origin_norm = ro_s
                .as_deref()
                .and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok())
                .and_then(|v| {
                    v.get("origin_url_norm")
                        .and_then(|x| x.as_str())
                        .map(ToOwned::to_owned)
                });
            let is_worktree = co_s
                .as_deref()
                .and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok())
                .and_then(|v| v.get("is_linked_worktree").and_then(|x| x.as_bool()))
                .unwrap_or(false);
            present_projects.push(PresentProj {
                id,
                name_lower: name.to_ascii_lowercase(),
                display_path_lower: display_path.to_ascii_lowercase(),
                repo_id,
                origin_norm,
                is_worktree,
            });
        }
    }

    let mut primary_by_repo: HashMap<i64, &PresentProj> = HashMap::new();
    for p in &present_projects {
        if let Some(rid) = p.repo_id {
            match primary_by_repo.get(&rid) {
                None => {
                    primary_by_repo.insert(rid, p);
                }
                Some(existing) if existing.is_worktree && !p.is_worktree => {
                    primary_by_repo.insert(rid, p);
                }
                _ => {}
            }
        }
    }

    let mut by_origin: HashMap<String, Vec<&PresentProj>> = HashMap::new();
    for proj in primary_by_repo.values() {
        if let Some(norm) = &proj.origin_norm {
            if !norm.is_empty() {
                by_origin.entry(norm.clone()).or_default().push(*proj);
            }
        }
    }

    for (_origin, mut group) in by_origin.iter().map(|(k, v)| (k.clone(), v.clone())) {
        if group.len() < 2 {
            continue;
        }
        group.sort_by(|a, b| {
            let a_scratch = a.display_path_lower.contains("\\scratch\\")
                || a.display_path_lower.contains("\\worktrees\\");
            let b_scratch = b.display_path_lower.contains("\\scratch\\")
                || b.display_path_lower.contains("\\worktrees\\");
            a_scratch
                .cmp(&b_scratch)
                .then_with(|| a.display_path_lower.len().cmp(&b.display_path_lower.len()))
                .then_with(|| a.id.cmp(&b.id))
        });
        let anchor = group[0];
        for other in &group[1..] {
            let (src, dst) = if anchor.id < other.id {
                (anchor.id.clone(), other.id.clone())
            } else {
                (other.id.clone(), anchor.id.clone())
            };
            if src != dst {
                supported.insert((src, dst, "same_origin_clone".to_string()));
            }
        }
    }

    let mut agy_conv_to_present_projects: HashMap<String, Vec<String>> = HashMap::new();
    {
        let mut stmt = tx.prepare(
            "SELECT e.native_id, ep.p
             FROM evidence e
             JOIN evidence_project ep ON ep.e = e.id
             JOIN projects p ON p.id = ep.p
             JOIN locations l ON l.id = p.root
             WHERE e.source = 'agy' AND p.kind <> 'ghost' AND l.state = 'present' AND e.absent_since_s IS NULL AND ep.absent_since_s IS NULL",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, String>(1)?))
        })?;
        for row in rows {
            let (nid_bytes, pid) = row?;
            let nid = String::from_utf8_lossy(&nid_bytes).into_owned();
            let entry = agy_conv_to_present_projects.entry(nid).or_default();
            if !entry.contains(&pid) {
                entry.push(pid);
            }
        }
    }

    let mut ghosts: Vec<(String, String)> = Vec::new();
    {
        let mut stmt = tx.prepare("SELECT id, name FROM projects WHERE kind = 'ghost'")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        for row in rows {
            ghosts.push(row?);
        }
    }

    let mut by_name: HashMap<String, Vec<&PresentProj>> = HashMap::new();
    for p in &present_projects {
        if !p.is_worktree && !p.name_lower.is_empty() {
            by_name.entry(p.name_lower.clone()).or_default().push(p);
        }
    }

    for (ghost_id, ghost_name) in ghosts {
        let mut active_evidence_count = 0usize;
        let mut ghost_origins: HashSet<String> = HashSet::new();
        let mut parent_conv_ids: HashSet<String> = HashSet::new();
        {
            let mut e_stmt = tx.prepare(
                "SELECT e.meta FROM evidence_project ep
                 JOIN evidence e ON e.id = ep.e
                 WHERE ep.p = ?1 AND e.absent_since_s IS NULL AND ep.absent_since_s IS NULL",
            )?;
            let metas = e_stmt.query_map(rusqlite::params![ghost_id], |r| r.get::<_, String>(0))?;
            for m in metas {
                active_evidence_count += 1;
                if let Ok(val) = serde_json::from_str::<serde_json::Value>(&m?) {
                    if let Some(norm) = val.get("git_origin_url_norm").and_then(|v| v.as_str()) {
                        if !norm.is_empty() {
                            ghost_origins.insert(norm.to_string());
                        }
                    }
                    if let Some(parent_cid) =
                        val.get("parent_conversation_id").and_then(|v| v.as_str())
                    {
                        if !parent_cid.is_empty() {
                            parent_conv_ids.insert(parent_cid.to_string());
                        }
                    }
                }
            }
        }
        // Require positive active evidence before synthesizing ANY candidate edge for a ghost (Fixes Finding 23!).
        if active_evidence_count == 0 {
            continue;
        }

        let mut matched_by_origin = false;
        for norm in &ghost_origins {
            if let Some(targets) = by_origin.get(norm) {
                for tgt in targets {
                    if ghost_id != tgt.id {
                        supported.insert((
                            ghost_id.clone(),
                            tgt.id.clone(),
                            "ghost_origin_match".to_string(),
                        ));
                        matched_by_origin = true;
                    }
                }
            }
        }
        if matched_by_origin {
            continue;
        }

        let mut matched_by_parent_conv = false;
        for pcid in &parent_conv_ids {
            if let Some(targets) = agy_conv_to_present_projects.get(pcid) {
                for tgt_id in targets {
                    if &ghost_id != tgt_id {
                        supported.insert((
                            ghost_id.clone(),
                            tgt_id.clone(),
                            "ghost_parent_conversation".to_string(),
                        ));
                        matched_by_parent_conv = true;
                    }
                }
            }
        }
        if matched_by_parent_conv {
            continue;
        }

        let g_lower = ghost_name.to_ascii_lowercase();
        if let Some(targets) = by_name.get(&g_lower) {
            let kind = if targets.len() == 1 {
                "ghost_basename_match"
            } else {
                "ghost_ambiguous_match"
            };
            for tgt in targets {
                if ghost_id != tgt.id {
                    supported.insert((ghost_id.clone(), tgt.id.clone(), kind.to_string()));
                }
            }
        }
    }

    reconcile_candidate_edges(tx, &supported)
}

fn disk_candidate_priority(kind: &DiskCandidateKind) -> u8 {
    match kind {
        DiskCandidateKind::GitMarker { .. } => 4,
        DiskCandidateKind::BareCandidate => 3,
        DiskCandidateKind::ManifestProject { .. } => 2,
        DiskCandidateKind::ContainerProjectDir => 1,
    }
}

fn dir_mtime_or_now(dir: &Path, now_s: i64) -> i64 {
    std::fs::metadata(dir)
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| (d.as_secs() as i64).min(now_s))
        .unwrap_or(now_s)
}

fn make_id_or_path_key(prefix: &str, id: Option<FileIdentity>, path16: &[u8]) -> String {
    match id {
        Some(fid) => {
            let mut s = format!("{prefix}:id:");
            for b in fid.volume {
                use std::fmt::Write;
                let _ = write!(&mut s, "{b:02x}");
            }
            s.push(':');
            for b in fid.fid {
                use std::fmt::Write;
                let _ = write!(&mut s, "{b:02x}");
            }
            s
        }
        None => format!("{prefix}:p:{}", hex_key(path16)),
    }
}

fn hex_key(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(bytes);
    let mut s = String::with_capacity(32);
    for b in &digest[..16] {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}
