use crate::model::{FileIdentity, LocationState, UncoveredPath};
use crate::platform::path::{NormalizedLocator, normalize_native_path};
use crate::platform::{EnumDirStopReason, enumerate_dir_streaming, probe_location};
use std::collections::{HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use tokio_util::sync::CancellationToken;

const WORKER_COUNT: usize = 6;
const DISPATCH_QUEUE_CAP: usize = 256;
pub const DEFAULT_MAX_ENTRIES_PER_ROOT: usize = 200_000;

const SKIP_DIR_NAMES: &[&str] = &[
    "node_modules",
    ".git",
    "target",
    ".venv",
    "venv",
    "__pycache__",
    ".pnpm-store",
    ".cargo",
    ".rustup",
    ".gradle",
    ".m2",
    ".nuget",
    "$RECYCLE.BIN",
    "System Volume Information",
    "Windows",
    "WinSxS",
];

/// Non-code noise directories pruned automatically when walking `is_auto_root` folders
/// (such as `Documents` or `Desktop`) so background auto-discovery stays fast and quiet.
const AUTO_SKIP_DIR_NAMES: &[&str] = &[
    "Tencent Files",
    "WeChat Files",
    "xwechat_files",
    "WXWork",
    "DingTalk",
    "Feishu",
    "Adobe",
    "My Games",
    "Saved Games",
    "My Music",
    "My Pictures",
    "My Videos",
    "Custom Office Templates",
    "CD Projekt Red",
    "Rockstar Games",
    "Electronic Arts",
    "Ubisoft",
    "3DMark",
    "MAXON",
    "Live2D",
    "MuMu共享文件夹",
    "WalletBackups",
    "VirtualBox VMs",
    "VMware",
    "PowerShell",
    "WindowsPowerShell",
    "OneDrive",
    "BaiduNetdiskDownload",
    "Zoom",
    "dist",
    "build",
    "out",
    "obj",
    ".next",
    ".nuxt",
    ".turbo",
    ".cache",
    ".parcel-cache",
    ".vite",
    ".idea",
    ".vscode",
    ".vs",
    "vendor",
];

/// Exact strong build/project manifest filenames recognized when `detect_manifest_projects == true`.
/// Deliberately excludes bare `README.md` so ordinary documentation folders are never misclassified.
const STRONG_MANIFEST_FILES: &[&str] = &[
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
];

fn is_strong_project_manifest(file_name: &str) -> bool {
    if STRONG_MANIFEST_FILES
        .iter()
        .any(|m| file_name.eq_ignore_ascii_case(m))
    {
        return true;
    }
    let lower = file_name.to_ascii_lowercase();
    for ext in [".sln", ".csproj", ".vcxproj", ".uproject"] {
        if lower.len() > ext.len() && lower.ends_with(ext) {
            return true;
        }
    }
    false
}

#[derive(Debug, Clone)]
pub struct DiskWalkRoot {
    pub path: PathBuf,
    pub label: String,
    pub follow_symlinks: bool,
    pub max_depth: usize,
    pub max_entries: usize,
    pub emit_leaf_containers: bool,
    pub detect_manifest_projects: bool,
    pub is_auto_root: bool,
}

#[derive(Debug, Clone)]
pub enum DiskCandidateKind {
    GitMarker { git_is_file: bool },
    BareCandidate,
    ManifestProject { manifest_name: String },
    ContainerProjectDir,
}

#[derive(Debug, Clone)]
pub struct DiskCandidate {
    pub locator: NormalizedLocator,
    pub kind: DiskCandidateKind,
    pub root_label: String,
}

#[derive(Debug, Default)]
pub struct DiskWalkOutput {
    pub candidates: Vec<DiskCandidate>,
    pub uncovered: Vec<UncoveredPath>,
    /// Native UTF-16LE `path16` of root paths that were POSITIVELY and COMPLETELY walked
    /// with zero truncation/errors (case-exact, Fixes P1-12 & Finding 14!).
    pub complete_root_path16s: Vec<Vec<u8>>,
    pub visited_dirs: usize,
    pub cancelled: bool,
}

#[derive(Debug, Clone)]
struct WalkItem {
    path: PathBuf,
    depth: usize,
    root_idx: usize,
}

struct SharedQueue {
    items: VecDeque<WalkItem>,
    active_workers: usize,
    done: bool,
}

/// Run iterative DFS across `roots` using exactly 2 fixed OS threads (Spec §6).
/// Fixes P1-3, P1-12, P1-17, P2-9:
/// - Applies no-follow reparse & cloud gates to ROOTS and queued dirs before enumerating;
/// - Requires trustworthy `FileIdentity` when `follow_symlinks=true`;
/// - Streams entries charging the entry budget per entry and stops immediately at cap;
/// - Tracks per-root completeness so partial/inaccessible roots never trigger stale marking!
pub fn walk_disk_roots(roots: &[DiskWalkRoot], cancel: &CancellationToken) -> DiskWalkOutput {
    if roots.is_empty() || cancel.is_cancelled() {
        return DiskWalkOutput {
            cancelled: cancel.is_cancelled(),
            ..Default::default()
        };
    }

    let roots_arc = Arc::new(roots.to_vec());
    let visited_ids: Arc<Mutex<HashSet<FileIdentity>>> = Arc::new(Mutex::new(HashSet::new()));
    let candidates: Arc<Mutex<Vec<DiskCandidate>>> = Arc::new(Mutex::new(Vec::new()));
    let uncovered: Arc<Mutex<Vec<UncoveredPath>>> = Arc::new(Mutex::new(Vec::new()));
    let visited_dirs = Arc::new(AtomicUsize::new(0));
    let root_entry_counts: Arc<Vec<AtomicUsize>> =
        Arc::new((0..roots.len()).map(|_| AtomicUsize::new(0)).collect());
    let root_incomplete: Arc<Vec<AtomicBool>> =
        Arc::new((0..roots.len()).map(|_| AtomicBool::new(false)).collect());
    let mut seeded_roots = vec![false; roots.len()];

    let queue = Arc::new((
        Mutex::new(SharedQueue {
            items: VecDeque::new(),
            active_workers: 0,
            done: false,
        }),
        Condvar::new(),
    ));

    // Seed roots AFTER enforcing cloud gate AND no-follow reparse gate on the roots themselves (Fixes P1-17!).
    {
        let mut q = queue.0.lock().unwrap();
        for (idx, root) in roots.iter().enumerate() {
            let link_probe = probe_location(&root.path, false);
            if link_probe.is_cloud_placeholder || link_probe.state == LocationState::Offline {
                root_incomplete[idx].store(true, Ordering::Relaxed);
                uncovered.lock().unwrap().push(UncoveredPath {
                    path: root.path.to_string_lossy().into_owned(),
                    reason: "cloud_placeholder".to_string(),
                });
                continue;
            }
            if link_probe.is_reparse_point {
                if !link_probe.is_symlink_or_junction {
                    // Reject unrecognized reparse tags unconditionally (Fixes Finding 7!).
                    root_incomplete[idx].store(true, Ordering::Relaxed);
                    uncovered.lock().unwrap().push(UncoveredPath {
                        path: root.path.to_string_lossy().into_owned(),
                        reason: "unrecognized_reparse_point".to_string(),
                    });
                    continue;
                }
                if !root.follow_symlinks {
                    root_incomplete[idx].store(true, Ordering::Relaxed);
                    uncovered.lock().unwrap().push(UncoveredPath {
                        path: root.path.to_string_lossy().into_owned(),
                        reason: "reparse_point".to_string(),
                    });
                    continue;
                }
            }

            let effective_probe = if link_probe.is_symlink_or_junction && root.follow_symlinks {
                let target_p = probe_location(&root.path, true);
                if target_p.is_cloud_placeholder || target_p.state == LocationState::Offline {
                    root_incomplete[idx].store(true, Ordering::Relaxed);
                    uncovered.lock().unwrap().push(UncoveredPath {
                        path: root.path.to_string_lossy().into_owned(),
                        reason: "cloud_placeholder".to_string(),
                    });
                    continue;
                }
                if target_p.identity.is_none() || target_p.is_reparse_point {
                    root_incomplete[idx].store(true, Ordering::Relaxed);
                    uncovered.lock().unwrap().push(UncoveredPath {
                        path: root.path.to_string_lossy().into_owned(),
                        reason: "unverified_reparse_target".to_string(),
                    });
                    continue;
                }
                target_p
            } else {
                link_probe
            };

            match effective_probe.state {
                LocationState::Offline => {
                    root_incomplete[idx].store(true, Ordering::Relaxed);
                    uncovered.lock().unwrap().push(UncoveredPath {
                        path: root.path.to_string_lossy().into_owned(),
                        reason: "cloud_placeholder".to_string(),
                    });
                }
                LocationState::Inaccessible => {
                    root_incomplete[idx].store(true, Ordering::Relaxed);
                    uncovered.lock().unwrap().push(UncoveredPath {
                        path: root.path.to_string_lossy().into_owned(),
                        reason: "inaccessible".to_string(),
                    });
                }
                LocationState::Unresolved => {
                    root_incomplete[idx].store(true, Ordering::Relaxed);
                    uncovered.lock().unwrap().push(UncoveredPath {
                        path: root.path.to_string_lossy().into_owned(),
                        reason: effective_probe
                            .detail_reason
                            .unwrap_or_else(|| "unresolved".to_string()),
                    });
                }
                LocationState::Missing => {
                    root_incomplete[idx].store(true, Ordering::Relaxed);
                }
                LocationState::Present if effective_probe.is_dir => {
                    if let Some(id) = effective_probe.identity {
                        visited_ids.lock().unwrap().insert(id);
                    }
                    seeded_roots[idx] = true;
                    q.items.push_back(WalkItem {
                        path: root.path.clone(),
                        depth: 0,
                        root_idx: idx,
                    });
                }
                LocationState::Present => {
                    root_incomplete[idx].store(true, Ordering::Relaxed);
                }
            }
        }
        if q.items.is_empty() {
            return DiskWalkOutput {
                candidates: Arc::try_unwrap(candidates).unwrap().into_inner().unwrap(),
                uncovered: Arc::try_unwrap(uncovered).unwrap().into_inner().unwrap(),
                complete_root_path16s: Vec::new(),
                visited_dirs: 0,
                cancelled: cancel.is_cancelled(),
            };
        }
    }

    let mut handles = Vec::with_capacity(WORKER_COUNT);
    for worker_id in 0..WORKER_COUNT {
        let roots_c = Arc::clone(&roots_arc);
        let visited_c = Arc::clone(&visited_ids);
        let candidates_c = Arc::clone(&candidates);
        let uncovered_c = Arc::clone(&uncovered);
        let visited_dirs_c = Arc::clone(&visited_dirs);
        let entry_counts_c = Arc::clone(&root_entry_counts);
        let incomplete_c = Arc::clone(&root_incomplete);
        let queue_c = Arc::clone(&queue);
        let cancel_c = cancel.clone();

        let h = thread::Builder::new()
            .name(format!("atlas-disk-walker-{worker_id}"))
            .spawn(move || {
                worker_run(
                    roots_c,
                    visited_c,
                    candidates_c,
                    uncovered_c,
                    visited_dirs_c,
                    entry_counts_c,
                    incomplete_c,
                    queue_c,
                    cancel_c,
                );
            })
            .expect("spawn disk walker thread");
        handles.push(h);
    }

    for h in handles {
        let _ = h.join();
    }

    let cancelled = cancel.is_cancelled();
    let mut complete_root_path16s = Vec::new();
    if !cancelled {
        for (idx, root) in roots.iter().enumerate() {
            if seeded_roots[idx] && !root_incomplete[idx].load(Ordering::Relaxed) {
                complete_root_path16s.push(normalize_native_path(&root.path).path16);
            }
        }
    }

    DiskWalkOutput {
        candidates: Arc::try_unwrap(candidates).unwrap().into_inner().unwrap(),
        uncovered: Arc::try_unwrap(uncovered).unwrap().into_inner().unwrap(),
        complete_root_path16s,
        visited_dirs: visited_dirs.load(Ordering::Relaxed),
        cancelled,
    }
}

#[allow(clippy::too_many_arguments)]
fn worker_run(
    roots: Arc<Vec<DiskWalkRoot>>,
    visited_ids: Arc<Mutex<HashSet<FileIdentity>>>,
    candidates: Arc<Mutex<Vec<DiskCandidate>>>,
    uncovered: Arc<Mutex<Vec<UncoveredPath>>>,
    visited_dirs: Arc<AtomicUsize>,
    entry_counts: Arc<Vec<AtomicUsize>>,
    root_incomplete: Arc<Vec<AtomicBool>>,
    queue: Arc<(Mutex<SharedQueue>, Condvar)>,
    cancel: CancellationToken,
) {
    let mut local_stack: Vec<WalkItem> = Vec::new();

    loop {
        if cancel.is_cancelled() {
            let (lock, cv) = &*queue;
            let mut q = lock.lock().unwrap();
            q.done = true;
            cv.notify_all();
            break;
        }

        let item = if let Some(it) = local_stack.pop() {
            it
        } else {
            let (lock, cv) = &*queue;
            let mut q = lock.lock().unwrap();
            loop {
                if cancel.is_cancelled() || q.done {
                    return;
                }
                if let Some(it) = q.items.pop_front() {
                    q.active_workers += 1;
                    break it;
                }
                if q.active_workers == 0 {
                    q.done = true;
                    cv.notify_all();
                    return;
                }
                q = cv.wait(q).unwrap();
            }
        };

        process_directory(
            &item,
            &roots[item.root_idx],
            &visited_ids,
            &candidates,
            &uncovered,
            &visited_dirs,
            &entry_counts[item.root_idx],
            &root_incomplete[item.root_idx],
            &queue,
            &mut local_stack,
            &cancel,
        );

        if local_stack.is_empty() {
            let (lock, cv) = &*queue;
            let mut q = lock.lock().unwrap();
            if q.active_workers > 0 {
                q.active_workers -= 1;
            }
            if q.items.is_empty() && q.active_workers == 0 {
                q.done = true;
                cv.notify_all();
                break;
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn process_directory(
    item: &WalkItem,
    root: &DiskWalkRoot,
    visited_ids: &Mutex<HashSet<FileIdentity>>,
    candidates: &Mutex<Vec<DiskCandidate>>,
    uncovered: &Mutex<Vec<UncoveredPath>>,
    visited_dirs: &AtomicUsize,
    entry_count: &AtomicUsize,
    root_incomplete: &AtomicBool,
    queue: &(Mutex<SharedQueue>, Condvar),
    local_stack: &mut Vec<WalkItem>,
    cancel: &CancellationToken,
) {
    if cancel.is_cancelled() {
        return;
    }

    // Re-gate queued directory immediately before enumerating (Fixes P1-17!).
    let cur_probe = probe_location(&item.path, false);
    if cur_probe.is_cloud_placeholder || cur_probe.state == LocationState::Offline {
        root_incomplete.store(true, Ordering::Relaxed);
        uncovered.lock().unwrap().push(UncoveredPath {
            path: item.path.to_string_lossy().into_owned(),
            reason: "cloud_placeholder".to_string(),
        });
        return;
    }
    if cur_probe.is_reparse_point {
        if !cur_probe.is_symlink_or_junction || !root.follow_symlinks {
            root_incomplete.store(true, Ordering::Relaxed);
            uncovered.lock().unwrap().push(UncoveredPath {
                path: item.path.to_string_lossy().into_owned(),
                reason: if cur_probe.is_symlink_or_junction {
                    "reparse_point".to_string()
                } else {
                    "unrecognized_reparse_point".to_string()
                },
            });
            return;
        }
    }
    if cur_probe.state != LocationState::Present || !cur_probe.is_dir {
        // If a queued dir became inaccessible or unresolved mid-walk, mark root INCOMPLETE! (Fixes Finding 14!)
        if matches!(
            cur_probe.state,
            LocationState::Inaccessible | LocationState::Unresolved
        ) {
            root_incomplete.store(true, Ordering::Relaxed);
            uncovered.lock().unwrap().push(UncoveredPath {
                path: item.path.to_string_lossy().into_owned(),
                reason: format!("{:?}", cur_probe.state).to_ascii_lowercase(),
            });
        }
        return;
    }

    visited_dirs.fetch_add(1, Ordering::Relaxed);

    if root.follow_symlinks {
        if let Some(id) = cur_probe.identity {
            visited_ids.lock().unwrap().insert(id);
        }
    }

    let mut git_marker: Option<(bool, bool)> = None; // (git_is_file, is_cloud_placeholder)
    let mut has_head_file = false;
    let mut head_is_cloud = false;
    let mut has_objects_dir = false;
    let mut objects_is_cloud = false;
    let mut manifest_match: Option<(String, bool)> = None; // (manifest_name, is_cloud_placeholder)
    let mut child_dirs = Vec::new();
    let mut saw_any_entry = false;
    let mut hit_budget = false;

    // Stream entries charging the entry counter PER ENTRY so a single huge dir cannot blow budget (Fixes P2-9!).
    let stop = enumerate_dir_streaming(&item.path, |entry| {
        if cancel.is_cancelled() {
            return false;
        }
        let n = entry_count.fetch_add(1, Ordering::Relaxed);
        if n >= root.max_entries {
            hit_budget = true;
            return false;
        }
        saw_any_entry = true;

        let name_lossy = entry.name.to_string_lossy();
        if name_lossy == ".git" {
            git_marker = Some((!entry.is_dir, entry.is_cloud_placeholder));
        } else if name_lossy == "HEAD" && !entry.is_dir {
            has_head_file = true;
            head_is_cloud = entry.is_cloud_placeholder;
        } else if name_lossy == "objects" && entry.is_dir {
            has_objects_dir = true;
            objects_is_cloud = entry.is_cloud_placeholder;
        } else if !entry.is_dir
            && root.detect_manifest_projects
            && item.depth >= 1
            && manifest_match.is_none()
            && is_strong_project_manifest(&name_lossy)
        {
            manifest_match = Some((name_lossy.into_owned(), entry.is_cloud_placeholder));
            return true;
        }

        if !entry.is_dir {
            return true;
        }

        if SKIP_DIR_NAMES
            .iter()
            .any(|skip| name_lossy.eq_ignore_ascii_case(skip))
        {
            return true;
        }

        if root.is_auto_root
            && AUTO_SKIP_DIR_NAMES
                .iter()
                .any(|skip| name_lossy.eq_ignore_ascii_case(skip))
        {
            return true;
        }

        let child_path = item.path.join(&entry.name);

        if entry.is_cloud_placeholder {
            root_incomplete.store(true, Ordering::Relaxed);
            if !root.is_auto_root {
                uncovered.lock().unwrap().push(UncoveredPath {
                    path: child_path.to_string_lossy().into_owned(),
                    reason: "cloud_placeholder".to_string(),
                });
            }
            return true;
        }

        if entry.is_reparse_point {
            if !entry.is_symlink_or_junction {
                root_incomplete.store(true, Ordering::Relaxed);
                if !root.is_auto_root {
                    uncovered.lock().unwrap().push(UncoveredPath {
                        path: child_path.to_string_lossy().into_owned(),
                        reason: "unrecognized_reparse_point".to_string(),
                    });
                }
                return true;
            }
            if !root.follow_symlinks {
                root_incomplete.store(true, Ordering::Relaxed);
                if !root.is_auto_root {
                    uncovered.lock().unwrap().push(UncoveredPath {
                        path: child_path.to_string_lossy().into_owned(),
                        reason: "reparse_point".to_string(),
                    });
                }
                return true;
            }
            let target_probe = probe_location(&child_path, true);
            if target_probe.is_cloud_placeholder || target_probe.state == LocationState::Offline {
                root_incomplete.store(true, Ordering::Relaxed);
                uncovered.lock().unwrap().push(UncoveredPath {
                    path: child_path.to_string_lossy().into_owned(),
                    reason: "cloud_placeholder".to_string(),
                });
                return true;
            }
            if target_probe.state != LocationState::Present || !target_probe.is_dir {
                if matches!(
                    target_probe.state,
                    LocationState::Inaccessible | LocationState::Unresolved
                ) {
                    root_incomplete.store(true, Ordering::Relaxed);
                }
                return true;
            }
            // Require trustworthy target identity & non-reparse target for explicit following (Fixes P1-17 & Finding 7!).
            let Some(id) = target_probe.identity else {
                root_incomplete.store(true, Ordering::Relaxed);
                uncovered.lock().unwrap().push(UncoveredPath {
                    path: child_path.to_string_lossy().into_owned(),
                    reason: "unverified_reparse_target".to_string(),
                });
                return true;
            };
            let mut guard = visited_ids.lock().unwrap();
            if !guard.insert(id) {
                uncovered.lock().unwrap().push(UncoveredPath {
                    path: child_path.to_string_lossy().into_owned(),
                    reason: "reparse_cycle".to_string(),
                });
                return true;
            }
        }

        child_dirs.push(child_path);
        true
    });

    match stop {
        Err(LocationState::Inaccessible) => {
            root_incomplete.store(true, Ordering::Relaxed);
            uncovered.lock().unwrap().push(UncoveredPath {
                path: item.path.to_string_lossy().into_owned(),
                reason: "inaccessible".to_string(),
            });
            return;
        }
        Err(LocationState::Offline) => {
            root_incomplete.store(true, Ordering::Relaxed);
            uncovered.lock().unwrap().push(UncoveredPath {
                path: item.path.to_string_lossy().into_owned(),
                reason: "cloud_placeholder".to_string(),
            });
            return;
        }
        Err(LocationState::Unresolved) => {
            root_incomplete.store(true, Ordering::Relaxed);
            uncovered.lock().unwrap().push(UncoveredPath {
                path: item.path.to_string_lossy().into_owned(),
                reason: "unresolved".to_string(),
            });
            return;
        }
        Err(_) => return,
        Ok(EnumDirStopReason::IoError(_)) => {
            root_incomplete.store(true, Ordering::Relaxed);
            uncovered.lock().unwrap().push(UncoveredPath {
                path: item.path.to_string_lossy().into_owned(),
                reason: "inaccessible".to_string(),
            });
            return;
        }
        Ok(EnumDirStopReason::CallbackStopped) if hit_budget => {
            root_incomplete.store(true, Ordering::Relaxed);
            if !root.is_auto_root {
                uncovered.lock().unwrap().push(UncoveredPath {
                    path: item.path.to_string_lossy().into_owned(),
                    reason: "entry_budget".to_string(),
                });
            }
            return;
        }
        Ok(_) => {}
    }

    if let Some((git_is_file, git_is_cloud)) = git_marker {
        // Gate `.git` marker against cloud recall BEFORE passing to Git probe (Fixes P1-3!).
        if git_is_cloud {
            root_incomplete.store(true, Ordering::Relaxed);
            uncovered.lock().unwrap().push(UncoveredPath {
                path: item.path.join(".git").to_string_lossy().into_owned(),
                reason: "cloud_placeholder".to_string(),
            });
            return;
        }
        candidates.lock().unwrap().push(DiskCandidate {
            locator: normalize_native_path(&item.path),
            kind: DiskCandidateKind::GitMarker { git_is_file },
            root_label: root.label.clone(),
        });
        return;
    }

    if has_head_file && has_objects_dir {
        if head_is_cloud || objects_is_cloud {
            root_incomplete.store(true, Ordering::Relaxed);
            uncovered.lock().unwrap().push(UncoveredPath {
                path: item.path.to_string_lossy().into_owned(),
                reason: "cloud_placeholder".to_string(),
            });
            return;
        }
        candidates.lock().unwrap().push(DiskCandidate {
            locator: normalize_native_path(&item.path),
            kind: DiskCandidateKind::BareCandidate,
            root_label: root.label.clone(),
        });
        return;
    }

    if root.detect_manifest_projects && item.depth >= 1 {
        if let Some((manifest_name, manifest_is_cloud)) = manifest_match {
            if manifest_is_cloud {
                root_incomplete.store(true, Ordering::Relaxed);
                if !root.is_auto_root {
                    uncovered.lock().unwrap().push(UncoveredPath {
                        path: item.path.join(&manifest_name).to_string_lossy().into_owned(),
                        reason: "cloud_placeholder".to_string(),
                    });
                }
                return;
            }
            candidates.lock().unwrap().push(DiskCandidate {
                locator: normalize_native_path(&item.path),
                kind: DiskCandidateKind::ManifestProject { manifest_name },
                root_label: root.label.clone(),
            });
            return;
        }
    }

    if item.depth >= root.max_depth {
        if !child_dirs.is_empty() {
            root_incomplete.store(true, Ordering::Relaxed);
            if !root.is_auto_root {
                uncovered.lock().unwrap().push(UncoveredPath {
                    path: item.path.to_string_lossy().into_owned(),
                    reason: "depth_budget".to_string(),
                });
            }
        }
        return;
    }

    if root.emit_leaf_containers && item.depth == 1 && saw_any_entry {
        candidates.lock().unwrap().push(DiskCandidate {
            locator: normalize_native_path(&item.path),
            kind: DiskCandidateKind::ContainerProjectDir,
            root_label: root.label.clone(),
        });
    }

    let next_depth = item.depth + 1;
    let mut to_offload = Vec::new();
    for (i, child) in child_dirs.into_iter().enumerate() {
        let next_item = WalkItem {
            path: child,
            depth: next_depth,
            root_idx: item.root_idx,
        };
        if i > 0 && to_offload.len() < 4 {
            to_offload.push(next_item);
        } else {
            local_stack.push(next_item);
        }
    }

    if !to_offload.is_empty() {
        let (lock, cv) = queue;
        let mut q = lock.lock().unwrap();
        for cand in to_offload {
            if q.items.len() < DISPATCH_QUEUE_CAP {
                q.items.push_back(cand);
                cv.notify_one();
            } else {
                local_stack.push(cand);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn detects_manifest_projects_stops_descending_into_monorepo_and_prunes_auto_noise() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();

        // 1. Bare README-only folder -> MUST NOT be detected as a project
        let notes = root.join("ReadingNotes");
        std::fs::create_dir_all(&notes).unwrap();
        std::fs::write(notes.join("README.md"), "# Just notes\n").unwrap();

        // 2. Non-git monorepo with Cargo.toml + nested package.json -> emit ONLY top monorepo, do NOT descend!
        let mono = root.join("MyRustMono");
        let sub_pkg = mono.join("packages").join("web");
        std::fs::create_dir_all(&sub_pkg).unwrap();
        std::fs::write(mono.join("Cargo.toml"), "[workspace]\n").unwrap();
        std::fs::write(sub_pkg.join("package.json"), "{}\n").unwrap();

        // 3. C# .sln project at depth 2 inside a category folder -> MUST be detected!
        let dotnet = root.join("Work").join("GameTool");
        std::fs::create_dir_all(&dotnet).unwrap();
        std::fs::write(dotnet.join("GameTool.sln"), "").unwrap();

        // 4. Noise directory (`WeChat Files`) containing a package.json -> MUST be pruned on is_auto_root!
        let wechat_sub = root.join("WeChat Files").join("fake_pkg");
        std::fs::create_dir_all(&wechat_sub).unwrap();
        std::fs::write(wechat_sub.join("package.json"), "{}\n").unwrap();

        // 5. Deep non-project dir exceeding max_depth=2 -> MUST NOT flood uncovered on is_auto_root!
        let deep = root.join("Misc").join("Level2").join("Level3");
        std::fs::create_dir_all(&deep).unwrap();

        // 6. Git repo that also has Cargo.toml -> MUST be GitMarker, not ManifestProject!
        let git_proj = root.join("GitWithCargo");
        std::fs::create_dir_all(git_proj.join(".git")).unwrap();
        std::fs::write(git_proj.join("Cargo.toml"), "[package]\n").unwrap();

        let out = walk_disk_roots(
            &[DiskWalkRoot {
                path: root.to_path_buf(),
                label: "auto:test".to_string(),
                follow_symlinks: false,
                max_depth: 2,
                max_entries: 30_000,
                emit_leaf_containers: false,
                detect_manifest_projects: true,
                is_auto_root: true,
            }],
            &CancellationToken::new(),
        );

        assert!(
            out.uncovered.is_empty(),
            "auto-root depth_budget must not flood uncovered: {:?}",
            out.uncovered
        );

        let mut names_and_kinds: Vec<(String, &'static str)> = out
            .candidates
            .iter()
            .map(|c| {
                let name = c
                    .locator
                    .os_path
                    .file_name()
                    .unwrap()
                    .to_string_lossy()
                    .into_owned();
                let kind = match &c.kind {
                    DiskCandidateKind::GitMarker { .. } => "git",
                    DiskCandidateKind::BareCandidate => "bare",
                    DiskCandidateKind::ManifestProject { .. } => "manifest",
                    DiskCandidateKind::ContainerProjectDir => "container",
                };
                (name, kind)
            })
            .collect();
        names_and_kinds.sort();

        assert_eq!(
            names_and_kinds,
            vec![
                ("GameTool".to_string(), "manifest"),
                ("GitWithCargo".to_string(), "git"),
                ("MyRustMono".to_string(), "manifest"),
            ]
        );
    }
}
