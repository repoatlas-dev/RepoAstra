use crate::model::{FileIdentity, LocationState};
use crate::platform::path::{
    encode_os_path16, is_same_or_inside_path_components, is_strict_descendant_exact_case,
    normalize_native_path,
};
use crate::platform::{enumerate_dir, probe_location, stat_file_for_sizing};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use tokio_util::sync::CancellationToken;

const RECLAIMABLE_CACHE_DIRS: &[&str] = &[
    "node_modules",
    "target",
    ".venv",
    "venv",
    "__pycache__",
    ".next",
    ".nuxt",
    ".turbo",
    ".parcel-cache",
    "dist",
    "build",
    ".pytest_cache",
    ".mypy_cache",
];

#[derive(Debug, Clone, Default)]
pub struct SelectionSizingInput {
    pub project_roots: Vec<PathBuf>,
    pub repo_common_dirs: Vec<PathBuf>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StorageEstimate {
    pub selected_logical_bytes: u64,
    pub potential_unlink_bytes: u64,
    pub immediate_freed_bytes: u64,
    pub unknown_bytes: u64,
    pub git_bytes: u64,
    pub reclaimable_cache_bytes: u64,
    pub external_hardlink_files: usize,
    pub external_hardlink_logical_bytes: u64,
    pub sparse_or_compressed_files: usize,
    pub cloud_placeholder_entries: usize,
    pub unknown_file_entries: usize,
    pub snapshot_reverified_entries: usize,
    pub files_scanned: usize,
    pub dirs_scanned: usize,
    pub unknown_paths: Vec<String>,
    pub cancelled: bool,
}

struct IdentityGroup {
    entries: HashMap<Vec<u8>, (PathBuf, u32, u32)>, // entry_key -> (path, attrs, reparse_tag)
    number_of_links: u32,
    unstable_link_count: bool,
    physical_bytes: u64,
    end_of_file: u64,
    all_in_cache: bool,
    is_sparse_or_compressed: bool,
}

/// Compute exact selection-level storage figures using Win32 `FindFirstFileExW` + single-handle
/// `FileStandardInfo` + `FileIdInfo` + `FileCompressionInfo` (Spec §3.4; Fixes P1-17, P2-3, P2-5!).
pub fn estimate_selection_storage(
    input: &SelectionSizingInput,
    cancel: &CancellationToken,
) -> StorageEstimate {
    let mut est = StorageEstimate::default();
    if cancel.is_cancelled() {
        est.cancelled = true;
        return est;
    }

    let dedup_roots = deduplicate_selected_roots(&input.project_roots, &mut est);

    let mut seen_entry_keys: HashSet<Vec<u8>> = HashSet::new();
    let mut by_identity: HashMap<FileIdentity, IdentityGroup> = HashMap::new();
    let mut visited_dirs: HashSet<FileIdentity> = HashSet::new();

    for root in &dedup_roots {
        if cancel.is_cancelled() {
            est.cancelled = true;
            return est;
        }
        let mut stack: Vec<(PathBuf, bool)> = vec![(root.clone(), false)];

        while let Some((dir, in_cache)) = stack.pop() {
            if cancel.is_cancelled() {
                est.cancelled = true;
                return est;
            }
            // Re-gate EVERY queued directory against cloud placeholders and reparse points (Fixes P1-17!).
            let dir_probe = probe_location(&dir, false);
            if dir_probe.is_cloud_placeholder || dir_probe.state == LocationState::Offline {
                est.cloud_placeholder_entries += 1;
                est.unknown_paths.push(dir.to_string_lossy().into_owned());
                continue;
            }
            if dir_probe.is_reparse_point || dir_probe.is_symlink_or_junction {
                continue;
            }
            if dir_probe.state != LocationState::Present || !dir_probe.is_dir {
                est.unknown_paths.push(dir.to_string_lossy().into_owned());
                continue;
            }
            if let Some(id) = dir_probe.identity {
                if !visited_dirs.insert(id) {
                    continue;
                }
            }
            est.dirs_scanned += 1;

            let entries = match enumerate_dir(&dir) {
                Ok(e) => e,
                Err(LocationState::Offline) => {
                    est.cloud_placeholder_entries += 1;
                    est.unknown_paths.push(dir.to_string_lossy().into_owned());
                    continue;
                }
                Err(_) => {
                    est.unknown_paths.push(dir.to_string_lossy().into_owned());
                    continue;
                }
            };

            for entry in entries {
                if cancel.is_cancelled() {
                    est.cancelled = true;
                    return est;
                }
                let child_path = dir.join(&entry.name);

                if entry.is_cloud_placeholder {
                    est.cloud_placeholder_entries += 1;
                    est.unknown_bytes = est.unknown_bytes.saturating_add(entry.file_size);
                    if entry.is_dir {
                        est.unknown_paths
                            .push(child_path.to_string_lossy().into_owned());
                    }
                    continue;
                }

                if entry.is_symlink_or_junction || entry.is_reparse_point {
                    continue;
                }

                if entry.is_dir {
                    let name_lossy = entry.name.to_string_lossy();
                    let child_in_cache = in_cache
                        || RECLAIMABLE_CACHE_DIRS
                            .iter()
                            .any(|c| name_lossy.eq_ignore_ascii_case(c));
                    stack.push((child_path, child_in_cache));
                    continue;
                }

                let entry_key = encode_os_path16(child_path.as_os_str());
                if !seen_entry_keys.insert(entry_key.clone()) {
                    continue;
                }
                est.files_scanned += 1;

                match stat_file_for_sizing(&child_path, entry.attrs, entry.reparse_tag) {
                    Some(st) => {
                        est.selected_logical_bytes =
                            est.selected_logical_bytes.saturating_add(st.end_of_file);

                        if let Some(fid) = st.identity {
                            by_identity
                                .entry(fid)
                                .and_modify(|g| {
                                    g.entries.insert(
                                        entry_key.clone(),
                                        (child_path.clone(), entry.attrs, entry.reparse_tag),
                                    );
                                    g.all_in_cache &= in_cache;
                                    // Flag instability if link count changed mid-pass (Fixes P2-5!).
                                    if g.number_of_links != st.number_of_links {
                                        g.unstable_link_count = true;
                                        g.number_of_links = st.number_of_links;
                                    }
                                })
                                .or_insert_with(|| {
                                    let mut map = HashMap::new();
                                    map.insert(
                                        entry_key,
                                        (child_path, entry.attrs, entry.reparse_tag),
                                    );
                                    IdentityGroup {
                                        entries: map,
                                        number_of_links: st.number_of_links,
                                        unstable_link_count: false,
                                        physical_bytes: st.physical_bytes,
                                        end_of_file: st.end_of_file,
                                        all_in_cache: in_cache,
                                        is_sparse_or_compressed: st.is_sparse_or_compressed,
                                    }
                                });
                        } else {
                            est.unknown_file_entries += 1;
                            est.unknown_bytes = est
                                .unknown_bytes
                                .saturating_add(st.physical_bytes.max(st.end_of_file));
                        }
                    }
                    None => {
                        est.unknown_file_entries += 1;
                        est.unknown_bytes = est.unknown_bytes.saturating_add(entry.file_size);
                    }
                }
            }
        }
    }

    // Exact (Volume, FileId128) link-count settlement with full per-entry identity revalidation (Fixes P2-5!).
    for (fid, group) in by_identity {
        if group.is_sparse_or_compressed {
            est.sparse_or_compressed_files += 1;
        }
        let k = group.entries.len() as u32;
        let n = group.number_of_links;

        if !group.unstable_link_count && n >= 1 && k == n {
            est.potential_unlink_bytes = est
                .potential_unlink_bytes
                .saturating_add(group.physical_bytes);
            if group.all_in_cache {
                est.reclaimable_cache_bytes = est
                    .reclaimable_cache_bytes
                    .saturating_add(group.physical_bytes);
            }
        } else if !group.unstable_link_count && k < n {
            est.external_hardlink_files += 1;
            est.external_hardlink_logical_bytes = est
                .external_hardlink_logical_bytes
                .saturating_add(group.end_of_file);
        } else {
            // Unstable or k > n: re-verify EVERY counted directory entry still points to THIS exact `fid`!
            est.snapshot_reverified_entries += 1;
            let mut verified_entries = 0u32;
            let mut consistent_n: Option<u32> = None;
            let mut consistent_phys: Option<u64> = None;
            let mut failed_reverify = false;

            for (path, attrs, rtag) in group.entries.values() {
                match stat_file_for_sizing(path, *attrs, *rtag) {
                    Some(st) if st.identity == Some(fid) => {
                        verified_entries += 1;
                        match consistent_n {
                            None => {
                                consistent_n = Some(st.number_of_links);
                                consistent_phys = Some(st.physical_bytes);
                            }
                            Some(prev_n) if prev_n == st.number_of_links => {}
                            Some(_) => {
                                failed_reverify = true;
                                break;
                            }
                        }
                    }
                    _ => {
                        failed_reverify = true;
                        break;
                    }
                }
            }

            if !failed_reverify {
                if let (Some(rn), Some(rphys)) = (consistent_n, consistent_phys) {
                    if rn >= 1 && verified_entries == rn {
                        est.potential_unlink_bytes =
                            est.potential_unlink_bytes.saturating_add(rphys);
                        if group.all_in_cache {
                            est.reclaimable_cache_bytes =
                                est.reclaimable_cache_bytes.saturating_add(rphys);
                        }
                        continue;
                    } else if verified_entries < rn {
                        est.external_hardlink_files += 1;
                        est.external_hardlink_logical_bytes = est
                            .external_hardlink_logical_bytes
                            .saturating_add(group.end_of_file);
                        continue;
                    }
                }
            }

            est.unknown_file_entries += 1;
            est.unknown_bytes = est
                .unknown_bytes
                .saturating_add(group.physical_bytes.max(group.end_of_file));
        }
    }

    est.git_bytes = estimate_unique_common_dirs_bytes(&input.repo_common_dirs, cancel);
    est.immediate_freed_bytes = 0;
    est
}

fn deduplicate_selected_roots(roots: &[PathBuf], est: &mut StorageEstimate) -> Vec<PathBuf> {
    let mut valid: Vec<(PathBuf, Option<FileIdentity>)> = Vec::new();
    let mut seen_ids: HashSet<FileIdentity> = HashSet::new();
    let mut seen_path16: HashSet<Vec<u8>> = HashSet::new();

    for root in roots {
        let probe = probe_location(root, false);
        if probe.is_cloud_placeholder || probe.state == LocationState::Offline {
            est.cloud_placeholder_entries += 1;
            est.unknown_paths.push(root.to_string_lossy().into_owned());
            continue;
        }
        // Reject junction/symlink roots during sizing (Fixes P1-17!).
        if probe.is_reparse_point || probe.is_symlink_or_junction {
            est.unknown_paths.push(root.to_string_lossy().into_owned());
            continue;
        }
        if probe.state == LocationState::Present && probe.is_dir {
            if let Some(id) = probe.identity {
                if !seen_ids.insert(id) {
                    continue;
                }
            }
            let norm = normalize_native_path(root);
            if !seen_path16.insert(norm.path16) {
                continue;
            }
            valid.push((norm.os_path, probe.identity));
        } else {
            est.unknown_paths.push(root.to_string_lossy().into_owned());
        }
    }

    valid.sort_by_key(|(p, _)| p.components().count());
    let mut kept: Vec<PathBuf> = Vec::new();

    for (os_p, _) in valid {
        let is_nested = kept
            .iter()
            .any(|anc| is_strict_descendant_exact_case(&os_p, anc));
        if !is_nested {
            kept.push(os_p);
        }
    }

    kept
}

fn estimate_unique_common_dirs_bytes(common_dirs: &[PathBuf], cancel: &CancellationToken) -> u64 {
    let mut seen_common_ids: HashSet<FileIdentity> = HashSet::new();
    let mut seen_common_paths: HashSet<Vec<u8>> = HashSet::new();
    let mut seen_file_ids: HashSet<FileIdentity> = HashSet::new();
    let mut total: u64 = 0;

    for common in common_dirs {
        if cancel.is_cancelled() {
            break;
        }
        let probe = probe_location(common, false);
        if probe.state != LocationState::Present
            || !probe.is_dir
            || probe.is_cloud_placeholder
            || probe.is_reparse_point
        {
            continue;
        }
        if let Some(id) = probe.identity {
            if !seen_common_ids.insert(id) {
                continue;
            }
        } else if !seen_common_paths.insert(encode_os_path16(common.as_os_str())) {
            continue;
        }

        let mut stack = vec![common.clone()];
        while let Some(dir) = stack.pop() {
            if cancel.is_cancelled() {
                break;
            }
            let dp = probe_location(&dir, false);
            if dp.is_cloud_placeholder || dp.is_reparse_point || dp.state != LocationState::Present
            {
                continue;
            }
            let Ok(entries) = enumerate_dir(&dir) else {
                continue;
            };
            for entry in entries {
                if entry.is_cloud_placeholder
                    || entry.is_symlink_or_junction
                    || entry.is_reparse_point
                {
                    continue;
                }
                let child = dir.join(&entry.name);
                if entry.is_dir {
                    stack.push(child);
                } else if let Some(st) =
                    stat_file_for_sizing(&child, entry.attrs, entry.reparse_tag)
                {
                    if let Some(fid) = st.identity {
                        if seen_file_ids.insert(fid) {
                            total = total.saturating_add(st.physical_bytes);
                        }
                    } else {
                        total = total.saturating_add(st.physical_bytes);
                    }
                }
            }
        }
    }
    total
}

/// Safe component-based path containment check (Fixes P2-3: zero UTF-8 byte slicing!).
pub fn is_same_or_inside_path(candidate: &Path, ancestor: &Path) -> bool {
    is_same_or_inside_path_components(candidate, ancestor)
}
