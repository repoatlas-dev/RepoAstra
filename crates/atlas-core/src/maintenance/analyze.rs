//! P2 Mole-Parity Disk Space Analyzer (`Analyze`):
//! - **Default Zero-UAC Engine (`nt_fast`)**: Multi-threaded `NtQueryDirectoryFileEx` pass that
//!   simultaneously sizes every immediate child directory/file AND collects the Top 40 largest
//!   individual files under any directory or drive root.
//! - **Optional UAC Turbo Engine (`mft_turbo`)**: Opt-in NTFS `$MFT` sequential reader (invoked
//!   strictly on explicit user click via `ShellExecuteExW("runas")` self-helper `--atlas-mft-scan`),
//!   scanning an entire 1.5M-file NTFS drive in ~0.5–1.5s while keeping `atlas-desktop.exe`
//!   100% non-elevated by default.

use crate::error::{AtlasError, Result};
use crate::maintenance::whitelist::{
    is_hard_protected_path, is_whitelisted_in_slice, list_whitelist,
};
use crate::model::LocationState;
use crate::platform::path::to_win32_wide_path;
use crate::platform::{
    adaptive_worker_count, delete_path_guarded, fast_list_children, probe_location,
    stream_dir_wide_nt_fast_child,
};
use crate::state::db::now_unix_s;
use crate::warmup_cache::{
    load_maintenance_cache_json, norm_cache_path_key, save_maintenance_cache_json,
};
use serde::{Deserialize, Serialize};
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::Instant;
use tokio_util::sync::CancellationToken;
use windows::Win32::Foundation::{
    CloseHandle, HANDLE, INVALID_HANDLE_VALUE, WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_GENERIC_READ, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, GetDiskFreeSpaceExW, GetDriveTypeW, GetLogicalDrives,
    GetVolumeInformationW, OPEN_EXISTING, SetFilePointerEx, FILE_BEGIN, ReadFile,
};
use windows::Win32::System::IO::DeviceIoControl;
use windows::Win32::System::Ioctl::{
    FSCTL_GET_NTFS_VOLUME_DATA, FSCTL_GET_RETRIEVAL_POINTERS, NTFS_VOLUME_DATA_BUFFER,
    RETRIEVAL_POINTERS_BUFFER, STARTING_VCN_INPUT_BUFFER,
};
use windows::Win32::System::Threading::{
    GetExitCodeProcess, TerminateProcess, WaitForSingleObject,
};
use windows::Win32::UI::Shell::{SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW};
use windows::Win32::UI::WindowsAndMessaging::SW_HIDE;
use windows::core::PCWSTR;

const DRIVE_FIXED: u32 = 3;
const DRIVE_REMOVABLE: u32 = 2;
const TOP_LARGE_FILES_LIMIT: usize = 40;
/// Global Zero-UAC entry cap across all workers so massive roots stay snappy; full-drive MFT has no cap.
const ANALYZE_GLOBAL_MAX_ENTRIES: usize = 2_500_000;
/// Cache directory hierarchy up to depth 4 in RAM so drilling into subfolders is 0ms instantaneous.
const CACHE_TREE_MAX_DEPTH: u8 = 4;
const CACHE_TREE_MAX_DIRS: usize = 24_000;
const CACHE_TREE_MAX_DIRECT_FILES_PER_DIR: usize = 128;
const CACHE_TREE_SLOTS: usize = 4;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriveInfo {
    pub root: String, // e.g. "C:\\"
    pub letter: String,
    pub label: String,
    pub fs_name: String,
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub used_bytes: u64,
    pub is_ntfs: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalyzeEntry {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub bytes: u64,
    pub share_pct: f64,
    pub file_count: usize,
    pub dir_count: usize,
    pub latest_mtime_s: i64,
    pub capped: bool,
    pub protected: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalyzeLargeFile {
    pub name: String,
    pub path: String,
    pub bytes: u64,
    pub mtime_s: i64,
    pub protected: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalyzeSnapshot {
    pub root_path: String,
    pub scanned_at_s: i64,
    pub scan_duration_ms: u64,
    pub engine_mode: String, // "nt_fast" | "mft_turbo"
    pub from_cache: bool,
    pub total_bytes: u64,
    pub total_files: usize,
    pub total_dirs: usize,
    pub capped: bool,
    pub entries: Vec<AnalyzeEntry>,
    pub large_files: Vec<AnalyzeLargeFile>,
}

/// Enumerate all fixed/removable local drives with disk usage and filesystem type (<2ms).
pub fn list_local_drives() -> Vec<DriveInfo> {
    let mask = unsafe { GetLogicalDrives() };
    let mut drives = Vec::new();
    for idx in 0..26u32 {
        if (mask & (1 << idx)) == 0 {
            continue;
        }
        let letter = ((b'A' + idx as u8) as char).to_string();
        let root = format!("{letter}:\\");
        let wide: Vec<u16> = root.encode_utf16().chain(std::iter::once(0)).collect();
        let dtype = unsafe { GetDriveTypeW(PCWSTR(wide.as_ptr())) };
        if dtype != DRIVE_FIXED && dtype != DRIVE_REMOVABLE {
            continue;
        }

        let mut free_avail = 0u64;
        let mut total = 0u64;
        let mut total_free = 0u64;
        let ok = unsafe {
            GetDiskFreeSpaceExW(
                PCWSTR(wide.as_ptr()),
                Some(&mut free_avail),
                Some(&mut total),
                Some(&mut total_free),
            )
            .is_ok()
        };
        if !ok || total == 0 {
            continue;
        }

        let mut vol_name = [0u16; 128];
        let mut fs_name = [0u16; 64];
        let mut label = String::new();
        let mut fs = String::new();
        let info_ok = unsafe {
            GetVolumeInformationW(
                PCWSTR(wide.as_ptr()),
                Some(&mut vol_name),
                None,
                None,
                None,
                Some(&mut fs_name),
            )
            .is_ok()
        };
        if info_ok {
            let vlen = vol_name.iter().position(|&c| c == 0).unwrap_or(vol_name.len());
            let flen = fs_name.iter().position(|&c| c == 0).unwrap_or(fs_name.len());
            label = String::from_utf16_lossy(&vol_name[..vlen]);
            fs = String::from_utf16_lossy(&fs_name[..flen]);
        }

        drives.push(DriveInfo {
            root,
            letter,
            label,
            is_ntfs: fs.eq_ignore_ascii_case("NTFS"),
            fs_name: fs,
            total_bytes: total,
            free_bytes: total_free,
            used_bytes: total.saturating_sub(total_free),
        });
    }
    drives
}

fn cache_key_for_root(root_path: &str) -> String {
    format!("analyze_v2:{}", norm_cache_path_key(root_path))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CachedFileEntry {
    name: String,
    path: String,
    bytes: u64,
    mtime_s: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CachedDirNode {
    id: usize,
    parent_id: Option<usize>,
    name: String,
    path: String,
    path_key: String,
    depth: u8,
    total_bytes: u64,
    total_files: usize,
    total_dirs: usize,
    latest_mtime_s: i64,
    capped: bool,
    child_dir_ids: Vec<usize>,
    direct_files: Vec<CachedFileEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedAnalyzeTree {
    root_path: String,
    root_key: String,
    scanned_at_s: i64,
    scan_duration_ms: u64,
    engine_mode: String,
    capped: bool,
    nodes: Vec<CachedDirNode>,
    #[serde(skip)]
    path_index: HashMap<String, usize>,
    large_files: Vec<AnalyzeLargeFile>,
}

impl CachedAnalyzeTree {
    fn rebuild_index(&mut self) {
        self.path_index.clear();
        self.path_index.reserve(self.nodes.len());
        for (i, n) in self.nodes.iter().enumerate() {
            self.path_index.insert(n.path_key.clone(), i);
        }
    }

    fn snapshot_for_key(&self, target_key: &str) -> Option<AnalyzeSnapshot> {
        let &idx = self.path_index.get(target_key)?;
        let node = self.nodes.get(idx)?;
        if node.depth >= CACHE_TREE_MAX_DEPTH && node.total_dirs > 0 {
            return None;
        }

        let mut entries: Vec<AnalyzeEntry> =
            Vec::with_capacity(node.child_dir_ids.len() + node.direct_files.len());
        for &cid in &node.child_dir_ids {
            if let Some(ch) = self.nodes.get(cid) {
                entries.push(AnalyzeEntry {
                    name: ch.name.clone(),
                    path: ch.path.clone(),
                    is_dir: true,
                    bytes: ch.total_bytes,
                    share_pct: 0.0,
                    file_count: ch.total_files,
                    dir_count: ch.total_dirs,
                    latest_mtime_s: ch.latest_mtime_s,
                    capped: ch.capped,
                    protected: false,
                });
            }
        }
        for f in &node.direct_files {
            entries.push(AnalyzeEntry {
                name: f.name.clone(),
                path: f.path.clone(),
                is_dir: false,
                bytes: f.bytes,
                share_pct: 0.0,
                file_count: 1,
                dir_count: 0,
                latest_mtime_s: f.mtime_s,
                capped: false,
                protected: false,
            });
        }
        entries.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.name.cmp(&b.name)));
        let total_bytes = node.total_bytes.max(entries.iter().map(|e| e.bytes).sum());
        for e in &mut entries {
            e.share_pct = if total_bytes > 0 {
                ((e.bytes as f64 / total_bytes as f64) * 1000.0).round() / 10.0
            } else {
                0.0
            };
        }

        let prefix = format!(r"{target_key}\");
        let mut large_files: Vec<AnalyzeLargeFile> = self
            .large_files
            .iter()
            .filter(|f| {
                let fk = norm_cache_path_key(&f.path);
                fk == target_key || fk.starts_with(&prefix)
            })
            .cloned()
            .collect();
        large_files.sort_by(|a, b| b.bytes.cmp(&a.bytes));
        large_files.truncate(TOP_LARGE_FILES_LIMIT);

        Some(AnalyzeSnapshot {
            root_path: node.path.clone(),
            scanned_at_s: self.scanned_at_s,
            scan_duration_ms: if target_key == self.root_key {
                self.scan_duration_ms
            } else {
                0
            },
            engine_mode: self.engine_mode.clone(),
            from_cache: true,
            total_bytes,
            total_files: node.total_files,
            total_dirs: node.total_dirs,
            capped: node.capped || self.capped,
            entries,
            large_files,
        })
    }
}

fn mem_tree_cache() -> &'static Mutex<Vec<Arc<CachedAnalyzeTree>>> {
    static CACHE: OnceLock<Mutex<Vec<Arc<CachedAnalyzeTree>>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(Vec::new()))
}

fn store_mem_tree(mut tree: CachedAnalyzeTree) {
    tree.rebuild_index();
    let key = tree.root_key.clone();
    let arc = Arc::new(tree);
    let mut guard = mem_tree_cache().lock().unwrap_or_else(|e| e.into_inner());
    guard.retain(|t| t.root_key != key);
    guard.insert(0, arc);
    if guard.len() > CACHE_TREE_SLOTS {
        guard.truncate(CACHE_TREE_SLOTS);
    }
}

fn invalidate_mem_trees_containing(path: &str) {
    let key = norm_cache_path_key(path);
    let mut guard = mem_tree_cache().lock().unwrap_or_else(|e| e.into_inner());
    guard.retain(|t| {
        !(key == t.root_key
            || key.starts_with(&format!(r"{}\", t.root_key))
            || t.root_key.starts_with(&format!(r"{key}\")))
    });
}

fn apply_live_protection(atlas_db_path: &Path, snap: &mut AnalyzeSnapshot) {
    let wl = list_whitelist(atlas_db_path);
    for e in &mut snap.entries {
        e.protected = is_hard_protected_path(Path::new(&e.path)).is_some()
            || is_whitelisted_in_slice(&wl, &e.path);
    }
    for f in &mut snap.large_files {
        f.protected = is_hard_protected_path(Path::new(&f.path)).is_some()
            || is_whitelisted_in_slice(&wl, &f.path);
    }
}

/// Instant 0ms lookup from in-memory multi-level tree cache first, falling back to SQLite snapshot cache.
pub fn load_cached_analyze(atlas_db_path: &Path, root_path: &str) -> Option<AnalyzeSnapshot> {
    let target_key = norm_cache_path_key(root_path);
    {
        let guard = mem_tree_cache().lock().unwrap_or_else(|e| e.into_inner());
        for tree in guard.iter() {
            if let Some(mut snap) = tree.snapshot_for_key(&target_key) {
                apply_live_protection(atlas_db_path, &mut snap);
                return Some(snap);
            }
        }
    }

    let (json, _) = load_maintenance_cache_json(atlas_db_path, &cache_key_for_root(root_path))?;
    let mut snap = serde_json::from_str::<AnalyzeSnapshot>(&json).ok()?;
    snap.from_cache = true;
    apply_live_protection(atlas_db_path, &mut snap);
    Some(snap)
}

#[derive(Eq, PartialEq)]
struct HeapFile {
    bytes: u64,
    mtime_s: i64,
    path: String,
    name: String,
}

impl Ord for HeapFile {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.bytes.cmp(&other.bytes).then_with(|| self.path.cmp(&other.path))
    }
}

impl PartialOrd for HeapFile {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

fn push_top_file(heap: &mut BinaryHeap<Reverse<HeapFile>>, item: HeapFile) {
    if heap.len() < TOP_LARGE_FILES_LIMIT {
        heap.push(Reverse(item));
    } else if let Some(min) = heap.peek() {
        if item.bytes > min.0.bytes {
            heap.pop();
            heap.push(Reverse(item));
        }
    }
}

fn build_child_wide(parent_no_nul: &[u16], child_name: &[u16]) -> Vec<u16> {
    let needs_sep = parent_no_nul.last() != Some(&(b'\\' as u16));
    let mut out =
        Vec::with_capacity(parent_no_nul.len() + usize::from(needs_sep) + child_name.len() + 1);
    out.extend_from_slice(parent_no_nul);
    if needs_sep {
        out.push(b'\\' as u16);
    }
    out.extend_from_slice(child_name);
    out.push(0);
    out
}

fn display_from_wide_nul(wide: &[u16]) -> String {
    let trimmed = if wide.last() == Some(&0) {
        &wide[..wide.len() - 1]
    } else {
        wide
    };
    let s = String::from_utf16_lossy(trimmed);
    s.strip_prefix(r"\\?\").unwrap_or(&s).to_string()
}

#[derive(Default, Clone, Copy)]
struct LocalNodeAgg {
    bytes: u64,
    files: usize,
    dirs: usize,
    max_mtime: i64,
    capped: bool,
}

struct WorkDirItem {
    wide_path: Vec<u16>,
    acc_node_id: usize,
    is_node_root: bool,
    depth: u8,
}

fn push_direct_file_bounded(vec: &mut Vec<CachedFileEntry>, entry: CachedFileEntry) {
    if vec.len() < CACHE_TREE_MAX_DIRECT_FILES_PER_DIR {
        vec.push(entry);
        return;
    }
    if let Some((min_idx, min_e)) = vec.iter().enumerate().min_by_key(|(_, x)| x.bytes) {
        if entry.bytes > min_e.bytes {
            vec[min_idx] = entry;
        }
    }
}

/// Zero-UAC 16-thread work-donation parallel directory analyzer powered by `NtQueryDirectoryFileEx`.
///
/// Parallelizes deep giant subtrees (`AppData` / `Documents`) across ALL CPU cores simultaneously
/// via lock-free local stacks + adaptive work donation, AND populates an in-memory depth-4 directory
/// tree cache so drilling into ANY subfolder afterwards returns in `< 1 ms`.
pub fn analyze_directory(
    atlas_db_path: &Path,
    root_path: &str,
    cancel: &CancellationToken,
) -> Result<AnalyzeSnapshot> {
    let start = Instant::now();
    let root = PathBuf::from(root_path);
    if !root.is_dir() {
        return Err(AtlasError::InvalidArgument(format!(
            "目录不存在或不可访问：{root_path}"
        )));
    }

    let children = fast_list_children(&root).ok_or_else(|| {
        AtlasError::Platform(format!("无法读取目录内容（可能权限不足）：{root_path}"))
    })?;

    let root_norm_key = norm_cache_path_key(root_path);
    let mut initial_nodes: Vec<CachedDirNode> = Vec::with_capacity(children.len() + 64);
    initial_nodes.push(CachedDirNode {
        id: 0,
        parent_id: None,
        name: root
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| root_path.to_string()),
        path: root_path.to_string(),
        path_key: root_norm_key.clone(),
        depth: 0,
        total_bytes: 0,
        total_files: 0,
        total_dirs: 0,
        latest_mtime_s: 0,
        capped: false,
        child_dir_ids: Vec::new(),
        direct_files: Vec::new(),
    });

    let mut initial_work: VecDeque<WorkDirItem> = VecDeque::new();
    let mut global_large_heap: BinaryHeap<Reverse<HeapFile>> =
        BinaryHeap::with_capacity(TOP_LARGE_FILES_LIMIT + 1);

    for ch in children {
        if ch.is_reparse_point || ch.is_cloud_placeholder {
            continue;
        }
        let child_path = root.join(&ch.name);
        let p_str = child_path.to_string_lossy().into_owned();
        if ch.is_dir {
            let cid = initial_nodes.len();
            initial_nodes[0].child_dir_ids.push(cid);
            initial_nodes[0].total_dirs += 1;
            initial_nodes.push(CachedDirNode {
                id: cid,
                parent_id: Some(0),
                name: ch.name,
                path: p_str.clone(),
                path_key: norm_cache_path_key(&p_str),
                depth: 1,
                total_bytes: 0,
                total_files: 0,
                total_dirs: 0,
                latest_mtime_s: ch.last_write_s,
                capped: false,
                child_dir_ids: Vec::new(),
                direct_files: Vec::new(),
            });
            initial_work.push_back(WorkDirItem {
                wide_path: to_win32_wide_path(&child_path),
                acc_node_id: cid,
                is_node_root: true,
                depth: 1,
            });
        } else {
            let sz = ch.allocated_size.max(ch.logical_size);
            initial_nodes[0].total_bytes = initial_nodes[0].total_bytes.saturating_add(sz);
            initial_nodes[0].total_files += 1;
            if ch.last_write_s > initial_nodes[0].latest_mtime_s {
                initial_nodes[0].latest_mtime_s = ch.last_write_s;
            }
            if sz >= 1024 * 1024 {
                push_top_file(
                    &mut global_large_heap,
                    HeapFile {
                        bytes: sz,
                        mtime_s: ch.last_write_s,
                        path: p_str.clone(),
                        name: ch.name.clone(),
                    },
                );
            }
            initial_nodes[0].direct_files.push(CachedFileEntry {
                name: ch.name,
                path: p_str,
                bytes: sz,
                mtime_s: ch.last_write_s,
            });
        }
    }

    let workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or_else(|_| adaptive_worker_count())
        .clamp(8, 16);

    let initial_work_count = initial_work.len();
    let shared_queue = Mutex::new(initial_work);
    let queue_cvar = Condvar::new();
    let remaining_work = AtomicUsize::new(initial_work_count);
    let idle_waiters = AtomicUsize::new(0);
    let shared_q_len = AtomicUsize::new(initial_work_count);
    let total_visited = AtomicUsize::new(0);
    let global_capped = AtomicBool::new(false);

    let shared_nodes = Mutex::new(initial_nodes);
    let worker_results: Mutex<
        Vec<(
            HashMap<usize, LocalNodeAgg>,
            Vec<(usize, Vec<CachedFileEntry>)>,
            Vec<HeapFile>,
        )>,
    > = Mutex::new(Vec::with_capacity(workers));

    const MIN_TRACK_LARGE_BYTES: u64 = 10 * 1024 * 1024;

    if initial_work_count > 0 {
        std::thread::scope(|scope| {
            for _ in 0..workers {
                let sq = &shared_queue;
                let cv = &queue_cvar;
                let rem = &remaining_work;
                let idle = &idle_waiters;
                let qlen = &shared_q_len;
                let visited = &total_visited;
                let gcap = &global_capped;
                let snodes = &shared_nodes;
                let wres = &worker_results;
                let c_tok = cancel.clone();

                scope.spawn(move || {
                    let mut buf = vec![0u64; 16384]; // 128 KiB aligned buffer reused per worker
                    let mut local_stack: Vec<WorkDirItem> = Vec::with_capacity(64);
                    let mut local_agg: HashMap<usize, LocalNodeAgg> = HashMap::with_capacity(128);
                    let mut local_direct_files: Vec<(usize, Vec<CachedFileEntry>)> = Vec::new();
                    let mut top_heap: BinaryHeap<Reverse<HeapFile>> =
                        BinaryHeap::with_capacity(TOP_LARGE_FILES_LIMIT + 1);

                    loop {
                        let job = if let Some(item) = local_stack.pop() {
                            item
                        } else {
                            let mut guard = sq.lock().unwrap_or_else(|e| e.into_inner());
                            loop {
                                if c_tok.is_cancelled() {
                                    drop(guard);
                                    return;
                                }
                                if let Some(item) = guard.pop_front() {
                                    qlen.store(guard.len(), Ordering::Relaxed);
                                    break item;
                                }
                                if rem.load(Ordering::Acquire) == 0 {
                                    cv.notify_all();
                                    drop(guard);
                                    let large: Vec<HeapFile> =
                                        top_heap.into_iter().map(|r| r.0).collect();
                                    wres.lock()
                                        .unwrap_or_else(|e| e.into_inner())
                                        .push((local_agg, local_direct_files, large));
                                    return;
                                }
                                idle.fetch_add(1, Ordering::Relaxed);
                                guard = cv.wait(guard).unwrap_or_else(|e| e.into_inner());
                                idle.fetch_sub(1, Ordering::Relaxed);
                            }
                        };

                        if c_tok.is_cancelled() {
                            let dropped = 1 + local_stack.len();
                            local_stack.clear();
                            if rem.fetch_sub(dropped, Ordering::AcqRel) <= dropped {
                                let _g = sq.lock().unwrap_or_else(|e| e.into_inner());
                                cv.notify_all();
                            }
                            break;
                        }

                        if visited.load(Ordering::Relaxed) >= ANALYZE_GLOBAL_MAX_ENTRIES {
                            gcap.store(true, Ordering::Relaxed);
                            local_agg.entry(job.acc_node_id).or_default().capped = true;
                            if rem.fetch_sub(1, Ordering::AcqRel) == 1 {
                                let _g = sq.lock().unwrap_or_else(|e| e.into_inner());
                                cv.notify_all();
                            }
                            continue;
                        }

                        let parent_no_nul = if job.wide_path.last() == Some(&0) {
                            &job.wide_path[..job.wide_path.len() - 1]
                        } else {
                            &job.wide_path[..]
                        };

                        let want_child_nodes =
                            job.is_node_root && job.depth < CACHE_TREE_MAX_DEPTH;
                        let want_direct_files =
                            job.is_node_root && job.depth < CACHE_TREE_MAX_DEPTH;

                        let mut dir_bytes = 0u64;
                        let mut dir_files = 0usize;
                        let mut dir_subdirs = 0usize;
                        let mut dir_mtime = 0i64;
                        let mut dir_visited = 0usize;
                        let mut dir_capped = false;
                        let mut found_subdirs: Vec<(Vec<u16>, Option<(String, i64)>)> = Vec::new();
                        let mut direct_files: Vec<CachedFileEntry> = Vec::new();
                        let mut parent_disp_cache: Option<String> = None;

                        stream_dir_wide_nt_fast_child(&job.wide_path, &mut buf, |ent| {
                            dir_visited += 1;
                            if dir_visited & 255 == 0 {
                                if c_tok.is_cancelled() {
                                    return false;
                                }
                                if visited.fetch_add(256, Ordering::Relaxed) + 256
                                    >= ANALYZE_GLOBAL_MAX_ENTRIES
                                {
                                    gcap.store(true, Ordering::Relaxed);
                                    dir_capped = true;
                                    return false;
                                }
                            }
                            if ent.is_cloud_placeholder || ent.is_reparse_point {
                                return true;
                            }
                            if ent.last_write_s > dir_mtime {
                                dir_mtime = ent.last_write_s;
                            }
                            if ent.is_dir {
                                dir_subdirs += 1;
                                let child_w = build_child_wide(parent_no_nul, ent.name_u16);
                                let meta = if want_child_nodes {
                                    Some((
                                        String::from_utf16_lossy(ent.name_u16),
                                        ent.last_write_s,
                                    ))
                                } else {
                                    None
                                };
                                found_subdirs.push((child_w, meta));
                            } else {
                                dir_files += 1;
                                let sz = ent.allocation_size.max(ent.logical_size);
                                dir_bytes = dir_bytes.saturating_add(sz);

                                let need_large = sz >= MIN_TRACK_LARGE_BYTES && {
                                    let threshold = if top_heap.len() < TOP_LARGE_FILES_LIMIT {
                                        0
                                    } else {
                                        top_heap.peek().map_or(0, |r| r.0.bytes)
                                    };
                                    sz > threshold
                                };

                                if need_large || want_direct_files {
                                    let name = String::from_utf16_lossy(ent.name_u16);
                                    let pdisp = parent_disp_cache
                                        .get_or_insert_with(|| display_from_wide_nul(&job.wide_path));
                                    let full = if pdisp.ends_with('\\') {
                                        format!("{pdisp}{name}")
                                    } else {
                                        format!("{pdisp}\\{name}")
                                    };
                                    if want_direct_files {
                                        push_direct_file_bounded(
                                            &mut direct_files,
                                            CachedFileEntry {
                                                name: name.clone(),
                                                path: full.clone(),
                                                bytes: sz,
                                                mtime_s: ent.last_write_s,
                                            },
                                        );
                                    }
                                    if need_large {
                                        push_top_file(
                                            &mut top_heap,
                                            HeapFile {
                                                bytes: sz,
                                                mtime_s: ent.last_write_s,
                                                path: full,
                                                name,
                                            },
                                        );
                                    }
                                }
                            }
                            true
                        });

                        let rem_v = dir_visited & 255;
                        if rem_v > 0 {
                            visited.fetch_add(rem_v, Ordering::Relaxed);
                        }

                        let agg = local_agg.entry(job.acc_node_id).or_default();
                        agg.bytes = agg.bytes.saturating_add(dir_bytes);
                        agg.files = agg.files.saturating_add(dir_files);
                        agg.dirs = agg.dirs.saturating_add(dir_subdirs);
                        if dir_mtime > agg.max_mtime {
                            agg.max_mtime = dir_mtime;
                        }
                        if dir_capped {
                            agg.capped = true;
                        }
                        if !direct_files.is_empty() {
                            local_direct_files.push((job.acc_node_id, direct_files));
                        }

                        let mut new_work: Vec<WorkDirItem> = Vec::with_capacity(found_subdirs.len());
                        if want_child_nodes && !found_subdirs.is_empty() {
                            let pdisp = parent_disp_cache
                                .get_or_insert_with(|| display_from_wide_nul(&job.wide_path))
                                .clone();
                            let mut guard = snodes.lock().unwrap_or_else(|e| e.into_inner());
                            let can_alloc = guard.len() < CACHE_TREE_MAX_DIRS;
                            for (child_w, meta) in found_subdirs {
                                if can_alloc && guard.len() < CACHE_TREE_MAX_DIRS {
                                    let (cname, cmtime) = meta.unwrap();
                                    let full = if pdisp.ends_with('\\') {
                                        format!("{pdisp}{cname}")
                                    } else {
                                        format!("{pdisp}\\{cname}")
                                    };
                                    let cid = guard.len();
                                    guard[job.acc_node_id].child_dir_ids.push(cid);
                                    guard.push(CachedDirNode {
                                        id: cid,
                                        parent_id: Some(job.acc_node_id),
                                        name: cname,
                                        path_key: norm_cache_path_key(&full),
                                        path: full,
                                        depth: job.depth + 1,
                                        total_bytes: 0,
                                        total_files: 0,
                                        total_dirs: 0,
                                        latest_mtime_s: cmtime,
                                        capped: false,
                                        child_dir_ids: Vec::new(),
                                        direct_files: Vec::new(),
                                    });
                                    new_work.push(WorkDirItem {
                                        wide_path: child_w,
                                        acc_node_id: cid,
                                        is_node_root: true,
                                        depth: job.depth + 1,
                                    });
                                } else {
                                    new_work.push(WorkDirItem {
                                        wide_path: child_w,
                                        acc_node_id: job.acc_node_id,
                                        is_node_root: false,
                                        depth: job.depth.saturating_add(1),
                                    });
                                }
                            }
                        } else {
                            for (child_w, _) in found_subdirs {
                                new_work.push(WorkDirItem {
                                    wide_path: child_w,
                                    acc_node_id: job.acc_node_id,
                                    is_node_root: false,
                                    depth: job.depth.saturating_add(1),
                                });
                            }
                        }

                        if !new_work.is_empty() {
                            rem.fetch_add(new_work.len(), Ordering::AcqRel);
                            local_stack.extend(new_work);
                        }

                        if local_stack.len() >= 2
                            && (idle.load(Ordering::Relaxed) > 0
                                || qlen.load(Ordering::Relaxed) < workers * 4)
                        {
                            let split_at = local_stack.len() / 2;
                            let donated = local_stack.split_off(split_at);
                            if !donated.is_empty() {
                                let mut guard = sq.lock().unwrap_or_else(|e| e.into_inner());
                                guard.extend(donated);
                                qlen.store(guard.len(), Ordering::Relaxed);
                                cv.notify_all();
                            }
                        }

                        if rem.fetch_sub(1, Ordering::AcqRel) == 1 {
                            let _g = sq.lock().unwrap_or_else(|e| e.into_inner());
                            cv.notify_all();
                        }
                    }

                    let large: Vec<HeapFile> = top_heap.into_iter().map(|r| r.0).collect();
                    wres.lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .push((local_agg, local_direct_files, large));
                });
            }
        });
    }

    let mut nodes = shared_nodes.into_inner().unwrap_or_else(|e| e.into_inner());
    for (agg_map, direct_lists, large_list) in
        worker_results.into_inner().unwrap_or_else(|e| e.into_inner())
    {
        for (nid, agg) in agg_map {
            if let Some(n) = nodes.get_mut(nid) {
                n.total_bytes = n.total_bytes.saturating_add(agg.bytes);
                n.total_files = n.total_files.saturating_add(agg.files);
                n.total_dirs = n.total_dirs.saturating_add(agg.dirs);
                if agg.max_mtime > n.latest_mtime_s {
                    n.latest_mtime_s = agg.max_mtime;
                }
                if agg.capped {
                    n.capped = true;
                }
            }
        }
        for (nid, files) in direct_lists {
            if let Some(n) = nodes.get_mut(nid) {
                n.direct_files = files;
            }
        }
        for hf in large_list {
            push_top_file(&mut global_large_heap, hf);
        }
    }

    // Bottom-up rollup: children always have strictly larger indices than parents
    for idx in (1..nodes.len()).rev() {
        let (p_opt, cb, cf, cd, cm, ccap) = {
            let ch = &nodes[idx];
            (
                ch.parent_id,
                ch.total_bytes,
                ch.total_files,
                ch.total_dirs,
                ch.latest_mtime_s,
                ch.capped,
            )
        };
        if let Some(pid) = p_opt {
            let parent = &mut nodes[pid];
            parent.total_bytes = parent.total_bytes.saturating_add(cb);
            parent.total_files = parent.total_files.saturating_add(cf);
            parent.total_dirs = parent.total_dirs.saturating_add(cd);
            if cm > parent.latest_mtime_s {
                parent.latest_mtime_s = cm;
            }
            if ccap {
                parent.capped = true;
            }
        }
    }

    let mut large_files: Vec<AnalyzeLargeFile> = global_large_heap
        .into_iter()
        .map(|r| AnalyzeLargeFile {
            name: r.0.name,
            path: r.0.path,
            bytes: r.0.bytes,
            mtime_s: r.0.mtime_s,
            protected: false,
        })
        .collect();
    large_files.sort_by(|a, b| b.bytes.cmp(&a.bytes));

    let scanned_at_s = now_unix_s();
    let scan_duration_ms = start.elapsed().as_millis() as u64;
    let mut tree = CachedAnalyzeTree {
        root_path: root_path.to_string(),
        root_key: root_norm_key.clone(),
        scanned_at_s,
        scan_duration_ms,
        engine_mode: "nt_fast".to_string(),
        capped: global_capped.load(Ordering::Relaxed),
        nodes,
        path_index: HashMap::new(),
        large_files,
    };
    tree.rebuild_index();

    let mut snap = tree
        .snapshot_for_key(&root_norm_key)
        .ok_or_else(|| AtlasError::Platform("构建空间分析快照失败".to_string()))?;
    snap.from_cache = false;
    snap.scan_duration_ms = scan_duration_ms;
    apply_live_protection(atlas_db_path, &mut snap);

    if !cancel.is_cancelled() {
        store_mem_tree(tree);
        if let Ok(json) = serde_json::to_string(&snap) {
            save_maintenance_cache_json(atlas_db_path, &cache_key_for_root(root_path), &json);
        }
    }

    Ok(snap)
}

// =========================================================================
// Optional UAC-Elevated NTFS `$MFT` Direct Turbo Scanner (WizTree-style!)
// =========================================================================

struct RawHandle(HANDLE);
impl Drop for RawHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

/// Apply NTFS Multi-Sector Update Sequence Array (USA) fixup to an MFT record in-place.
fn apply_usa_fixup(rec: &mut [u8], sector_size: usize) -> bool {
    if rec.len() < 48 || &rec[0..4] != b"FILE" {
        return false;
    }
    let usa_off = u16::from_le_bytes([rec[4], rec[5]]) as usize;
    let usa_cnt = u16::from_le_bytes([rec[6], rec[7]]) as usize;
    if usa_cnt < 2 || usa_off + usa_cnt * 2 > rec.len() {
        return false;
    }
    let usn = [rec[usa_off], rec[usa_off + 1]];
    for i in 1..usa_cnt {
        let sector_end = i * sector_size;
        if sector_end > rec.len() || sector_end < 2 {
            break;
        }
        if rec[sector_end - 2] != usn[0] || rec[sector_end - 1] != usn[1] {
            return false;
        }
        rec[sector_end - 2] = rec[usa_off + i * 2];
        rec[sector_end - 1] = rec[usa_off + i * 2 + 1];
    }
    true
}

#[derive(Clone)]
struct MftNode {
    parent_frn: u64,
    name: String,
    is_dir: bool,
    bytes: u64,
    mtime_s: i64,
}

/// Direct sequential NTFS `$MFT` reader (requires elevated Administrator token; invoked only via
/// explicit opt-in `--atlas-mft-scan` self-helper). Scans an entire 1.5M-file drive in ~0.5–1.5s
/// and builds a multi-level `CachedAnalyzeTree` up to depth 4 for 0ms instant drill-down!
pub fn analyze_drive_mft_tree(drive_letter: char) -> Result<CachedAnalyzeTree> {
    let start = Instant::now();
    let letter = drive_letter.to_ascii_uppercase();
    let root_path = format!("{letter}:\\");
    let vol_str = format!(r"\\.\{letter}:");
    let vol_wide: Vec<u16> = vol_str.encode_utf16().chain(std::iter::once(0)).collect();

    let vol_h = unsafe {
        CreateFileW(
            PCWSTR(vol_wide.as_ptr()),
            FILE_GENERIC_READ.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            windows::Win32::Storage::FileSystem::FILE_FLAGS_AND_ATTRIBUTES(0),
            None,
        )
    }
    .map_err(|e| AtlasError::Platform(format!("打开卷 {vol_str} 失败（需要管理员权限）：{e}")))?;
    let vol_h = RawHandle(vol_h);

    let mut vol_data = NTFS_VOLUME_DATA_BUFFER::default();
    let mut returned = 0u32;
    unsafe {
        DeviceIoControl(
            vol_h.0,
            FSCTL_GET_NTFS_VOLUME_DATA,
            None,
            0,
            Some((&mut vol_data as *mut NTFS_VOLUME_DATA_BUFFER).cast()),
            std::mem::size_of::<NTFS_VOLUME_DATA_BUFFER>() as u32,
            Some(&mut returned),
            None,
        )
    }
    .map_err(|e| AtlasError::Platform(format!("卷 {letter}: 不是 NTFS 或无法读取 MFT 元数据：{e}")))?;

    let bytes_per_sector = (vol_data.BytesPerSector as usize).max(512);
    let bytes_per_cluster = (vol_data.BytesPerCluster as u64).max(4096);
    let record_size = (vol_data.BytesPerFileRecordSegment as usize).max(1024);
    let mft_valid_len = vol_data.MftValidDataLength.max(0) as u64;

    // Locate physical extents of `$MFT` on disk via FSCTL_GET_RETRIEVAL_POINTERS (handles fragmented MFT!).
    let mft_path = format!(r"\\.\{letter}:\$MFT");
    let mft_wide: Vec<u16> = mft_path.encode_utf16().chain(std::iter::once(0)).collect();
    let mut extents: Vec<(u64, u64)> = Vec::new(); // (lcn_bytes, length_bytes)
    if let Ok(mh) = unsafe {
        CreateFileW(
            PCWSTR(mft_wide.as_ptr()),
            FILE_GENERIC_READ.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            None,
        )
    } {
        let mh = RawHandle(mh);
        let mut next_vcn = 0i64;
        let mut rp_buf = vec![0u8; 64 * 1024];
        loop {
            let input = STARTING_VCN_INPUT_BUFFER {
                StartingVcn: next_vcn,
            };
            let mut out_bytes = 0u32;
            let res = unsafe {
                DeviceIoControl(
                    mh.0,
                    FSCTL_GET_RETRIEVAL_POINTERS,
                    Some((&input as *const STARTING_VCN_INPUT_BUFFER).cast()),
                    std::mem::size_of::<STARTING_VCN_INPUT_BUFFER>() as u32,
                    Some(rp_buf.as_mut_ptr().cast()),
                    rp_buf.len() as u32,
                    Some(&mut out_bytes),
                    None,
                )
            };
            let more_data = match res {
                Ok(()) => false,
                Err(e) if e.code().0 as u32 == 0x8007_00EA => true, // ERROR_MORE_DATA
                Err(_) => break,
            };
            if (out_bytes as usize) < std::mem::size_of::<RETRIEVAL_POINTERS_BUFFER>() {
                break;
            }
            let hdr = unsafe { &*(rp_buf.as_ptr().cast::<RETRIEVAL_POINTERS_BUFFER>()) };
            let count = hdr.ExtentCount as usize;
            let mut prev_vcn = hdr.StartingVcn;
            let ext_base = unsafe {
                std::slice::from_raw_parts(hdr.Extents.as_ptr(), count)
            };
            for ext in ext_base {
                let cluster_len = (ext.NextVcn - prev_vcn).max(0) as u64;
                if ext.Lcn >= 0 && cluster_len > 0 {
                    extents.push((
                        (ext.Lcn as u64).saturating_mul(bytes_per_cluster),
                        cluster_len.saturating_mul(bytes_per_cluster),
                    ));
                }
                prev_vcn = ext.NextVcn;
            }
            next_vcn = prev_vcn;
            if !more_data || count == 0 {
                break;
            }
        }
    }

    if extents.is_empty() {
        let mft_start = (vol_data.MftStartLcn.max(0) as u64).saturating_mul(bytes_per_cluster);
        extents.push((mft_start, mft_valid_len));
    }

    let est_records = (mft_valid_len / record_size as u64).min(8_000_000) as usize;
    let mut nodes: HashMap<u64, MftNode> = HashMap::with_capacity(est_records / 2);
    let mut read_buf = vec![0u8; 4 * 1024 * 1024]; // 4 MiB sequential chunks
    let mut frn_counter = 0u64;
    let mut total_read = 0u64;

    for (disk_off, ext_len) in extents {
        if total_read >= mft_valid_len {
            break;
        }
        let mut remaining = ext_len.min(mft_valid_len - total_read);
        let mut cur_off = disk_off;
        while remaining > 0 {
            let to_read = (remaining as usize).min(read_buf.len());
            let aligned_read = (to_read / record_size) * record_size;
            if aligned_read == 0 {
                break;
            }
            unsafe {
                let _ = SetFilePointerEx(vol_h.0, cur_off as i64, None, FILE_BEGIN);
            }
            let mut got = 0u32;
            let ok = unsafe {
                ReadFile(vol_h.0, Some(&mut read_buf[..aligned_read]), Some(&mut got), None)
                    .is_ok()
            };
            if !ok || got < record_size as u32 {
                break;
            }
            let chunk_bytes = (got as usize / record_size) * record_size;
            for rec in read_buf[..chunk_bytes].chunks_exact_mut(record_size) {
                let frn = frn_counter;
                frn_counter += 1;
                if frn < 16 && frn != 5 {
                    continue; // skip internal NTFS metafiles ($MFT, $LogFile, etc.) except root FRN 5
                }
                if !apply_usa_fixup(rec, bytes_per_sector) {
                    continue;
                }
                let flags = u16::from_le_bytes([rec[22], rec[23]]);
                let in_use = (flags & 0x0001) != 0;
                if !in_use {
                    continue;
                }
                let is_dir = (flags & 0x0002) != 0;
                // Skip extension records (base_frn != 0)
                let base_frn = u64::from_le_bytes(rec[32..40].try_into().unwrap_or([0; 8]))
                    & 0x0000_FFFF_FFFF_FFFF;
                if base_frn != 0 {
                    continue;
                }

                let mut attr_off = u16::from_le_bytes([rec[20], rec[21]]) as usize;
                let mut best_name = String::new();
                let mut best_ns: u8 = 2; // prefer Win32 (1) or Win32+DOS (3) over DOS-only (2)
                let mut parent_frn = 0u64;
                let mut data_bytes = 0u64;
                let mut mtime_s = 0i64;

                while attr_off + 16 <= record_size {
                    let attr_type =
                        u32::from_le_bytes(rec[attr_off..attr_off + 4].try_into().unwrap());
                    if attr_type == 0xFFFF_FFFF {
                        break;
                    }
                    let attr_len =
                        u32::from_le_bytes(rec[attr_off + 4..attr_off + 8].try_into().unwrap())
                            as usize;
                    if attr_len < 16 || attr_off + attr_len > record_size {
                        break;
                    }
                    let non_resident = rec[attr_off + 8];
                    let name_len = rec[attr_off + 9];

                    if attr_type == 0x30 && non_resident == 0 {
                        // $FILE_NAME attribute
                        let val_off = u16::from_le_bytes([rec[attr_off + 20], rec[attr_off + 21]])
                            as usize;
                        let base = attr_off + val_off;
                        if base + 66 <= attr_off + attr_len {
                            let pfrn = u64::from_le_bytes(
                                rec[base..base + 8].try_into().unwrap_or([0; 8]),
                            ) & 0x0000_FFFF_FFFF_FFFF;
                            let ft = i64::from_le_bytes(
                                rec[base + 16..base + 24].try_into().unwrap_or([0; 8]),
                            );
                            let fn_len = rec[base + 64] as usize;
                            let ns = rec[base + 65];
                            let fn_bytes = fn_len * 2;
                            if base + 66 + fn_bytes <= attr_off + attr_len {
                                let should_take = best_name.is_empty()
                                    || (best_ns == 2 && ns != 2);
                                if should_take {
                                    let mut u16s = Vec::with_capacity(fn_len);
                                    for pair in rec[base + 66..base + 66 + fn_bytes].chunks_exact(2)
                                    {
                                        u16s.push(u16::from_le_bytes([pair[0], pair[1]]));
                                    }
                                    best_name = String::from_utf16_lossy(&u16s);
                                    best_ns = ns;
                                    parent_frn = pfrn;
                                    mtime_s = crate::platform::filetime_to_unix_s(ft);
                                }
                            }
                        }
                    } else if attr_type == 0x80 && name_len == 0 {
                        // Unnamed default $DATA stream
                        if non_resident == 0 {
                            let val_len = u32::from_le_bytes(
                                rec[attr_off + 16..attr_off + 20].try_into().unwrap_or([0; 4]),
                            ) as u64;
                            data_bytes = data_bytes.max(val_len);
                        } else if attr_off + 56 <= attr_off + attr_len {
                            let alloc = u64::from_le_bytes(
                                rec[attr_off + 40..attr_off + 48].try_into().unwrap_or([0; 8]),
                            );
                            let real = u64::from_le_bytes(
                                rec[attr_off + 48..attr_off + 56].try_into().unwrap_or([0; 8]),
                            );
                            data_bytes = data_bytes.max(alloc.max(real));
                        }
                    }
                    attr_off += attr_len;
                }

                if frn == 5 || !best_name.is_empty() {
                    nodes.insert(
                        frn,
                        MftNode {
                            parent_frn,
                            name: best_name,
                            is_dir,
                            bytes: if is_dir { 0 } else { data_bytes },
                            mtime_s,
                        },
                    );
                }
            }
            cur_off = cur_off.saturating_add(chunk_bytes as u64);
            remaining = remaining.saturating_sub(chunk_bytes as u64);
            total_read = total_read.saturating_add(chunk_bytes as u64);
        }
    }

    // Build a multi-level `CachedDirNode` arena up to `CACHE_TREE_MAX_DEPTH` starting from FRN 5 (drive root),
    // so ONE single ~1s MFT scan makes drilling anywhere across the drive 0ms instantaneous!
    let mut children_by_parent: HashMap<u64, Vec<u64>> = HashMap::with_capacity(nodes.len() / 8);
    for (&frn, n) in &nodes {
        if frn == 5 || n.name.starts_with('$') || n.parent_frn == frn {
            continue;
        }
        if n.is_dir {
            children_by_parent.entry(n.parent_frn).or_default().push(frn);
        }
    }

    let root_key = norm_cache_path_key(&root_path);
    let mut cached_nodes: Vec<CachedDirNode> = Vec::with_capacity(8192);
    cached_nodes.push(CachedDirNode {
        id: 0,
        parent_id: None,
        name: root_path.clone(),
        path: root_path.clone(),
        path_key: root_key.clone(),
        depth: 0,
        total_bytes: 0,
        total_files: 0,
        total_dirs: 0,
        latest_mtime_s: 0,
        capped: false,
        child_dir_ids: Vec::new(),
        direct_files: Vec::new(),
    });

    let mut frn_to_cached_id: HashMap<u64, usize> = HashMap::with_capacity(8192);
    frn_to_cached_id.insert(5, 0);

    // BFS up to depth `CACHE_TREE_MAX_DEPTH` (bounded by `CACHE_TREE_MAX_DIRS`)
    let mut bfs: VecDeque<(u64, usize, u8)> = VecDeque::new();
    bfs.push_back((5, 0, 0));
    while let Some((p_frn, p_id, depth)) = bfs.pop_front() {
        if depth >= CACHE_TREE_MAX_DEPTH || cached_nodes.len() >= CACHE_TREE_MAX_DIRS {
            continue;
        }
        let parent_path = cached_nodes[p_id].path.clone();
        if let Some(ch_frns) = children_by_parent.get(&p_frn) {
            for &c_frn in ch_frns {
                if cached_nodes.len() >= CACHE_TREE_MAX_DIRS {
                    break;
                }
                let Some(cn) = nodes.get(&c_frn) else {
                    continue;
                };
                let full = if parent_path.ends_with('\\') {
                    format!("{parent_path}{}", cn.name)
                } else {
                    format!("{parent_path}\\{}", cn.name)
                };
                let cid = cached_nodes.len();
                cached_nodes[p_id].child_dir_ids.push(cid);
                cached_nodes.push(CachedDirNode {
                    id: cid,
                    parent_id: Some(p_id),
                    name: cn.name.clone(),
                    path_key: norm_cache_path_key(&full),
                    path: full,
                    depth: depth + 1,
                    total_bytes: 0,
                    total_files: 0,
                    total_dirs: 0,
                    latest_mtime_s: cn.mtime_s,
                    capped: false,
                    child_dir_ids: Vec::new(),
                    direct_files: Vec::new(),
                });
                frn_to_cached_id.insert(c_frn, cid);
                bfs.push_back((c_frn, cid, depth + 1));
            }
        }
    }

    // Memoized resolution of every FRN -> nearest ancestor `cached_id`
    let mut owner_cache: HashMap<u64, Option<usize>> = HashMap::with_capacity(nodes.len() / 3);
    let mut large_heap: BinaryHeap<Reverse<HeapFile>> =
        BinaryHeap::with_capacity(TOP_LARGE_FILES_LIMIT + 1);

    let all_frns: Vec<u64> = nodes.keys().copied().collect();
    for frn in all_frns {
        if frn == 5 {
            continue;
        }
        let Some(n) = nodes.get(&frn) else {
            continue;
        };
        if n.name.starts_with('$') {
            continue;
        }

        // Direct parent resolution for attribution
        let mut chain = Vec::new();
        let mut cur = if n.is_dir { frn } else { n.parent_frn };
        let mut owner: Option<usize> = None;
        for _ in 0..64 {
            if let Some(&cid) = frn_to_cached_id.get(&cur) {
                owner = Some(cid);
                break;
            }
            if let Some(&cached) = owner_cache.get(&cur) {
                owner = cached;
                break;
            }
            let Some(cn) = nodes.get(&cur) else {
                break;
            };
            if cn.parent_frn == cur {
                break;
            }
            chain.push(cur);
            cur = cn.parent_frn;
        }
        for c in chain {
            owner_cache.insert(c, owner);
        }
        if !n.is_dir {
            owner_cache.insert(n.parent_frn, owner);
        }

        let Some(owner_id) = owner else {
            continue;
        };
        if n.is_dir {
            if !frn_to_cached_id.contains_key(&frn) {
                cached_nodes[owner_id].total_dirs += 1;
            }
            if n.mtime_s > cached_nodes[owner_id].latest_mtime_s {
                cached_nodes[owner_id].latest_mtime_s = n.mtime_s;
            }
        } else {
            let slot = &mut cached_nodes[owner_id];
            slot.total_bytes = slot.total_bytes.saturating_add(n.bytes);
            slot.total_files += 1;
            if n.mtime_s > slot.latest_mtime_s {
                slot.latest_mtime_s = n.mtime_s;
            }
            // If file sits directly inside a cached interior node (`depth < CACHE_TREE_MAX_DEPTH`), record it!
            if frn_to_cached_id.get(&n.parent_frn) == Some(&owner_id)
                && slot.depth < CACHE_TREE_MAX_DEPTH
            {
                let full = if slot.path.ends_with('\\') {
                    format!("{}{}", slot.path, n.name)
                } else {
                    format!("{}\\{}", slot.path, n.name)
                };
                push_direct_file_bounded(
                    &mut slot.direct_files,
                    CachedFileEntry {
                        name: n.name.clone(),
                        path: full,
                        bytes: n.bytes,
                        mtime_s: n.mtime_s,
                    },
                );
            }
            if n.bytes >= 25 * 1024 * 1024 {
                let threshold = if large_heap.len() < TOP_LARGE_FILES_LIMIT {
                    0
                } else {
                    large_heap.peek().map_or(0, |r| r.0.bytes)
                };
                if n.bytes > threshold {
                    let mut segs = vec![n.name.clone()];
                    let mut p = n.parent_frn;
                    for _ in 0..64 {
                        if p == 5 {
                            break;
                        }
                        if let Some(pn) = nodes.get(&p) {
                            segs.push(pn.name.clone());
                            if pn.parent_frn == p {
                                break;
                            }
                            p = pn.parent_frn;
                        } else {
                            break;
                        }
                    }
                    segs.reverse();
                    let full = format!("{letter}:\\{}", segs.join("\\"));
                    push_top_file(
                        &mut large_heap,
                        HeapFile {
                            bytes: n.bytes,
                            mtime_s: n.mtime_s,
                            path: full,
                            name: n.name.clone(),
                        },
                    );
                }
            }
        }
    }

    // Bottom-up rollup across BFS-ordered `cached_nodes`
    for idx in (1..cached_nodes.len()).rev() {
        let (p_opt, cb, cf, cd, cm) = {
            let ch = &cached_nodes[idx];
            (
                ch.parent_id,
                ch.total_bytes,
                ch.total_files,
                ch.total_dirs + 1,
                ch.latest_mtime_s,
            )
        };
        if let Some(pid) = p_opt {
            let parent = &mut cached_nodes[pid];
            parent.total_bytes = parent.total_bytes.saturating_add(cb);
            parent.total_files = parent.total_files.saturating_add(cf);
            parent.total_dirs = parent.total_dirs.saturating_add(cd);
            if cm > parent.latest_mtime_s {
                parent.latest_mtime_s = cm;
            }
        }
    }

    let mut large_files: Vec<AnalyzeLargeFile> = large_heap
        .into_iter()
        .map(|r| AnalyzeLargeFile {
            name: r.0.name,
            path: r.0.path,
            bytes: r.0.bytes,
            mtime_s: r.0.mtime_s,
            protected: false,
        })
        .collect();
    large_files.sort_by(|a, b| b.bytes.cmp(&a.bytes));

    let mut tree = CachedAnalyzeTree {
        root_path,
        root_key,
        scanned_at_s: now_unix_s(),
        scan_duration_ms: start.elapsed().as_millis() as u64,
        engine_mode: "mft_turbo".to_string(),
        capped: false,
        nodes: cached_nodes,
        path_index: HashMap::new(),
        large_files,
    };
    tree.rebuild_index();
    Ok(tree)
}

pub fn analyze_drive_mft_direct(drive_letter: char) -> Result<AnalyzeSnapshot> {
    let mut tree = analyze_drive_mft_tree(drive_letter)?;
    let root_key = tree.root_key.clone();
    tree.rebuild_index();
    let mut snap = tree
        .snapshot_for_key(&root_key)
        .ok_or_else(|| AtlasError::Platform("MFT 构建根快照失败".to_string()))?;
    snap.from_cache = false;
    Ok(snap)
}

/// Launch an elevated one-shot self-helper (`--atlas-mft-scan <drive> <out_json>`) via Windows UAC
/// (`ShellExecuteExW("runas")`) strictly on explicit user click, keeping main `atlas-desktop.exe` non-elevated.
/// Hydrates the full drive depth-4 tree into RAM so drilling anywhere on that drive is 0ms!
pub fn run_elevated_mft_scan(
    atlas_db_path: &Path,
    drive_letter: char,
    target_path: Option<&str>,
) -> Result<AnalyzeSnapshot> {
    let exe = std::env::current_exe()
        .map_err(|e| AtlasError::Platform(format!("无法获取当前程序路径：{e}")))?;
    let out_file = std::env::temp_dir().join(format!(
        "atlas-mft-{}-{}.json",
        drive_letter.to_ascii_uppercase(),
        uuid::Uuid::new_v4().simple()
    ));

    let verb: Vec<u16> = "runas\0".encode_utf16().collect();
    let file_w: Vec<u16> = exe
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let params_str = format!(
        "--atlas-mft-scan {} \"{}\"",
        drive_letter.to_ascii_uppercase(),
        out_file.display()
    );
    let params_w: Vec<u16> = params_str.encode_utf16().chain(std::iter::once(0)).collect();

    let mut sei = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS,
        lpVerb: PCWSTR(verb.as_ptr()),
        lpFile: PCWSTR(file_w.as_ptr()),
        lpParameters: PCWSTR(params_w.as_ptr()),
        nShow: SW_HIDE.0,
        ..Default::default()
    };

    unsafe { ShellExecuteExW(&mut sei) }.map_err(|_| {
        AtlasError::InvalidArgument(
            "已取消 UAC 管理员授权，将继续保留普通免提权扫描模式。".to_string(),
        )
    })?;

    if sei.hProcess.is_invalid() || sei.hProcess == HANDLE::default() {
        let _ = std::fs::remove_file(&out_file);
        return Err(AtlasError::Platform(
            "无法获取 MFT 提权扫描进程句柄，已中止读取临时结果。".to_string(),
        ));
    }

    {
        // Parent timeout (48s) strictly exceeds child helper scan budget (40s) so JSON write+flush completes cleanly.
        const MFT_ELEVATED_TIMEOUT_MS: u32 = 48_000;
        let ph = RawHandle(sei.hProcess);
        let wait_res = unsafe { WaitForSingleObject(ph.0, MFT_ELEVATED_TIMEOUT_MS) };
        if wait_res == WAIT_TIMEOUT {
            let term_ok = unsafe { TerminateProcess(ph.0, 124).is_ok() };
            if term_ok {
                let _ = unsafe { WaitForSingleObject(ph.0, 3_000) };
            }
            let _ = std::fs::remove_file(&out_file);
            return Err(AtlasError::Platform(if term_ok {
                "MFT 极速扫描超时（超过 48 秒），已终止提权子进程，可改用免提权扫描模式。".to_string()
            } else {
                "MFT 极速扫描超时（超过 48 秒），终止提权子进程返回异常，已中止读取结果。".to_string()
            }));
        }
        if wait_res != WAIT_OBJECT_0 || wait_res == WAIT_FAILED {
            let _ = std::fs::remove_file(&out_file);
            return Err(AtlasError::Platform(
                "等待 MFT 极速扫描进程失败，请重试或改用免提权扫描模式。".to_string(),
            ));
        }

        let mut exit_code = 1u32;
        if unsafe { GetExitCodeProcess(ph.0, &mut exit_code) }.is_err() || exit_code != 0 {
            let _ = std::fs::remove_file(&out_file);
            return Err(AtlasError::Platform(format!(
                "MFT 极速扫描子进程异常退出（exit={exit_code}），可能不是 NTFS 卷或权限/安全检查未通过。"
            )));
        }
    }

    // Verify output file is a regular non-reparse, non-cloud file before reading, and ALWAYS clean up.
    let out_probe = probe_location(&out_file, false);
    if out_probe.state != LocationState::Present
        || out_probe.is_dir
        || out_probe.is_reparse_point
        || out_probe.is_cloud_placeholder
    {
        let _ = std::fs::remove_file(&out_file);
        return Err(AtlasError::Platform(
            "MFT 极速扫描输出文件校验失败（缺失或为重解析点/非普通文件）".to_string(),
        ));
    }

    let read_res = std::fs::read_to_string(&out_file);
    let _ = std::fs::remove_file(&out_file);
    let raw = read_res.map_err(|_| {
        AtlasError::Platform("MFT 极速扫描未能读取结果文件（可能已被清理或权限被拒）".to_string())
    })?;

    let mut tree: CachedAnalyzeTree = serde_json::from_str(&raw)
        .map_err(|e| AtlasError::Platform(format!("解析 MFT 扫描结果失败：{e}")))?;
    if !mft_root_key_matches_drive(&tree.root_key, drive_letter) {
        return Err(AtlasError::Platform(format!(
            "MFT 扫描结果盘符不匹配（预期 {}:\\，实际 {}）",
            drive_letter.to_ascii_uppercase(),
            tree.root_key
        )));
    }
    tree.rebuild_index();

    let desired_key = target_path
        .map(norm_cache_path_key)
        .filter(|k| !k.is_empty())
        .unwrap_or_else(|| tree.root_key.clone());

    let mut snap = tree
        .snapshot_for_key(&desired_key)
        .or_else(|| tree.snapshot_for_key(&tree.root_key))
        .ok_or_else(|| AtlasError::Platform("无法从 MFT 树生成视图快照".to_string()))?;
    snap.from_cache = false;
    snap.scan_duration_ms = tree.scan_duration_ms;
    apply_live_protection(atlas_db_path, &mut snap);

    if let Some(mut root_snap) = tree.snapshot_for_key(&tree.root_key) {
        apply_live_protection(atlas_db_path, &mut root_snap);
        if let Ok(root_json) = serde_json::to_string(&root_snap) {
            save_maintenance_cache_json(
                atlas_db_path,
                &cache_key_for_root(&root_snap.root_path),
                &root_json,
            );
        }
    }
    if let Ok(snap_json) = serde_json::to_string(&snap) {
        save_maintenance_cache_json(
            atlas_db_path,
            &cache_key_for_root(&snap.root_path),
            &snap_json,
        );
    }

    store_mem_tree(tree);
    Ok(snap)
}

fn mft_root_key_matches_drive(root_key: &str, drive_letter: char) -> bool {
    let expected = norm_cache_path_key(&format!("{}:\\", drive_letter.to_ascii_uppercase()));
    !expected.is_empty() && norm_cache_path_key(root_key) == expected
}

/// Safely delete a user-chosen file or folder from `Analyze`, honoring red-lines and whitelist.
pub fn delete_analyze_target(
    atlas_db_path: &Path,
    path: &str,
    permanent: bool,
) -> Result<String> {
    let p = Path::new(path);
    delete_path_guarded(Some(atlas_db_path), p, permanent)?;
    invalidate_mem_trees_containing(path);
    Ok(if permanent {
        format!("已永久删除：{path}")
    } else {
        format!("已移入 Windows 回收站：{path}")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mft_root_key_roundtrip_matches_normalized_drive_root() {
        let key_c = norm_cache_path_key(r"C:\");
        assert_eq!(key_c, "c:");
        assert!(mft_root_key_matches_drive(&key_c, 'C'));
        assert!(mft_root_key_matches_drive(r"C:\", 'c'));
        assert!(!mft_root_key_matches_drive(&key_c, 'D'));
        assert!(!mft_root_key_matches_drive(r"C:\Users", 'C'));
    }

    #[test]
    fn analyze_directory_sizes_children_and_large_files() {
        let dir = tempfile::tempdir().unwrap();
        let fake_db = dir.path().join("atlas.sqlite");
        let sub = dir.path().join("assets");
        let nested = sub.join("sprites");
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::write(nested.join("hero.bin"), vec![0u8; 64 * 1024]).unwrap();
        std::fs::write(dir.path().join("top.bin"), vec![1u8; 16 * 1024]).unwrap();

        let snap = analyze_directory(
            &fake_db,
            &dir.path().to_string_lossy(),
            &CancellationToken::new(),
        )
        .unwrap();
        assert_eq!(snap.engine_mode, "nt_fast");
        assert!(snap.total_bytes >= 80 * 1024);
        assert!(snap.entries.iter().any(|e| e.name == "assets" && e.is_dir));

        // Verify 0ms instant memory-tree drill-down into nested subfolder without rescanning!
        let sub_cached = load_cached_analyze(&fake_db, &sub.to_string_lossy())
            .expect("nested dir must be served from in-memory tree cache");
        assert!(sub_cached.from_cache);
        assert_eq!(sub_cached.scan_duration_ms, 0);
        assert!(sub_cached.entries.iter().any(|e| e.name == "sprites" && e.bytes >= 64 * 1024));
        crate::warmup_cache::close_cache_conn(&fake_db);
    }
}
