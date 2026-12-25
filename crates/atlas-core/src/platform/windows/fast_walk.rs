//! Ultra-fast Zero-UAC Windows directory walker & tree sizer powered by
//! `ntdll!NtQueryDirectoryFileEx(FileIdFullDirectoryInformation)` with automatic fallback
//! to `NtQueryDirectoryFile` and `FileDirectoryInformation` (for exFAT/FAT32/SMB).
//!
//! Performance characteristics vs naive `CreateFileW`-per-file or single-threaded `FindFirstFileExW`:
//! - **Zero `CreateFileW` per regular file** (avoids Defender `IRP_MJ_CREATE` overhead completely).
//! - **Single open handle per directory** verifies `FileAttributeTagInfo` (skipping reparse/cloud
//!   subtrees) and streams ~500 entries per 64 KiB kernel buffer syscall.
//! - **Zero heap allocation for regular files** (no `PathBuf`, no `OsString`, no UTF-8 conversion).
//! - **Exact `AllocationSize` + `EndOfFile` + `LastWriteTime` + 64-bit `FileId` (hardlink dedup)**
//!   straight out of the directory buffer.
//! - **Adaptive multi-threaded work-stealing pool** over raw UTF-16 `\\?\` path buffers.

use crate::platform::path::{is_wsl_unc_path, to_win32_wide_path};
use crate::platform::windows::fs::{is_cloud_recall_risk, is_symlink_or_junction_tag};
use std::collections::{HashSet, VecDeque};
use std::ffi::c_void;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex, OnceLock};
use tokio_util::sync::CancellationToken;
use windows::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_TAG_INFO,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_LIST_DIRECTORY,
    FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    FileAttributeTagInfo, GetFileInformationByHandleEx, OPEN_EXISTING,
};
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows::core::{PCSTR, PCWSTR};

const FILE_DIRECTORY_INFORMATION_CLASS: u32 = 1;
const FILE_ID_FULL_DIR_INFORMATION_CLASS: u32 = 38;

const STATUS_SUCCESS: i32 = 0;
const STATUS_NO_MORE_FILES: i32 = 0x8000_0006_u32 as i32;
const STATUS_NO_SUCH_FILE: i32 = 0xC000_000F_u32 as i32;
const STATUS_INVALID_INFO_CLASS: i32 = 0xC000_0003_u32 as i32;
const STATUS_INVALID_PARAMETER: i32 = 0xC000_000D_u32 as i32;
const STATUS_NOT_SUPPORTED: i32 = 0xC000_00BB_u32 as i32;

const SL_RESTART_SCAN: u32 = 0x0000_0001;
const WINDOWS_EPOCH_DIFF_SECS: i64 = 11_644_473_600;
/// 64 KiB kernel transfer buffer (8-byte aligned via `u64`).
const DIR_BUF_U64_LEN: usize = 8192;

#[repr(C)]
struct IoStatusBlock {
    status_or_ptr: usize,
    information: usize,
}

#[repr(C)]
struct FileIdFullDirInformation {
    next_entry_offset: u32,
    file_index: u32,
    creation_time: i64,
    last_access_time: i64,
    last_write_time: i64,
    change_time: i64,
    end_of_file: i64,
    allocation_size: i64,
    file_attributes: u32,
    file_name_length: u32,
    ea_size: u32,
    _pad: u32,
    file_id: i64,
    file_name: [u16; 1],
}

#[repr(C)]
struct FileDirectoryInformation {
    next_entry_offset: u32,
    file_index: u32,
    creation_time: i64,
    last_access_time: i64,
    last_write_time: i64,
    change_time: i64,
    end_of_file: i64,
    allocation_size: i64,
    file_attributes: u32,
    file_name_length: u32,
    file_name: [u16; 1],
}

const _: () = {
    assert!(std::mem::offset_of!(FileIdFullDirInformation, file_id) == 72);
    assert!(std::mem::offset_of!(FileIdFullDirInformation, file_name) == 80);
    assert!(std::mem::offset_of!(FileDirectoryInformation, file_name) == 64);
};

type NtQueryDirectoryFileExFn = unsafe extern "system" fn(
    file_handle: HANDLE,
    event: HANDLE,
    apc_routine: *mut c_void,
    apc_context: *mut c_void,
    io_status_block: *mut IoStatusBlock,
    file_information: *mut c_void,
    length: u32,
    file_information_class: u32,
    query_flags: u32,
    file_name: *mut c_void,
) -> i32;

type NtQueryDirectoryFileFn = unsafe extern "system" fn(
    file_handle: HANDLE,
    event: HANDLE,
    apc_routine: *mut c_void,
    apc_context: *mut c_void,
    io_status_block: *mut IoStatusBlock,
    file_information: *mut c_void,
    length: u32,
    file_information_class: u32,
    return_single_entry: u8,
    file_name: *mut c_void,
    restart_scan: u8,
) -> i32;

struct NtDirApis {
    query_ex: Option<NtQueryDirectoryFileExFn>,
    query_legacy: Option<NtQueryDirectoryFileFn>,
}

fn nt_dir_apis() -> &'static NtDirApis {
    static APIS: OnceLock<NtDirApis> = OnceLock::new();
    APIS.get_or_init(|| unsafe {
        let ntdll_w: Vec<u16> = "ntdll.dll\0".encode_utf16().collect();
        let Ok(hmod) = GetModuleHandleW(PCWSTR(ntdll_w.as_ptr())) else {
            return NtDirApis {
                query_ex: None,
                query_legacy: None,
            };
        };
        let query_ex = GetProcAddress(hmod, PCSTR(b"NtQueryDirectoryFileEx\0".as_ptr()))
            .map(|f| std::mem::transmute::<_, NtQueryDirectoryFileExFn>(f));
        let query_legacy = GetProcAddress(hmod, PCSTR(b"NtQueryDirectoryFile\0".as_ptr()))
            .map(|f| std::mem::transmute::<_, NtQueryDirectoryFileFn>(f));
        NtDirApis {
            query_ex,
            query_legacy,
        }
    })
}

#[inline]
pub fn filetime_to_unix_s(ft: i64) -> i64 {
    if ft <= 0 {
        return 0;
    }
    (ft / 10_000_000).saturating_sub(WINDOWS_EPOCH_DIFF_SECS)
}

#[inline]
fn is_dot_name(name: &[u16]) -> bool {
    name.is_empty()
        || (name.len() == 1 && name[0] == b'.' as u16)
        || (name.len() == 2 && name[0] == b'.' as u16 && name[1] == b'.' as u16)
}

/// Raw entry streamed directly out of a 64 KiB `NtQueryDirectoryFileEx` buffer.
/// Lifetime is tied to the buffer chunk — zero heap allocation per file!
#[derive(Debug, Clone, Copy)]
pub struct FastDirEntry<'a> {
    pub name_u16: &'a [u16],
    pub is_dir: bool,
    pub attrs: u32,
    pub reparse_tag: u32,
    pub logical_size: u64,
    pub allocation_size: u64,
    pub last_write_s: i64,
    pub file_id: i64,
    pub is_reparse_point: bool,
    pub is_symlink_or_junction: bool,
    pub is_cloud_placeholder: bool,
}

/// Aggregated statistics from a multi-threaded `fast_dir_stats` walk.
#[derive(Debug, Clone, Copy, Default)]
pub struct FastDirStats {
    pub logical_bytes: u64,
    pub allocated_bytes: u64,
    pub file_count: usize,
    pub dir_count: usize,
    pub latest_mtime_s: i64,
    pub capped: bool,
    pub skipped_cloud: usize,
    pub skipped_reparse: usize,
}

struct OwnedHandle(HANDLE);
impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

/// Open a directory once without following reparse points, verify it is a safe local directory,
/// and return its handle. Eliminates `probe_location`'s 6-syscall overhead per directory!
fn open_safe_dir_handle(wide_nul_path: &[u16]) -> Option<OwnedHandle> {
    let handle = unsafe {
        CreateFileW(
            PCWSTR(wide_nul_path.as_ptr()),
            FILE_LIST_DIRECTORY.0 | FILE_READ_ATTRIBUTES.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        )
    }
    .ok()?;
    if handle.is_invalid() || handle == INVALID_HANDLE_VALUE {
        return None;
    }
    let owned = OwnedHandle(handle);

    let mut tag_info = FILE_ATTRIBUTE_TAG_INFO::default();
    let ok = unsafe {
        GetFileInformationByHandleEx(
            owned.0,
            FileAttributeTagInfo,
            (&mut tag_info as *mut FILE_ATTRIBUTE_TAG_INFO).cast(),
            std::mem::size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
        )
    };
    if ok.is_err() {
        return None;
    }
    let attrs = tag_info.FileAttributes;
    if (attrs & FILE_ATTRIBUTE_DIRECTORY.0) == 0 {
        return None;
    }
    let reparse_tag = if (attrs & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0 {
        tag_info.ReparseTag
    } else {
        0
    };
    if (attrs & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0 {
        return None;
    }
    if is_cloud_recall_risk(attrs, reparse_tag) {
        return None;
    }
    Some(owned)
}

/// Stream entries of a single wide-path directory using `NtQueryDirectoryFileEx` with a
/// caller-supplied reusable 64 KiB aligned buffer (`buf_u64`).
pub fn stream_dir_wide_nt<F>(
    wide_nul_path: &[u16],
    buf_u64: &mut [u64],
    mut on_entry: F,
) -> bool
where
    F: FnMut(FastDirEntry<'_>) -> bool,
{
    let Some(handle) = open_safe_dir_handle(wide_nul_path) else {
        return false;
    };
    let apis = nt_dir_apis();
    if apis.query_ex.is_none() && apis.query_legacy.is_none() {
        return false;
    }

    let buf_bytes_len = (buf_u64.len() * std::mem::size_of::<u64>()) as u32;
    let buf_ptr = buf_u64.as_mut_ptr().cast::<c_void>();
    let mut info_class = FILE_ID_FULL_DIR_INFORMATION_CLASS;
    let mut first_call = true;

    loop {
        let mut iosb = IoStatusBlock {
            status_or_ptr: 0,
            information: 0,
        };
        let status = unsafe {
            if let Some(qex) = apis.query_ex {
                let flags = if first_call { SL_RESTART_SCAN } else { 0 };
                qex(
                    handle.0,
                    HANDLE::default(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    &mut iosb,
                    buf_ptr,
                    buf_bytes_len,
                    info_class,
                    flags,
                    std::ptr::null_mut(),
                )
            } else if let Some(qleg) = apis.query_legacy {
                qleg(
                    handle.0,
                    HANDLE::default(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    &mut iosb,
                    buf_ptr,
                    buf_bytes_len,
                    info_class,
                    0,
                    std::ptr::null_mut(),
                    u8::from(first_call),
                )
            } else {
                return false;
            }
        };

        // Some filesystems (FAT32/exFAT/network shares) reject class 38; retry cleanly with class 1!
        if first_call
            && info_class == FILE_ID_FULL_DIR_INFORMATION_CLASS
            && matches!(
                status,
                STATUS_INVALID_INFO_CLASS | STATUS_INVALID_PARAMETER | STATUS_NOT_SUPPORTED
            )
        {
            info_class = FILE_DIRECTORY_INFORMATION_CLASS;
            continue;
        }
        first_call = false;

        if status == STATUS_NO_MORE_FILES || status == STATUS_NO_SUCH_FILE {
            break;
        }
        if status != STATUS_SUCCESS {
            return false;
        }
        if iosb.information == 0 {
            break;
        }

        let valid_bytes = iosb.information.min(buf_bytes_len as usize);
        let base = buf_u64.as_ptr().cast::<u8>();
        let mut offset = 0usize;

        while offset < valid_bytes {
            if info_class == FILE_ID_FULL_DIR_INFORMATION_CLASS {
                if offset + 80 > valid_bytes {
                    break;
                }
                let info = unsafe { &*(base.add(offset).cast::<FileIdFullDirInformation>()) };
                let name_bytes = info.file_name_length as usize;
                let name_u16_len = name_bytes / 2;
                if offset + 80 + name_bytes <= valid_bytes {
                    let name_slice = unsafe {
                        std::slice::from_raw_parts(info.file_name.as_ptr(), name_u16_len)
                    };
                    if !is_dot_name(name_slice) {
                        let attrs = info.file_attributes;
                        let is_dir = (attrs & FILE_ATTRIBUTE_DIRECTORY.0) != 0;
                        let is_reparse_point = (attrs & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0;
                        let reparse_tag = if is_reparse_point { info.ea_size } else { 0 };
                        let is_symlink_or_junction =
                            is_reparse_point && is_symlink_or_junction_tag(reparse_tag);
                        let is_cloud_placeholder = is_cloud_recall_risk(attrs, reparse_tag);
                        let keep = on_entry(FastDirEntry {
                            name_u16: name_slice,
                            is_dir,
                            attrs,
                            reparse_tag,
                            logical_size: info.end_of_file.max(0) as u64,
                            allocation_size: info.allocation_size.max(0) as u64,
                            last_write_s: filetime_to_unix_s(info.last_write_time),
                            file_id: info.file_id,
                            is_reparse_point,
                            is_symlink_or_junction,
                            is_cloud_placeholder,
                        });
                        if !keep {
                            return true;
                        }
                    }
                }
                if info.next_entry_offset == 0 {
                    break;
                }
                offset = offset.saturating_add(info.next_entry_offset as usize);
            } else {
                if offset + 64 > valid_bytes {
                    break;
                }
                let info = unsafe { &*(base.add(offset).cast::<FileDirectoryInformation>()) };
                let name_bytes = info.file_name_length as usize;
                let name_u16_len = name_bytes / 2;
                if offset + 64 + name_bytes <= valid_bytes {
                    let name_slice = unsafe {
                        std::slice::from_raw_parts(info.file_name.as_ptr(), name_u16_len)
                    };
                    if !is_dot_name(name_slice) {
                        let attrs = info.file_attributes;
                        let is_dir = (attrs & FILE_ATTRIBUTE_DIRECTORY.0) != 0;
                        let is_reparse_point = (attrs & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0;
                        let is_cloud_placeholder = is_cloud_recall_risk(attrs, 0);
                        let keep = on_entry(FastDirEntry {
                            name_u16: name_slice,
                            is_dir,
                            attrs,
                            reparse_tag: 0,
                            logical_size: info.end_of_file.max(0) as u64,
                            allocation_size: info.allocation_size.max(0) as u64,
                            last_write_s: filetime_to_unix_s(info.last_write_time),
                            file_id: 0,
                            is_reparse_point,
                            is_symlink_or_junction: is_reparse_point,
                            is_cloud_placeholder,
                        });
                        if !keep {
                            return true;
                        }
                    }
                }
                if info.next_entry_offset == 0 {
                    break;
                }
                offset = offset.saturating_add(info.next_entry_offset as usize);
            }
        }
    }
    true
}

/// Ultra-lean directory streamer for child directories ALREADY verified as non-reparse, non-cloud
/// directories by their parent's `NtQueryDirectoryFileEx` pass.
///
/// - Skips the redundant `GetFileInformationByHandleEx` syscall (saves 1 kernel transition per dir).
/// - Requests `FILE_LIST_DIRECTORY` only + `FILE_FLAG_OPEN_REPARSE_POINT` (never traverses reparse).
/// - Queries compact `FileDirectoryInformation` (64-byte header vs 80-byte FileId header).
pub fn stream_dir_wide_nt_fast_child<F>(
    wide_nul_path: &[u16],
    buf_u64: &mut [u64],
    mut on_entry: F,
) -> bool
where
    F: FnMut(FastDirEntry<'_>) -> bool,
{
    let handle = match unsafe {
        CreateFileW(
            PCWSTR(wide_nul_path.as_ptr()),
            FILE_LIST_DIRECTORY.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        )
    } {
        Ok(h) if !h.is_invalid() && h != INVALID_HANDLE_VALUE => OwnedHandle(h),
        _ => return false,
    };

    let apis = nt_dir_apis();
    let buf_bytes_len = (buf_u64.len() * std::mem::size_of::<u64>()) as u32;
    let buf_ptr = buf_u64.as_mut_ptr().cast::<c_void>();
    let mut first_call = true;

    loop {
        let mut iosb = IoStatusBlock {
            status_or_ptr: 0,
            information: 0,
        };
        let status = unsafe {
            if let Some(qex) = apis.query_ex {
                let flags = if first_call { SL_RESTART_SCAN } else { 0 };
                qex(
                    handle.0,
                    HANDLE::default(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    &mut iosb,
                    buf_ptr,
                    buf_bytes_len,
                    FILE_DIRECTORY_INFORMATION_CLASS,
                    flags,
                    std::ptr::null_mut(),
                )
            } else if let Some(qleg) = apis.query_legacy {
                qleg(
                    handle.0,
                    HANDLE::default(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    &mut iosb,
                    buf_ptr,
                    buf_bytes_len,
                    FILE_DIRECTORY_INFORMATION_CLASS,
                    0,
                    std::ptr::null_mut(),
                    u8::from(first_call),
                )
            } else {
                return false;
            }
        };
        first_call = false;

        if status == STATUS_NO_MORE_FILES || status == STATUS_NO_SUCH_FILE {
            break;
        }
        if status != STATUS_SUCCESS {
            return false;
        }
        if iosb.information == 0 {
            break;
        }

        let valid_bytes = iosb.information.min(buf_bytes_len as usize);
        let base = buf_u64.as_ptr().cast::<u8>();
        let mut offset = 0usize;

        while offset + 64 <= valid_bytes {
            let info = unsafe { &*(base.add(offset).cast::<FileDirectoryInformation>()) };
            let name_bytes = info.file_name_length as usize;
            let name_u16_len = name_bytes / 2;
            if offset + 64 + name_bytes <= valid_bytes {
                let name_slice = unsafe {
                    std::slice::from_raw_parts(info.file_name.as_ptr(), name_u16_len)
                };
                if !is_dot_name(name_slice) {
                    let attrs = info.file_attributes;
                    let is_dir = (attrs & FILE_ATTRIBUTE_DIRECTORY.0) != 0;
                    let is_reparse_point = (attrs & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0;
                    let is_cloud_placeholder = is_cloud_recall_risk(attrs, 0);
                    let keep = on_entry(FastDirEntry {
                        name_u16: name_slice,
                        is_dir,
                        attrs,
                        reparse_tag: 0,
                        logical_size: info.end_of_file.max(0) as u64,
                        allocation_size: info.allocation_size.max(0) as u64,
                        last_write_s: filetime_to_unix_s(info.last_write_time),
                        file_id: 0,
                        is_reparse_point,
                        is_symlink_or_junction: is_reparse_point,
                        is_cloud_placeholder,
                    });
                    if !keep {
                        return true;
                    }
                }
            }
            if info.next_entry_offset == 0 {
                break;
            }
            offset = offset.saturating_add(info.next_entry_offset as usize);
        }
    }
    true
}

/// Build a child UTF-16 `\\?\` nul-terminated path directly from parent wide path (without NUL) + child name slice.
#[inline]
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

/// Choose adaptive worker thread count for local SSD/NVMe parallelism without oversubscribing.
pub fn adaptive_worker_count() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get().clamp(4, 10))
        .unwrap_or(6)
}

struct SharedQueueState {
    queue: VecDeque<Vec<u16>>,
    active_workers: usize,
    done: bool,
}

/// Parallel, zero-file-alloc, Zero-UAC directory sizing powered by `NtQueryDirectoryFileEx`.
///
/// - When `max_entries` is `Some(cap)`, stops cleanly and sets `stats.capped = true` if reached.
/// - Deduplicates intra-tree NTFS hardlinks automatically when `dedup_hardlinks == true` (using
///   the 64-bit `FileId` already returned in `FileIdFullDirectoryInformation` — zero extra syscalls!).
/// - Handles single files cleanly too (falls back to 1 metadata read).
pub fn fast_dir_stats(
    root: &Path,
    max_entries: Option<usize>,
    dedup_hardlinks: bool,
    cancel: &CancellationToken,
) -> FastDirStats {
    fast_dir_stats_with_workers(
        root,
        max_entries,
        dedup_hardlinks,
        adaptive_worker_count(),
        cancel,
    )
}

pub fn fast_dir_stats_with_workers(
    root: &Path,
    max_entries: Option<usize>,
    dedup_hardlinks: bool,
    worker_count: usize,
    cancel: &CancellationToken,
) -> FastDirStats {
    let root_str = root.to_string_lossy();
    if is_wsl_unc_path(&root_str) {
        return FastDirStats::default();
    }

    let wide_root = to_win32_wide_path(root);
    // Quick check: if `root` is a single regular file (not a dir), stat via metadata in 1 syscall.
    if open_safe_dir_handle(&wide_root).is_none() {
        if let Ok(meta) = std::fs::symlink_metadata(root) {
            if meta.is_file() {
                let mtime_s = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0);
                return FastDirStats {
                    logical_bytes: meta.len(),
                    allocated_bytes: meta.len(),
                    file_count: 1,
                    dir_count: 0,
                    latest_mtime_s: mtime_s,
                    capped: false,
                    skipped_cloud: 0,
                    skipped_reparse: 0,
                };
            }
        }
        return FastDirStats::default();
    }

    let workers = worker_count.clamp(1, 12);
    let shared = (
        Mutex::new(SharedQueueState {
            queue: VecDeque::from([wide_root]),
            active_workers: 0,
            done: false,
        }),
        Condvar::new(),
    );

    let total_logical = AtomicU64::new(0);
    let total_alloc = AtomicU64::new(0);
    let total_files = AtomicUsize::new(0);
    let total_dirs = AtomicUsize::new(0);
    let total_visited = AtomicUsize::new(0);
    let max_mtime = AtomicI64::new(0);
    let skipped_cloud = AtomicUsize::new(0);
    let skipped_reparse = AtomicUsize::new(0);
    let capped_flag = AtomicBool::new(false);
    let seen_file_ids: Option<Mutex<HashSet<i64>>> = if dedup_hardlinks {
        Some(Mutex::new(HashSet::with_capacity(4096)))
    } else {
        None
    };

    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                let mut buf = vec![0u64; DIR_BUF_U64_LEN];
                let mut local_subdirs: Vec<Vec<u16>> = Vec::with_capacity(64);
                let mut local_file_ids: Vec<(i64, u64, u64)> = Vec::with_capacity(256);

                loop {
                    if cancel.is_cancelled() || capped_flag.load(Ordering::Relaxed) {
                        let (lock, cv) = &shared;
                        let mut st = lock.lock().unwrap();
                        st.done = true;
                        cv.notify_all();
                        break;
                    }

                    let dir_wide = {
                        let (lock, cv) = &shared;
                        let mut st = lock.lock().unwrap();
                        loop {
                            if st.done
                                || cancel.is_cancelled()
                                || capped_flag.load(Ordering::Relaxed)
                            {
                                st.done = true;
                                cv.notify_all();
                                return;
                            }
                            if let Some(item) = st.queue.pop_front() {
                                st.active_workers += 1;
                                break item;
                            }
                            if st.active_workers == 0 {
                                st.done = true;
                                cv.notify_all();
                                return;
                            }
                            st = cv.wait(st).unwrap();
                        }
                    };

                    let parent_no_nul = if dir_wide.last() == Some(&0) {
                        &dir_wide[..dir_wide.len() - 1]
                    } else {
                        &dir_wide[..]
                    };

                    let mut dir_logical = 0u64;
                    let mut dir_alloc = 0u64;
                    let mut dir_files = 0usize;
                    let mut dir_dirs = 0usize;
                    let mut dir_visited = 0usize;
                    let mut dir_cloud = 0usize;
                    let mut dir_reparse = 0usize;
                    let mut dir_max_mtime = 0i64;
                    local_subdirs.clear();
                    local_file_ids.clear();

                    let cap_limit = max_entries.unwrap_or(usize::MAX);
                    let approx_before = total_visited.load(Ordering::Relaxed);

                    stream_dir_wide_nt(&dir_wide, &mut buf, |ent| {
                        dir_visited += 1;
                        if approx_before.saturating_add(dir_visited) >= cap_limit {
                            capped_flag.store(true, Ordering::Relaxed);
                            return false;
                        }
                        if cancel.is_cancelled() {
                            return false;
                        }
                        if ent.is_cloud_placeholder {
                            dir_cloud += 1;
                            return true;
                        }
                        if ent.is_reparse_point {
                            dir_reparse += 1;
                            return true;
                        }
                        if ent.last_write_s > dir_max_mtime {
                            dir_max_mtime = ent.last_write_s;
                        }
                        if ent.is_dir {
                            dir_dirs += 1;
                            local_subdirs.push(build_child_wide(parent_no_nul, ent.name_u16));
                        } else if dedup_hardlinks && ent.file_id != 0 {
                            local_file_ids.push((
                                ent.file_id,
                                ent.logical_size,
                                ent.allocation_size.max(ent.logical_size),
                            ));
                        } else {
                            dir_files += 1;
                            dir_logical = dir_logical.saturating_add(ent.logical_size);
                            dir_alloc =
                                dir_alloc.saturating_add(ent.allocation_size.max(ent.logical_size));
                        }
                        true
                    });

                    // Exact intra-tree hardlink dedup using 64-bit NTFS FRN (zero extra syscalls!).
                    if let Some(ref id_set) = seen_file_ids {
                        if !local_file_ids.is_empty() {
                            let mut guard = id_set.lock().unwrap();
                            for &(fid, lsz, asz) in &local_file_ids {
                                if guard.insert(fid) {
                                    dir_files += 1;
                                    dir_logical = dir_logical.saturating_add(lsz);
                                    dir_alloc = dir_alloc.saturating_add(asz);
                                }
                            }
                        }
                    }

                    if dir_logical > 0 {
                        total_logical.fetch_add(dir_logical, Ordering::Relaxed);
                    }
                    if dir_alloc > 0 {
                        total_alloc.fetch_add(dir_alloc, Ordering::Relaxed);
                    }
                    if dir_files > 0 {
                        total_files.fetch_add(dir_files, Ordering::Relaxed);
                    }
                    if dir_dirs > 0 {
                        total_dirs.fetch_add(dir_dirs, Ordering::Relaxed);
                    }
                    if dir_visited > 0 {
                        let new_vis =
                            total_visited.fetch_add(dir_visited, Ordering::Relaxed) + dir_visited;
                        if new_vis >= cap_limit {
                            capped_flag.store(true, Ordering::Relaxed);
                        }
                    }
                    if dir_cloud > 0 {
                        skipped_cloud.fetch_add(dir_cloud, Ordering::Relaxed);
                    }
                    if dir_reparse > 0 {
                        skipped_reparse.fetch_add(dir_reparse, Ordering::Relaxed);
                    }
                    if dir_max_mtime > 0 {
                        max_mtime.fetch_max(dir_max_mtime, Ordering::Relaxed);
                    }

                    {
                        let (lock, cv) = &shared;
                        let mut st = lock.lock().unwrap();
                        st.active_workers = st.active_workers.saturating_sub(1);
                        if !capped_flag.load(Ordering::Relaxed) && !cancel.is_cancelled() {
                            for sub in local_subdirs.drain(..) {
                                st.queue.push_back(sub);
                            }
                        }
                        if st.queue.is_empty() && st.active_workers == 0 {
                            st.done = true;
                        }
                        cv.notify_all();
                    }
                }
            });
        }
    });

    FastDirStats {
        logical_bytes: total_logical.load(Ordering::Relaxed),
        allocated_bytes: total_alloc.load(Ordering::Relaxed),
        file_count: total_files.load(Ordering::Relaxed),
        dir_count: total_dirs.load(Ordering::Relaxed),
        latest_mtime_s: max_mtime.load(Ordering::Relaxed),
        capped: capped_flag.load(Ordering::Relaxed),
        skipped_cloud: skipped_cloud.load(Ordering::Relaxed),
        skipped_reparse: skipped_reparse.load(Ordering::Relaxed),
    }
}

/// Fast single-level directory scan returning child names (UTF-8 lossy), dir flag, size, and mtime,
/// using `NtQueryDirectoryFileEx` with zero extra per-entry syscalls.
#[derive(Debug, Clone)]
pub struct FastChildEntry {
    pub name: String,
    pub is_dir: bool,
    pub logical_size: u64,
    pub allocated_size: u64,
    pub last_write_s: i64,
    pub is_reparse_point: bool,
    pub is_cloud_placeholder: bool,
}

pub fn fast_list_children(dir: &Path) -> Option<Vec<FastChildEntry>> {
    let dir_str = dir.to_string_lossy();
    if is_wsl_unc_path(&dir_str) {
        return None;
    }
    let wide = to_win32_wide_path(dir);
    let mut buf = vec![0u64; DIR_BUF_U64_LEN];
    let mut out = Vec::new();
    let ok = stream_dir_wide_nt(&wide, &mut buf, |ent| {
        out.push(FastChildEntry {
            name: String::from_utf16_lossy(ent.name_u16),
            is_dir: ent.is_dir,
            logical_size: ent.logical_size,
            allocated_size: ent.allocation_size,
            last_write_s: ent.last_write_s,
            is_reparse_point: ent.is_reparse_point,
            is_cloud_placeholder: ent.is_cloud_placeholder,
        });
        true
    });
    if ok { Some(out) } else { None }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fast_dir_stats_matches_real_files_and_mtime() {
        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("nested").join("deep");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(dir.path().join("a.bin"), vec![1u8; 4096]).unwrap();
        std::fs::write(sub.join("b.bin"), vec![2u8; 8192]).unwrap();

        let stats = fast_dir_stats(dir.path(), Some(10_000), false, &CancellationToken::new());
        assert_eq!(stats.file_count, 2);
        assert_eq!(stats.dir_count, 2);
        assert_eq!(stats.logical_bytes, 4096 + 8192);
        assert!(!stats.capped);
        assert!(stats.latest_mtime_s > 1_700_000_000);
    }

    #[test]
    fn fast_dir_stats_respects_entry_cap() {
        let dir = tempfile::tempdir().unwrap();
        for i in 0..30 {
            std::fs::write(dir.path().join(format!("f_{i}.txt")), b"hello").unwrap();
        }
        let stats = fast_dir_stats(dir.path(), Some(10), false, &CancellationToken::new());
        assert!(stats.capped);
    }
}
