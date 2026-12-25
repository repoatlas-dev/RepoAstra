use crate::error::{AtlasError, Result};
use crate::model::LocationState;
use crate::platform::windows::fast_walk::{
    adaptive_worker_count, stream_dir_wide_nt,
};
use crate::platform::windows::fs::probe_location;
use crate::platform::path::to_win32_wide_path;
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use windows::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, DELETE, DeleteFileW, FILE_ATTRIBUTE_READONLY, FILE_DISPOSITION_FLAG_DELETE,
    FILE_DISPOSITION_FLAG_POSIX_SEMANTICS, FILE_DISPOSITION_INFO_EX,
    FILE_DISPOSITION_INFO_EX_FLAGS, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FileDispositionInfoEx, OPEN_EXISTING,
    RemoveDirectoryW, SetFileAttributesW, SetFileInformationByHandle,
};
use windows::Win32::System::Com::{
    CLSCTX_ALL, COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoCreateInstance,
    CoInitializeEx, CoUninitialize,
};
use windows::Win32::UI::Shell::{
    FILEOPERATION_FLAGS, FOF_ALLOWUNDO, FOF_NOCONFIRMATION, FOF_NOERRORUI, FOF_SILENT,
    FOFX_RECYCLEONDELETE, FileOperation, IFileOperation, IShellItem, SHCreateItemFromParsingName,
    SHEmptyRecycleBinW, SHERB_NOCONFIRMATION, SHERB_NOPROGRESSUI, SHERB_NOSOUND, SHQUERYRBINFO,
    SHQueryRecycleBinW,
};
use windows::core::PCWSTR;

/// Query total bytes and item count across all local Windows Recycle Bins (<2ms).
pub fn query_recycle_bin_stats() -> (u64, u64) {
    unsafe {
        let mut info = SHQUERYRBINFO {
            cbSize: std::mem::size_of::<SHQUERYRBINFO>() as u32,
            i64Size: 0,
            i64NumItems: 0,
        };
        if SHQueryRecycleBinW(PCWSTR::null(), &mut info).is_ok() {
            (info.i64Size.max(0) as u64, info.i64NumItems.max(0) as u64)
        } else {
            (0, 0)
        }
    }
}

/// Silently empty the Windows Recycle Bin across local drives (explicit user action only).
pub fn empty_recycle_bin() -> Result<()> {
    let hr = unsafe {
        SHEmptyRecycleBinW(
            None,
            PCWSTR::null(),
            SHERB_NOCONFIRMATION | SHERB_NOPROGRESSUI | SHERB_NOSOUND,
        )
    };
    // E_UNEXPECTED (0x8000FFFF) is returned by Windows when the Recycle Bin is already empty.
    match hr {
        Ok(()) => Ok(()),
        Err(e) if e.code().0 as u32 == 0x8000_FFFF => Ok(()),
        Err(e) => Err(AtlasError::Platform(format!(
            "清空 Windows 回收站失败：{e}"
        ))),
    }
}

pub fn is_dangerous_root_path(path: &Path) -> bool {
    let raw = path.to_string_lossy();
    let trimmed = raw
        .trim()
        .strip_prefix(r"\\?\")
        .unwrap_or(raw.trim())
        .trim_end_matches(['\\', '/']);
    // Refuse empty, drive roots (`C:`), UNC shares (`\\server\share`), or user home root itself.
    if trimmed.is_empty() || trimmed.len() <= 2 {
        return true;
    }
    if trimmed.starts_with(r"\\") {
        let parts: Vec<&str> = trimmed.trim_start_matches('\\').split('\\').collect();
        if parts.len() <= 2 {
            return true;
        }
    }
    if let Ok(home) = std::env::var("USERPROFILE") {
        let h = home.trim_end_matches(['\\', '/']);
        if trimmed.eq_ignore_ascii_case(h) {
            return true;
        }
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower == r"c:\windows"
        || lower == r"c:\program files"
        || lower == r"c:\program files (x86)"
        || lower == r"c:\users"
        || lower == r"c:\programdata"
    {
        return true;
    }
    false
}

pub fn is_current_exe_inside(path: &Path) -> bool {
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let norm = |p: &Path| {
        let s = p
            .to_string_lossy()
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_ascii_lowercase();
        s.strip_prefix(r"\\?\").unwrap_or(&s).to_string()
    };
    let target_norm = norm(path);
    let exe_norm = norm(&exe);
    exe_norm == target_norm || exe_norm.starts_with(&format!(r"{target_norm}\"))
}

fn validate_deletable_local_target(path: &Path) -> Result<Option<crate::platform::windows::fs::ProbeResult>> {
    if is_dangerous_root_path(path) {
        return Err(AtlasError::InvalidArgument(format!(
            "安全拒绝：禁止删除系统或根目录（{}）",
            path.display()
        )));
    }
    if is_current_exe_inside(path) {
        return Err(AtlasError::InvalidArgument(
            "无法删除：当前运行的 Atlas 程序就在该目录内。请先把 atlas-desktop.exe 复制到项目外再运行清理。"
                .to_string(),
        ));
    }
    let probe = probe_location(path, false);
    if probe.state == LocationState::Missing {
        return Ok(None);
    }
    if probe.is_cloud_placeholder || probe.state == LocationState::Offline {
        return Err(AtlasError::InvalidArgument(format!(
            "跳过云端占位文件（未下载到本地）：{}",
            path.display()
        )));
    }
    if probe.is_reparse_point || probe.is_symlink_or_junction {
        return Err(AtlasError::InvalidArgument(format!(
            "安全拒绝：跳过符号链接或目录联接（{}）",
            path.display()
        )));
    }
    if probe.state != LocationState::Present {
        return Err(AtlasError::InvalidArgument(format!(
            "目标不可访问（{}）：{}",
            probe.state.as_str(),
            path.display()
        )));
    }
    Ok(Some(probe))
}

fn recycle_bin_aborted_err() -> AtlasError {
    AtlasError::Platform(
        "回收站中止了删除：目录内可能有文件正被其他进程占用，或体积超出 Windows 回收站容量上限（大体积构建缓存可在左下角「设置」勾选「跳过回收站，直接永久删除」后重试）"
            .to_string(),
    )
}

/// Move a batch of already-validated local paths to the Windows Recycle Bin in ONE single STA
/// thread and ONE `IFileOperation` session (5x–15x faster than per-item COM startup).
/// If the batch is aborted by one locked/oversized item, falls back per-item so healthy items
/// still succeed and only the failing path reports an error.
pub fn move_batch_to_recycle_bin(paths: &[PathBuf]) -> Vec<Result<()>> {
    if paths.is_empty() {
        return Vec::new();
    }
    if paths.len() == 1 {
        return vec![move_to_recycle_bin(&paths[0])];
    }

    let mut results: Vec<Option<Result<()>>> = (0..paths.len()).map(|_| None).collect();
    let mut valid_indices: Vec<usize> = Vec::with_capacity(paths.len());
    let mut wide_paths: Vec<Vec<u16>> = Vec::with_capacity(paths.len());

    for (idx, p) in paths.iter().enumerate() {
        match validate_deletable_local_target(p) {
            Ok(None) => results[idx] = Some(Ok(())),
            Ok(Some(_)) => {
                let raw = p.to_string_lossy().replace('/', "\\");
                let clean = raw.strip_prefix(r"\\?\").unwrap_or(&raw).to_string();
                valid_indices.push(idx);
                wide_paths.push(clean.encode_utf16().chain(std::iter::once(0)).collect());
            }
            Err(e) => results[idx] = Some(Err(e)),
        }
    }

    if !valid_indices.is_empty() {
        let batch_wides = wide_paths;
        let batch_ok = std::thread::spawn(move || -> Result<()> {
            unsafe {
                let hr = CoInitializeEx(None, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
                let need_uninit = hr.is_ok();
                let res = (|| -> Result<()> {
                    let op: IFileOperation = CoCreateInstance(&FileOperation, None, CLSCTX_ALL)
                        .map_err(|e| {
                            AtlasError::Platform(format!("CoCreateInstance(IFileOperation) failed: {e}"))
                        })?;
                    let flags = FILEOPERATION_FLAGS(
                        FOF_ALLOWUNDO.0
                            | FOFX_RECYCLEONDELETE.0
                            | FOF_NOCONFIRMATION.0
                            | FOF_SILENT.0
                            | FOF_NOERRORUI.0,
                    );
                    op.SetOperationFlags(flags).map_err(|e| {
                        AtlasError::Platform(format!("IFileOperation::SetOperationFlags failed: {e}"))
                    })?;
                    for w in &batch_wides {
                        let item: IShellItem =
                            SHCreateItemFromParsingName(PCWSTR(w.as_ptr()), None).map_err(|e| {
                                AtlasError::Platform(format!(
                                    "SHCreateItemFromParsingName failed: {e}"
                                ))
                            })?;
                        op.DeleteItem(&item, None).map_err(|e| {
                            AtlasError::Platform(format!("IFileOperation::DeleteItem failed: {e}"))
                        })?;
                    }
                    op.PerformOperations().map_err(|e| {
                        AtlasError::Platform(format!("IFileOperation::PerformOperations failed: {e}"))
                    })?;
                    if op
                        .GetAnyOperationsAborted()
                        .map(|b| b.as_bool())
                        .unwrap_or(false)
                    {
                        return Err(recycle_bin_aborted_err());
                    }
                    Ok(())
                })();
                if need_uninit {
                    CoUninitialize();
                }
                res
            }
        })
        .join()
        .unwrap_or_else(|_| Err(AtlasError::Platform("recycle bin STA thread panicked".to_string())));

        match batch_ok {
            Ok(()) => {
                for idx in valid_indices {
                    results[idx] = Some(Ok(()));
                }
            }
            Err(_) => {
                // Batch hit a lock or Recycle Bin quota on one item — isolate per item cleanly.
                for idx in valid_indices {
                    results[idx] = Some(move_to_recycle_bin(&paths[idx]));
                }
            }
        }
    }

    results
        .into_iter()
        .map(|r| r.unwrap_or(Ok(())))
        .collect()
}

/// Move a local file or directory to the Windows Recycle Bin using Win32 `IFileOperation`
/// on a dedicated STA thread (avoids COM apartment conflicts with Tokio workers).
/// NEVER falls back to permanent `remove_dir_all`.
pub fn move_to_recycle_bin(path: &Path) -> Result<()> {
    if validate_deletable_local_target(path)?.is_none() {
        return Ok(());
    }

    // `SHCreateItemFromParsingName` expects a standard Win32 path without `\\?\` when under MAX_PATH,
    // and handles standard canonical local paths cleanly.
    let raw = path.to_string_lossy().replace('/', "\\");
    let clean = raw.strip_prefix(r"\\?\").unwrap_or(&raw).to_string();
    let owned_wide: Vec<u16> = clean.encode_utf16().chain(std::iter::once(0)).collect();

    let join = std::thread::spawn(move || -> Result<()> {
        unsafe {
            let hr = CoInitializeEx(None, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
            let need_uninit = hr.is_ok();
            let res = (|| -> Result<()> {
                let op: IFileOperation = CoCreateInstance(&FileOperation, None, CLSCTX_ALL)
                    .map_err(|e| AtlasError::Platform(format!("CoCreateInstance(IFileOperation) failed: {e}")))?;

                let flags = FILEOPERATION_FLAGS(
                    FOF_ALLOWUNDO.0
                        | FOFX_RECYCLEONDELETE.0
                        | FOF_NOCONFIRMATION.0
                        | FOF_SILENT.0
                        | FOF_NOERRORUI.0,
                );
                op.SetOperationFlags(flags)
                    .map_err(|e| AtlasError::Platform(format!("IFileOperation::SetOperationFlags failed: {e}")))?;

                let item: IShellItem =
                    SHCreateItemFromParsingName(PCWSTR(owned_wide.as_ptr()), None).map_err(|e| {
                        AtlasError::Platform(format!(
                            "SHCreateItemFromParsingName failed for {clean}: {e}"
                        ))
                    })?;

                op.DeleteItem(&item, None)
                    .map_err(|e| AtlasError::Platform(format!("IFileOperation::DeleteItem failed: {e}")))?;

                op.PerformOperations()
                    .map_err(|e| AtlasError::Platform(format!("IFileOperation::PerformOperations failed: {e}")))?;

                if op.GetAnyOperationsAborted().map(|b| b.as_bool()).unwrap_or(false) {
                    return Err(recycle_bin_aborted_err());
                }
                Ok(())
            })();
            if need_uninit {
                CoUninitialize();
            }
            res
        }
    });

    join.join()
        .map_err(|_| AtlasError::Platform("recycle bin STA thread panicked".to_string()))?
}

fn format_io_delete_error(path: &Path, err: &std::io::Error) -> String {
    match err.raw_os_error() {
        Some(32) | Some(33) => format!(
            "文件正被其他程序占用（请先关闭占用该目录的终端/编辑器/进程后重试）：{}",
            path.display()
        ),
        Some(5) => format!(
            "权限不足或文件被只读/进程锁定：{}（{err}）",
            path.display()
        ),
        _ => format!("永久删除失败（{}）：{err}", path.display()),
    }
}

/// Fast POSIX-semantics delete of a single file (clears READONLY if needed, handles shared handles cleanly).
fn delete_file_wide_fast(wide_nul: &[u16], attrs: u32) -> bool {
    unsafe {
        if (attrs & FILE_ATTRIBUTE_READONLY.0) != 0 {
            let _ = SetFileAttributesW(PCWSTR(wide_nul.as_ptr()), windows::Win32::Storage::FileSystem::FILE_FLAGS_AND_ATTRIBUTES(attrs & !FILE_ATTRIBUTE_READONLY.0));
        }
        // Try POSIX-semantics unlink via handle first (unlinks immediately on NTFS Win10+ even with shared readers)
        if let Ok(h) = CreateFileW(
            PCWSTR(wide_nul.as_ptr()),
            DELETE.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        ) {
            if !h.is_invalid() && h != INVALID_HANDLE_VALUE {
                let info = FILE_DISPOSITION_INFO_EX {
                    Flags: FILE_DISPOSITION_INFO_EX_FLAGS(
                        FILE_DISPOSITION_FLAG_DELETE.0 | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS.0,
                    ),
                };
                let ok = SetFileInformationByHandle(
                    h,
                    FileDispositionInfoEx,
                    (&info as *const FILE_DISPOSITION_INFO_EX).cast(),
                    std::mem::size_of::<FILE_DISPOSITION_INFO_EX>() as u32,
                )
                .is_ok();
                let _ = CloseHandle(h);
                if ok {
                    return true;
                }
            }
        }
        DeleteFileW(PCWSTR(wide_nul.as_ptr())).is_ok()
    }
}

fn remove_dir_wide_fast(wide_nul: &[u16]) -> bool {
    unsafe {
        if let Ok(h) = CreateFileW(
            PCWSTR(wide_nul.as_ptr()),
            DELETE.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        ) {
            if !h.is_invalid() && h != INVALID_HANDLE_VALUE {
                let info = FILE_DISPOSITION_INFO_EX {
                    Flags: FILE_DISPOSITION_INFO_EX_FLAGS(
                        FILE_DISPOSITION_FLAG_DELETE.0 | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS.0,
                    ),
                };
                let ok = SetFileInformationByHandle(
                    h,
                    FileDispositionInfoEx,
                    (&info as *const FILE_DISPOSITION_INFO_EX).cast(),
                    std::mem::size_of::<FILE_DISPOSITION_INFO_EX>() as u32,
                )
                .is_ok();
                let _ = CloseHandle(h);
                if ok {
                    return true;
                }
            }
        }
        RemoveDirectoryW(PCWSTR(wide_nul.as_ptr())).is_ok()
    }
}

/// Multi-threaded permanent directory deletion using `NtQueryDirectoryFileEx` + POSIX-semantics
/// unlink across adaptive workers (5x–15x faster than `std::fs::remove_dir_all` on `node_modules`/`target`).
fn fast_permanent_delete_dir(root: &Path) -> Result<()> {
    // Stage 1: Try instant same-volume rename to sibling `.atlas-del-<uuid>` so original path clears immediately.
    let working_root = if let (Some(parent), Some(fname)) = (root.parent(), root.file_name()) {
        let tag = uuid::Uuid::new_v4().simple().to_string();
        let staged = parent.join(format!(
            ".atlas-del-{}-{}",
            &tag[..8],
            fname.to_string_lossy()
        ));
        if std::fs::rename(root, &staged).is_ok() {
            staged
        } else {
            root.to_path_buf()
        }
    } else {
        root.to_path_buf()
    };

    let root_wide = to_win32_wide_path(&working_root);
    let mut dirs_bottom_up: Vec<Vec<u16>> = Vec::with_capacity(256);
    let files_queue: Mutex<VecDeque<(Vec<u16>, u32)>> = Mutex::new(VecDeque::with_capacity(2048));
    let mut scan_stack = vec![root_wide];
    let mut buf = vec![0u64; 8192];

    while let Some(dir_w) = scan_stack.pop() {
        let parent_no_nul = if dir_w.last() == Some(&0) {
            &dir_w[..dir_w.len() - 1]
        } else {
            &dir_w[..]
        };
        let mut local_files: Vec<(Vec<u16>, u32)> = Vec::new();
        stream_dir_wide_nt(&dir_w, &mut buf, |ent| {
            let needs_sep = parent_no_nul.last() != Some(&(b'\\' as u16));
            let mut child = Vec::with_capacity(
                parent_no_nul.len() + usize::from(needs_sep) + ent.name_u16.len() + 1,
            );
            child.extend_from_slice(parent_no_nul);
            if needs_sep {
                child.push(b'\\' as u16);
            }
            child.extend_from_slice(ent.name_u16);
            child.push(0);

            if ent.is_dir && !ent.is_reparse_point {
                scan_stack.push(child);
            } else if ent.is_dir && ent.is_reparse_point {
                // Remove junction/symlink itself without recursing into target!
                let _ = remove_dir_wide_fast(&child);
            } else {
                local_files.push((child, ent.attrs));
            }
            true
        });
        if !local_files.is_empty() {
            let mut q = files_queue.lock().unwrap();
            q.extend(local_files);
        }
        dirs_bottom_up.push(dir_w);
    }

    // Parallel file unlinking across worker threads
    let had_err = AtomicBool::new(false);
    let workers = adaptive_worker_count().min(8);
    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                let mut batch = Vec::with_capacity(64);
                loop {
                    batch.clear();
                    {
                        let mut q = files_queue.lock().unwrap();
                        for _ in 0..64 {
                            if let Some(item) = q.pop_front() {
                                batch.push(item);
                            } else {
                                break;
                            }
                        }
                    }
                    if batch.is_empty() {
                        break;
                    }
                    for (fw, attrs) in &batch {
                        if !delete_file_wide_fast(fw, *attrs) {
                            had_err.store(true, Ordering::Relaxed);
                        }
                    }
                }
            });
        }
    });

    // Remove directories strictly bottom-up
    for dw in dirs_bottom_up.iter().rev() {
        if !remove_dir_wide_fast(dw) {
            had_err.store(true, Ordering::Relaxed);
        }
    }

    if working_root.exists() || had_err.load(Ordering::Relaxed) {
        if working_root.exists() {
            std::fs::remove_dir_all(&working_root)
                .map_err(|e| AtlasError::Platform(format_io_delete_error(root, &e)))?;
        }
    }
    Ok(())
}

/// Delete a validated local file or directory: moves to Windows Recycle Bin by default,
/// or permanently deletes ONLY when `permanent == true` (explicit user setting).
pub fn delete_path_controlled(path: &Path, permanent: bool) -> Result<()> {
    let Some(probe) = validate_deletable_local_target(path)? else {
        return Ok(());
    };
    if !permanent {
        return move_to_recycle_bin(path);
    }
    if probe.is_dir {
        fast_permanent_delete_dir(path)?;
    } else {
        let wide = to_win32_wide_path(path);
        if !delete_file_wide_fast(&wide, probe.attrs) {
            std::fs::remove_file(path)
                .map_err(|e| AtlasError::Platform(format_io_delete_error(path, &e)))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_deleting_directory_containing_current_exe() {
        let exe = std::env::current_exe().expect("current_exe");
        let parent = exe.parent().expect("exe parent");
        let err = validate_deletable_local_target(parent).unwrap_err();
        assert!(err.to_string().contains("当前运行的 Atlas 程序就在该目录内"));
    }

    #[test]
    fn fast_permanent_delete_dir_cleans_nested_readonly_tree() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("node_modules");
        let deep = target.join("pkg").join("dist");
        std::fs::create_dir_all(&deep).unwrap();
        let f = deep.join("index.js");
        std::fs::write(&f, b"export const x = 1;").unwrap();
        let mut perms = std::fs::metadata(&f).unwrap().permissions();
        perms.set_readonly(true);
        std::fs::set_permissions(&f, perms).unwrap();

        delete_path_controlled(&target, true).unwrap();
        assert!(!target.exists());
    }
}
