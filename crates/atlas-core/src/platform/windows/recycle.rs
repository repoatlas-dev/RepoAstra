use crate::error::{AtlasError, Result};
use crate::maintenance::whitelist::{
    collect_security_path_candidates, is_hard_protected_path, is_whitelisted_in_slice,
    lexical_normalize_windows_key, try_list_whitelist, validate_supported_delete_path_syntax,
};
use crate::model::LocationState;
use crate::platform::path::to_win32_wide_path;
use crate::platform::windows::fast_walk::{adaptive_worker_count, stream_dir_wide_nt};
use crate::platform::windows::fs::probe_location;
use crate::warmup_cache::WhitelistEntry;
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

fn is_dangerous_root_key(norm: &str) -> bool {
    if norm.is_empty() || norm.len() <= 2 {
        return true;
    }
    if norm.starts_with(r"\\") {
        let parts: Vec<&str> = norm.trim_start_matches('\\').split('\\').collect();
        if parts.len() <= 2 {
            return true;
        }
    }

    let mut dangerous: Vec<String> = vec![
        r"c:\windows".to_string(),
        r"c:\program files".to_string(),
        r"c:\program files (x86)".to_string(),
        r"c:\users".to_string(),
        r"c:\programdata".to_string(),
    ];
    for var in [
        "USERPROFILE",
        "SystemRoot",
        "WINDIR",
        "ProgramFiles",
        "ProgramFiles(x86)",
        "ProgramData",
    ] {
        if let Ok(v) = std::env::var(var) {
            let k = lexical_normalize_windows_key(&v);
            if !k.is_empty() {
                dangerous.push(k);
            }
        }
    }
    if let Ok(sys_drv) = std::env::var("SystemDrive") {
        let k = lexical_normalize_windows_key(&format!(r"{sys_drv}\Users"));
        if !k.is_empty() {
            dangerous.push(k);
        }
    }

    dangerous
        .iter()
        .any(|d| norm == d || d.starts_with(&format!(r"{norm}\")))
}

pub fn is_dangerous_root_path(path: &Path) -> bool {
    let raw = path.to_string_lossy();
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return true;
    }
    // Check raw lexical form first AND all Win32 canonical forms (defeats `..`, 8.3, `subst`, junctions).
    let candidates = collect_security_path_candidates(path);
    if candidates.is_empty() {
        return true;
    }
    candidates.iter().any(|c| is_dangerous_root_key(c))
}

pub fn is_current_exe_inside(path: &Path) -> bool {
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let target_candidates = collect_security_path_candidates(path);
    let exe_candidates = collect_security_path_candidates(&exe);
    if target_candidates.is_empty() || exe_candidates.is_empty() {
        return false;
    }
    target_candidates.iter().any(|t| {
        exe_candidates
            .iter()
            .any(|e| e == t || e.starts_with(&format!(r"{t}\")))
    })
}

/// Unlink ONLY the reparse point / junction / symlink entry itself via `FILE_FLAG_OPEN_REPARSE_POINT`,
/// guaranteed NEVER to traverse into or modify the target volume/directory/file.
fn unlink_reparse_point_only(path: &Path, is_dir: bool, attrs: u32) -> Result<()> {
    let wide = to_win32_wide_path(path);
    let ok = if is_dir {
        remove_dir_wide_fast(&wide)
    } else {
        delete_file_wide_fast(&wide, attrs)
    };
    if ok {
        Ok(())
    } else {
        let err = std::io::Error::last_os_error();
        Err(AtlasError::Platform(format!(
            "安全摘除联接点/符号链接本身失败（未触碰目标盘）：{}（{err}）",
            path.display()
        )))
    }
}

#[derive(Debug)]
enum ValidatedDeleteTarget {
    Missing,
    LocalNormal(crate::platform::windows::fs::ProbeResult),
    ReparseLinkOnly(crate::platform::windows::fs::ProbeResult),
}

/// Normalize path for `SHCreateItemFromParsingName` without corrupting `\\?\UNC\server\share`.
fn win32_shell_parsing_path(path: &Path) -> String {
    let raw = path.to_string_lossy().replace('/', "\\");
    if raw
        .as_bytes()
        .get(..8)
        .is_some_and(|b| b.eq_ignore_ascii_case(br"\\?\UNC\"))
    {
        format!(r"\\{}", &raw[8..])
    } else if let Some(rest) = raw.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        raw
    }
}

/// Structural Ollama store detectors enforced right inside the unified Single Delete Gate (P0-02).
/// Protects custom `OLLAMA_MODELS` roots, `manifests`/`manifests-v2` subtrees, `blobs/` directories,
/// and any ancestor directory containing them, while allowing live DAG-verified individual blob files.
fn is_ollama_models_root(p: &Path) -> bool {
    p.join("blobs").is_dir()
        && (p.join("manifests").is_dir() || p.join("manifests-v2").is_dir())
}

fn is_ollama_blobs_dir(p: &Path) -> bool {
    let is_blobs = p
        .file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case("blobs"));
    is_blobs
        && p.parent().is_some_and(|root| {
            root.join("manifests").is_dir() || root.join("manifests-v2").is_dir()
        })
}

fn is_ollama_manifests_subtree(p: &Path) -> bool {
    for anc in p.ancestors() {
        let is_manifests = anc
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|n| {
                n.eq_ignore_ascii_case("manifests") || n.eq_ignore_ascii_case("manifests-v2")
            });
        if is_manifests && anc.parent().is_some_and(|root| root.join("blobs").is_dir()) {
            return true;
        }
    }
    false
}

fn is_ollama_blob_file(p: &Path) -> bool {
    p.parent().is_some_and(is_ollama_blobs_dir)
}

fn ollama_structural_container_reason(p: &Path) -> Option<&'static str> {
    if is_ollama_models_root(p) {
        return Some("Ollama 模型根目录受 DAG 结构保护，禁止整目录删除");
    }
    if is_ollama_blobs_dir(p) {
        return Some("Ollama blobs 目录受 DAG 结构保护，禁止整目录删除");
    }
    if is_ollama_manifests_subtree(p) {
        return Some("Ollama manifests 清单子树受保护，禁止删除");
    }
    None
}

/// Side-effect-free recursive preflight check for directory deletion (both Recycle Bin & permanent).
/// Inspects every nested file, directory, and reparse entry BEFORE modifying or renaming anything.
/// Enforces full hardcoded red-lines, optional user whitelist entries, structural Ollama container/DAG
/// protection, cloud placeholder rejection, unknown reparse point rejection, and fail-closed enumeration.
fn preflight_verify_directory_tree(
    root: &Path,
    whitelist_entries: Option<&[WhitelistEntry]>,
) -> Result<()> {
    if let Some(reason) = ollama_structural_container_reason(root) {
        return Err(AtlasError::InvalidArgument(format!(
            "安全红线拦截（{reason}）：{}",
            root.display()
        )));
    }
    let mut stack: Vec<(PathBuf, Vec<u16>)> = vec![(root.to_path_buf(), to_win32_wide_path(root))];
    let mut buf = vec![0u64; 8192];

    while let Some((dir_path, dir_wide)) = stack.pop() {
        let mut violation: Option<String> = None;
        let mut child_dirs: Vec<(PathBuf, Vec<u16>)> = Vec::new();
        let parent_no_nul = if dir_wide.last() == Some(&0) {
            &dir_wide[..dir_wide.len() - 1]
        } else {
            &dir_wide[..]
        };

        let enum_ok = stream_dir_wide_nt(&dir_wide, &mut buf, |ent| {
            if ent.is_cloud_placeholder {
                violation = Some(format!(
                    "目录内包含云端占位文件（已中止，未修改任何文件）：{}",
                    dir_path.join(String::from_utf16_lossy(ent.name_u16)).display()
                ));
                return false;
            }

            let name = String::from_utf16_lossy(ent.name_u16);
            let child_path = dir_path.join(&name);

            if ent.is_reparse_point && !ent.is_symlink_or_junction {
                violation = Some(format!(
                    "目录内包含未知类型的重解析点（tag=0x{:08X}，已中止）：{}",
                    ent.reparse_tag,
                    child_path.display()
                ));
                return false;
            }

            // Check full hardcoded red-lines on the child's own lexical/canonical path.
            // For symlinks/junctions, check the link's own lexical path (and NEVER recurse into target).
            if ent.is_reparse_point {
                let link_key = lexical_normalize_windows_key(&child_path.to_string_lossy());
                if !link_key.is_empty() {
                    if let Some(entries) = whitelist_entries {
                        if is_whitelisted_in_slice(entries, &child_path.to_string_lossy()) {
                            violation = Some(format!(
                                "白名单保护拒绝删除目录内的受保护链接：{}",
                                child_path.display()
                            ));
                            return false;
                        }
                    }
                }
                // Do not traverse into symlink/junction target.
                return true;
            }

            if let Some(reason) = is_hard_protected_path(&child_path) {
                violation = Some(format!(
                    "安全红线拦截目录内受保护项（{reason}，已中止且未删除任何文件）：{}",
                    child_path.display()
                ));
                return false;
            }
            if let Some(reason) = ollama_structural_container_reason(&child_path) {
                violation = Some(format!(
                    "安全红线拦截目录内受保护的 Ollama 模型结构（{reason}，已中止且未删除任何文件）：{}",
                    child_path.display()
                ));
                return false;
            }
            if !ent.is_dir && is_ollama_blob_file(&child_path) {
                violation = Some(format!(
                    "安全红线拦截目录内 Ollama blob（禁止绕过单文件 DAG 复核批量删除）：{}",
                    child_path.display()
                ));
                return false;
            }
            if let Some(entries) = whitelist_entries {
                if is_whitelisted_in_slice(entries, &child_path.to_string_lossy()) {
                    violation = Some(format!(
                        "白名单保护拦截目录内受保护项（已中止且未删除任何文件）：{}",
                        child_path.display()
                    ));
                    return false;
                }
            }

            if ent.is_dir {
                let needs_sep = parent_no_nul.last() != Some(&(b'\\' as u16));
                let mut child_wide = Vec::with_capacity(
                    parent_no_nul.len() + usize::from(needs_sep) + ent.name_u16.len() + 1,
                );
                child_wide.extend_from_slice(parent_no_nul);
                if needs_sep {
                    child_wide.push(b'\\' as u16);
                }
                child_wide.extend_from_slice(ent.name_u16);
                child_wide.push(0);
                child_dirs.push((child_path, child_wide));
            }
            true
        });

        if let Some(msg) = violation {
            return Err(AtlasError::InvalidArgument(msg));
        }
        if !enum_ok {
            return Err(AtlasError::Platform(format!(
                "安全预检中止：无法完整枚举目录内容（已拒绝删除）：{}",
                dir_path.display()
            )));
        }
        stack.extend(child_dirs);
    }

    Ok(())
}

/// Unified Single Delete Gate enforced on EVERY deletion path in `recycle.rs`:
/// 1. Strict local absolute path syntax (rejects ADS, `\\.\`, `\??\`, drive-relative, UNC/WSL)
/// 2. Dangerous OS/drive/user root check (canonicalized)
/// 3. Running executable self-protection check (canonicalized)
/// 4. Global hardcoded red-line check (including `..`, 8.3, `*.vhdx`/`*.vhd`, LM Studio `backends`,
///    `state.vscdb`, symlink target resolution, and ancestor directory penetration guard)
/// 5. Optional user Whitelist check (fail-closed DB read + bidirectional exact/descendant/ancestor guard)
/// 6. Cloud placeholder fail-closed rejection (never hydrate or delete OneDrive/iCloud stubs)
/// 7. Reparse Point / Junction separation: symlinks & junctions are marked `ReparseLinkOnly` so
///    callers unlink ONLY the link itself and NEVER traverse into the target directory/volume;
///    unknown reparse tags fail closed.
/// 8. Full side-effect-free recursive preflight check on directories BEFORE any mutation.
fn validate_deletable_target_gated(
    path: &Path,
    atlas_db_path: Option<&Path>,
) -> Result<ValidatedDeleteTarget> {
    if let Some(reason) = validate_supported_delete_path_syntax(path) {
        return Err(AtlasError::InvalidArgument(format!(
            "安全拒绝（{reason}）：{}",
            path.display()
        )));
    }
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
    if let Some(reason) = is_hard_protected_path(path) {
        return Err(AtlasError::InvalidArgument(format!(
            "安全红线拒绝删除（{reason}）：{}",
            path.display()
        )));
    }
    let whitelist_entries: Option<Vec<WhitelistEntry>> = if let Some(db_path) = atlas_db_path {
        let entries = try_list_whitelist(db_path).map_err(|e| {
            AtlasError::Platform(format!(
                "白名单数据库读取失败，已按安全原则拒绝删除（fail-closed）：{e}"
            ))
        })?;
        if is_whitelisted_in_slice(&entries, &path.to_string_lossy()) {
            return Err(AtlasError::InvalidArgument(format!(
                "白名单保护拒绝删除（含祖先目录穿透防护）：{}",
                path.display()
            )));
        }
        Some(entries)
    } else {
        None
    };

    let probe = probe_location(path, false);
    if probe.state == LocationState::Missing {
        return Ok(ValidatedDeleteTarget::Missing);
    }
    if probe.is_cloud_placeholder || probe.state == LocationState::Offline {
        return Err(AtlasError::InvalidArgument(format!(
            "跳过云端占位文件（未下载到本地）：{}",
            path.display()
        )));
    }
    if probe.is_reparse_point {
        if probe.is_symlink_or_junction {
            return Ok(ValidatedDeleteTarget::ReparseLinkOnly(probe));
        }
        return Err(AtlasError::InvalidArgument(format!(
            "安全拒绝：跳过未知类型的重解析点（tag=0x{:08X}）：{}",
            probe.reparse_tag,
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
    if probe.is_dir {
        let canon = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        if let Some(reason) = ollama_structural_container_reason(path)
            .or_else(|| ollama_structural_container_reason(&canon))
        {
            return Err(AtlasError::InvalidArgument(format!(
                "安全红线拒绝删除（{reason}）：{}",
                path.display()
            )));
        }
        preflight_verify_directory_tree(path, whitelist_entries.as_deref())?;
    } else {
        // Single-file structural Ollama protection (P0-02):
        // - Files inside `manifests/` / `manifests-v2/` are ALWAYS blocked.
        // - Individual files inside `blobs/` MUST pass live Ollama DAG re-verification right here!
        let canon = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        if is_ollama_manifests_subtree(path) || is_ollama_manifests_subtree(&canon) {
            return Err(AtlasError::InvalidArgument(format!(
                "安全红线拒绝删除 Ollama 清单文件：{}",
                path.display()
            )));
        }
        if is_ollama_blob_file(path) || is_ollama_blob_file(&canon) {
            crate::maintenance::ai_storage::reverify_ollama_cleanup_file(&canon).map_err(|e| {
                AtlasError::InvalidArgument(format!(
                    "安全复核拦截（Ollama 模型清单已变更或无法证明孤儿）：{e}"
                ))
            })?;
        }
    }
    Ok(ValidatedDeleteTarget::LocalNormal(probe))
}

/// Public validation entry point for checking whether `path` passes the Single Delete Gate
/// (hardcoded red-lines + optional user whitelist + cloud/root/self-exe guards).
pub fn validate_delete_gate(path: &Path, atlas_db_path: Option<&Path>) -> Result<()> {
    let _ = validate_deletable_target_gated(path, atlas_db_path)?;
    Ok(())
}

fn recycle_bin_aborted_err() -> AtlasError {
    AtlasError::Platform(
        "回收站中止了删除：目录内可能有文件正被其他进程占用，或体积超出 Windows 回收站容量上限（大体积构建缓存可在单次确认时改用永久删除重试）"
            .to_string(),
    )
}

/// Move a batch of already-validated local paths to the Windows Recycle Bin in ONE single STA
/// thread and ONE `IFileOperation` session (5x–15x faster than per-item COM startup).
/// Reparse points / junctions in the batch unlink ONLY the link itself without touching targets.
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
        match validate_deletable_target_gated(p, None) {
            Ok(ValidatedDeleteTarget::Missing) => results[idx] = Some(Ok(())),
            Ok(ValidatedDeleteTarget::ReparseLinkOnly(probe)) => {
                results[idx] = Some(unlink_reparse_point_only(p, probe.is_dir, probe.attrs));
            }
            Ok(ValidatedDeleteTarget::LocalNormal(_)) => {
                let clean = win32_shell_parsing_path(p);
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
                            AtlasError::Platform(format!(
                                "CoCreateInstance(IFileOperation) failed: {e}"
                            ))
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
                        AtlasError::Platform(format!(
                            "IFileOperation::PerformOperations failed: {e}"
                        ))
                    })?;
                    let aborted = op
                        .GetAnyOperationsAborted()
                        .map_err(|e| {
                            AtlasError::Platform(format!(
                                "IFileOperation::GetAnyOperationsAborted failed: {e}"
                            ))
                        })?
                        .as_bool();
                    if aborted {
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
/// Reparse points / junctions unlink ONLY the link itself without traversing into targets.
/// NEVER falls back to permanent `remove_dir_all`.
pub fn move_to_recycle_bin(path: &Path) -> Result<()> {
    move_to_recycle_bin_inner(path, None)
}

fn move_to_recycle_bin_inner(path: &Path, atlas_db_path: Option<&Path>) -> Result<()> {
    match validate_deletable_target_gated(path, atlas_db_path)? {
        ValidatedDeleteTarget::Missing => return Ok(()),
        ValidatedDeleteTarget::ReparseLinkOnly(probe) => {
            return unlink_reparse_point_only(path, probe.is_dir, probe.attrs);
        }
        ValidatedDeleteTarget::LocalNormal(_) => {}
    }

    // `SHCreateItemFromParsingName` expects a standard Win32 path without `\\?\` when under MAX_PATH,
    // and handles standard canonical local paths cleanly.
    let clean = win32_shell_parsing_path(path);
    let owned_wide: Vec<u16> = clean.encode_utf16().chain(std::iter::once(0)).collect();

    let join = std::thread::spawn(move || -> Result<()> {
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

                let item: IShellItem =
                    SHCreateItemFromParsingName(PCWSTR(owned_wide.as_ptr()), None).map_err(|e| {
                        AtlasError::Platform(format!(
                            "SHCreateItemFromParsingName failed for {clean}: {e}"
                        ))
                    })?;

                op.DeleteItem(&item, None).map_err(|e| {
                    AtlasError::Platform(format!("IFileOperation::DeleteItem failed: {e}"))
                })?;

                op.PerformOperations().map_err(|e| {
                    AtlasError::Platform(format!("IFileOperation::PerformOperations failed: {e}"))
                })?;

                let aborted = op
                    .GetAnyOperationsAborted()
                    .map_err(|e| {
                        AtlasError::Platform(format!(
                            "IFileOperation::GetAnyOperationsAborted failed: {e}"
                        ))
                    })?
                    .as_bool();
                if aborted {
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
            let _ = SetFileAttributesW(
                PCWSTR(wide_nul.as_ptr()),
                windows::Win32::Storage::FileSystem::FILE_FLAGS_AND_ATTRIBUTES(
                    attrs & !FILE_ATTRIBUTE_READONLY.0,
                ),
            );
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

fn is_forbidden_nested_leaf_u16(name_u16: &[u16]) -> bool {
    let lower = String::from_utf16_lossy(name_u16).to_ascii_lowercase();
    let base = lower.split(':').next().unwrap_or(&lower);
    base.ends_with(".vhdx")
        || base.ends_with(".vhd")
        || matches!(
            base,
            "state.vscdb" | "state.vscdb-wal" | "state.vscdb-shm" | "state.vscdb-journal"
        )
}

/// Multi-threaded permanent directory deletion using `NtQueryDirectoryFileEx` + POSIX-semantics
/// unlink across adaptive workers (5x–15x faster than `std::fs::remove_dir_all` on `node_modules`/`target`).
///
/// Safety guarantees:
/// - Caller already ran full side-effect-free `preflight_verify_directory_tree`.
/// - Re-verifies root identity & non-reparse status after staging rename, and aborts BEFORE
///   deleting a single file if any newly appearing protected/cloud/unknown-reparse entry or
///   enumeration error occurs during the walk.
/// - For nested symlinks/junctions, unlinks ONLY the reparse point itself (NEVER descends into target).
/// - NEVER falls back to blind `std::fs::remove_dir_all`; rolls back staging rename on failure.
fn fast_permanent_delete_dir(root: &Path) -> Result<()> {
    // Stage 1: Try instant same-volume rename to sibling `.atlas-del-<uuid>` so original path clears immediately.
    let (working_root, was_renamed) =
        if let (Some(parent), Some(fname)) = (root.parent(), root.file_name()) {
            let tag = uuid::Uuid::new_v4().simple().to_string();
            let staged = parent.join(format!(
                ".atlas-del-{}-{}",
                &tag[..12],
                fname.to_string_lossy()
            ));
            if std::fs::rename(root, &staged).is_ok() {
                (staged, true)
            } else {
                (root.to_path_buf(), false)
            }
        } else {
            (root.to_path_buf(), false)
        };

    // Re-verify working root is still a non-reparse local directory after staging (anti-TOCTOU).
    let root_probe = probe_location(&working_root, false);
    if root_probe.state != LocationState::Present
        || !root_probe.is_dir
        || root_probe.is_reparse_point
        || root_probe.is_cloud_placeholder
    {
        if was_renamed && working_root.exists() && !root.exists() {
            let _ = std::fs::rename(&working_root, root);
        }
        return Err(AtlasError::InvalidArgument(format!(
            "安全校验中止：删除前目录身份发生变化或变为重解析点/云占位：{}",
            root.display()
        )));
    }

    let root_wide = to_win32_wide_path(&working_root);
    let mut dirs_bottom_up: Vec<Vec<u16>> = Vec::with_capacity(256);
    let mut nested_reparse_links: Vec<(Vec<u16>, bool, u32)> = Vec::new();
    let files_queue: Mutex<VecDeque<(Vec<u16>, u32)>> = Mutex::new(VecDeque::with_capacity(2048));
    let mut scan_stack = vec![(working_root.clone(), root_wide)];
    let mut buf = vec![0u64; 8192];
    let mut abort_reason: Option<String> = None;

    while let Some((dir_path, dir_w)) = scan_stack.pop() {
        let parent_no_nul = if dir_w.last() == Some(&0) {
            &dir_w[..dir_w.len() - 1]
        } else {
            &dir_w[..]
        };
        let mut local_files: Vec<(Vec<u16>, u32)> = Vec::new();
        let enum_ok = stream_dir_wide_nt(&dir_w, &mut buf, |ent| {
            // Hard-stop on cloud placeholders: NEVER hydrate or delete!
            if ent.is_cloud_placeholder {
                abort_reason = Some("目录内包含云端占位文件（已中止且未删除任何文件）".to_string());
                return false;
            }
            // Hard-stop on forbidden nested virtual disks / live IDE state DBs or red-line names!
            if !ent.is_dir && is_forbidden_nested_leaf_u16(ent.name_u16) {
                abort_reason = Some("目录内包含受红线保护的虚拟磁盘或 state.vscdb".to_string());
                return false;
            }

            let name_str = String::from_utf16_lossy(ent.name_u16);
            let child_path = dir_path.join(&name_str);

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

            if ent.is_reparse_point {
                if ent.is_symlink_or_junction {
                    // Defer unlinking until entire tree scan passes with zero violations!
                    nested_reparse_links.push((child, ent.is_dir, ent.attrs));
                } else {
                    abort_reason = Some("目录内包含未知类型的重解析点（已中止）".to_string());
                    return false;
                }
            } else {
                if let Some(reason) = is_hard_protected_path(&child_path) {
                    abort_reason = Some(format!("{reason}: {}", child_path.display()));
                    return false;
                }
                if ent.is_dir {
                    scan_stack.push((child_path, child));
                } else {
                    local_files.push((child, ent.attrs));
                }
            }
            true
        });

        if !enum_ok && abort_reason.is_none() {
            abort_reason = Some(format!(
                "无法完整枚举目录内容：{}",
                dir_path.display()
            ));
        }
        if abort_reason.is_some() {
            break;
        }

        if !local_files.is_empty() {
            let mut q = files_queue.lock().unwrap();
            q.extend(local_files);
        }
        dirs_bottom_up.push(dir_w);
    }

    // Abort BEFORE unlinking ANY file or nested junction if ANY safety violation occurred!
    if let Some(reason) = abort_reason {
        if was_renamed && working_root.exists() && !root.exists() {
            let _ = std::fs::rename(&working_root, root);
        }
        return Err(AtlasError::InvalidArgument(format!(
            "安全保护拦截（{reason}）：{}",
            root.display()
        )));
    }

    // Now safe to unlink nested reparse points (link itself ONLY, never target)
    let had_err = AtomicBool::new(false);
    for (link_w, is_dir, attrs) in &nested_reparse_links {
        let ok = if *is_dir {
            remove_dir_wide_fast(link_w)
        } else {
            delete_file_wide_fast(link_w, *attrs)
        };
        if !ok {
            had_err.store(true, Ordering::Relaxed);
        }
    }

    // Parallel file unlinking across worker threads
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
        if was_renamed && working_root.exists() && !root.exists() {
            let _ = std::fs::rename(&working_root, root);
        }
        if working_root.exists() || root.exists() {
            let err = std::io::Error::last_os_error();
            return Err(AtlasError::Platform(format_io_delete_error(root, &err)));
        }
    }
    Ok(())
}

/// Single Delete Gate with optional user-whitelist DB enforcement.
/// - Enforces all hardcoded red-lines, ancestor penetration protection, cloud placeholder checks,
///   and (when `atlas_db_path` is `Some`) bidirectional user whitelist checks.
/// - Moves to Windows Recycle Bin by default, or permanently deletes ONLY when `permanent == true`.
/// - On Symlinks/Junctions, unlinks ONLY the reparse point itself and NEVER traverses into target.
pub fn delete_path_guarded(
    atlas_db_path: Option<&Path>,
    path: &Path,
    permanent: bool,
) -> Result<()> {
    let probe = match validate_deletable_target_gated(path, atlas_db_path)? {
        ValidatedDeleteTarget::Missing => return Ok(()),
        ValidatedDeleteTarget::ReparseLinkOnly(p) => {
            return unlink_reparse_point_only(path, p.is_dir, p.attrs);
        }
        ValidatedDeleteTarget::LocalNormal(p) => p,
    };

    if !permanent {
        return move_to_recycle_bin_inner(path, atlas_db_path);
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

/// Delete a validated local file or directory: moves to Windows Recycle Bin by default,
/// or permanently deletes ONLY when `permanent == true` (explicit user setting).
/// Always enforces the unified hardcoded red-line & reparse-point Single Delete Gate.
pub fn delete_path_controlled(path: &Path, permanent: bool) -> Result<()> {
    delete_path_guarded(None, path, permanent)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_deleting_directory_containing_current_exe() {
        let exe = std::env::current_exe().expect("current_exe");
        let parent = exe.parent().expect("exe parent");
        let err = validate_deletable_target_gated(parent, None).unwrap_err();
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
