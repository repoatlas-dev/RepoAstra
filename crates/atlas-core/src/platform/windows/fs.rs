use crate::error::{AtlasError, Result};
use crate::model::{FileIdentity, LocationState};
use crate::platform::path::{
    display_from_verbatim_u16, is_strict_descendant_verbatim_u16, is_wsl_unc_path,
    to_win32_wide_path,
};
use sha2::{Digest, Sha256};
use std::ffi::OsString;
use std::fs::File;
use std::io::Read;
use std::mem::size_of;
use std::os::windows::ffi::OsStringExt;
use std::os::windows::io::FromRawHandle;
use std::path::Path;
use windows::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_FILES,
    ERROR_NOT_READY, ERROR_PATH_NOT_FOUND, ERROR_SHARING_VIOLATION, HANDLE, INVALID_HANDLE_VALUE,
};
use windows::Win32::Storage::CloudFilters::{
    CF_PLACEHOLDER_STATE, CF_PLACEHOLDER_STATE_INVALID, CF_PLACEHOLDER_STATE_NO_STATES,
    CF_PLACEHOLDER_STATE_PARTIAL, CF_PLACEHOLDER_STATE_PARTIALLY_ON_DISK,
    CF_PLACEHOLDER_STATE_PLACEHOLDER, CfGetPlaceholderStateFromAttributeTag,
};
use windows::Win32::Storage::FileSystem::{
    CREATE_NEW, CreateFileW, DELETE, FILE_ATTRIBUTE_COMPRESSED, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_OFFLINE, FILE_ATTRIBUTE_READONLY,
    FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS, FILE_ATTRIBUTE_RECALL_ON_OPEN,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_SPARSE_FILE, FILE_ATTRIBUTE_TAG_INFO,
    FILE_BASIC_INFO, FILE_COMPRESSION_INFO, FILE_DISPOSITION_INFO, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_ID_INFO,
    FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES, FILE_RENAME_INFO, FILE_SHARE_DELETE,
    FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_STANDARD_INFO, FILE_WRITE_ATTRIBUTES,
    FINDEX_INFO_LEVELS, FINDEX_SEARCH_OPS, FIND_FIRST_EX_FLAGS, FIND_FIRST_EX_LARGE_FETCH,
    FileAttributeTagInfo, FileBasicInfo, FileCompressionInfo, FileDispositionInfo, FileIdInfo,
    FileRenameInfo, FileStandardInfo, FindClose, FindFirstFileExW, FindNextFileW,
    GetFileAttributesW, GetFileInformationByHandleEx, GetFinalPathNameByHandleW,
    INVALID_FILE_ATTRIBUTES, OPEN_EXISTING, SetFileInformationByHandle, VOLUME_NAME_DOS,
    VOLUME_NAME_GUID, WIN32_FIND_DATAW,
};
use windows::core::PCWSTR;

pub const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;
pub const IO_REPARSE_TAG_SYMLINK: u32 = 0xA000_000C;
const IO_REPARSE_TAG_CLOUD_BASE: u32 = 0x9000_001A;
const IO_REPARSE_TAG_CLOUD_MASK: u32 = 0x0000_F000;

struct OwnedHandle(HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() && self.0 != HANDLE::default() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

/// Result of non-hydrating Win32 location probing.
#[derive(Debug, Clone)]
pub struct ProbeResult {
    pub state: LocationState,
    pub identity: Option<FileIdentity>,
    pub is_dir: bool,
    pub is_reparse_point: bool,
    pub is_symlink_or_junction: bool,
    pub is_cloud_placeholder: bool,
    pub reparse_tag: u32,
    pub attrs: u32,
    pub detail_reason: Option<String>,
}

/// Single entry yielded by `FindFirstFileExW` without opening a handle to the child.
#[derive(Debug, Clone)]
pub struct Win32DirEntry {
    pub name: OsString,
    pub is_dir: bool,
    pub attrs: u32,
    pub reparse_tag: u32,
    pub file_size: u64,
    pub is_reparse_point: bool,
    pub is_symlink_or_junction: bool,
    pub is_cloud_placeholder: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct Win32FileStandardInfo {
    pub end_of_file: u64,
    pub allocation_size: u64,
    pub number_of_links: u32,
    pub is_directory: bool,
}

/// Complete single-handle Win32 file sizing metadata (Spec §3.4; Fixes P2-5: uses `FileCompressionInfo`
/// on the exact same open handle instead of reopening by pathname!).
#[derive(Debug, Clone, Copy)]
pub struct FileSizingStat {
    pub identity: Option<FileIdentity>,
    pub end_of_file: u64,
    pub allocation_size: u64,
    pub physical_bytes: u64,
    pub number_of_links: u32,
    pub is_sparse_or_compressed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnumDirStopReason {
    Complete,
    CallbackStopped,
    IoError(u32),
}

pub fn is_cloud_reparse_tag(reparse_tag: u32) -> bool {
    (reparse_tag & !IO_REPARSE_TAG_CLOUD_MASK) == IO_REPARSE_TAG_CLOUD_BASE
}

pub fn is_symlink_or_junction_tag(reparse_tag: u32) -> bool {
    reparse_tag == IO_REPARSE_TAG_SYMLINK || reparse_tag == IO_REPARSE_TAG_MOUNT_POINT
}

/// Global unified OneDrive / Cloud Files recall gate (Spec §3.2).
pub fn is_cloud_recall_risk(attrs: u32, reparse_tag: u32) -> bool {
    let recall_attrs = FILE_ATTRIBUTE_OFFLINE.0
        | FILE_ATTRIBUTE_RECALL_ON_OPEN.0
        | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS.0;
    if (attrs & recall_attrs) != 0 {
        return true;
    }

    // Fast short-circuit: 99.9%+ of normal local NTFS files have neither REPARSE_POINT
    // nor cloud PINNED(0x80000)/UNPINNED(0x100000) bits; skip `cldapi.dll` FFI entirely!
    const CLOUD_ATTR_HINT_MASK: u32 = FILE_ATTRIBUTE_REPARSE_POINT.0 | 0x0008_0000 | 0x0010_0000;
    if (attrs & CLOUD_ATTR_HINT_MASK) == 0 {
        return false;
    }

    let tag_for_cf = if (attrs & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0 {
        reparse_tag
    } else {
        0
    };
    let cf_state: CF_PLACEHOLDER_STATE =
        unsafe { CfGetPlaceholderStateFromAttributeTag(attrs, tag_for_cf) };

    if cf_state == CF_PLACEHOLDER_STATE_NO_STATES || cf_state == CF_PLACEHOLDER_STATE_INVALID {
        return false;
    }
    let partial_mask =
        CF_PLACEHOLDER_STATE_PARTIAL.0 | CF_PLACEHOLDER_STATE_PARTIALLY_ON_DISK.0;
    if (cf_state.0 & partial_mask) != 0 {
        return true;
    }
    if is_cloud_reparse_tag(tag_for_cf)
        && (cf_state.0 & CF_PLACEHOLDER_STATE_PLACEHOLDER.0) != 0
        && (attrs & FILE_ATTRIBUTE_DIRECTORY.0) != 0
        && (attrs & FILE_ATTRIBUTE_RECALL_ON_OPEN.0) != 0
    {
        return true;
    }
    false
}

/// Probe a path WITHOUT hydrating cloud placeholders and WITHOUT waking WSL distros.
pub fn probe_location(path: &Path, follow_reparse: bool) -> ProbeResult {
    let path_str = path.to_string_lossy();
    if is_wsl_unc_path(&path_str) {
        return ProbeResult {
            state: LocationState::Unresolved,
            identity: None,
            is_dir: false,
            is_reparse_point: false,
            is_symlink_or_junction: false,
            is_cloud_placeholder: false,
            reparse_tag: 0,
            attrs: 0,
            detail_reason: Some("wsl_not_woken".to_string()),
        };
    }

    let (attrs, reparse_tag) = match query_attrs_and_tag_without_open(path) {
        Ok(v) => v,
        Err(ProbeAttrErr::Missing) => {
            return ProbeResult {
                state: LocationState::Missing,
                identity: None,
                is_dir: false,
                is_reparse_point: false,
                is_symlink_or_junction: false,
                is_cloud_placeholder: false,
                reparse_tag: 0,
                attrs: 0,
                detail_reason: None,
            };
        }
        Err(ProbeAttrErr::Inaccessible(msg)) => {
            return ProbeResult {
                state: LocationState::Inaccessible,
                identity: None,
                is_dir: false,
                is_reparse_point: false,
                is_symlink_or_junction: false,
                is_cloud_placeholder: false,
                reparse_tag: 0,
                attrs: 0,
                detail_reason: Some(msg),
            };
        }
        Err(ProbeAttrErr::Unresolved(msg)) => {
            return ProbeResult {
                state: LocationState::Unresolved,
                identity: None,
                is_dir: false,
                is_reparse_point: false,
                is_symlink_or_junction: false,
                is_cloud_placeholder: false,
                reparse_tag: 0,
                attrs: 0,
                detail_reason: Some(msg),
            };
        }
    };

    let is_dir = (attrs & FILE_ATTRIBUTE_DIRECTORY.0) != 0;
    let is_reparse_point = (attrs & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0;
    let is_symlink_or_junction = is_reparse_point && is_symlink_or_junction_tag(reparse_tag);

    if is_cloud_recall_risk(attrs, reparse_tag) {
        return ProbeResult {
            state: LocationState::Offline,
            identity: None,
            is_dir,
            is_reparse_point,
            is_symlink_or_junction,
            is_cloud_placeholder: true,
            reparse_tag,
            attrs,
            detail_reason: Some("cloud_placeholder".to_string()),
        };
    }

    // Open ONE metadata handle to derive identity AND (when following a reparse point) the ACTUAL
    // target's attributes, reparse tag, and cloud placeholder state from that same handle (Fixes Finding 7!).
    let open_reparse = is_reparse_point && !follow_reparse;
    match read_handle_identity_and_attrs(path, open_reparse) {
        Ok((identity, h_attrs, h_tag)) => {
            // Fail closed when following a reparse point if target FileAttributeTagInfo failed:
            // NEVER mix the target's FileIdentity with the link's original attributes! (Fixes R3 Finding 7!)
            if follow_reparse && is_reparse_point && (h_attrs.is_none() || h_tag.is_none()) {
                return ProbeResult {
                    state: LocationState::Unresolved,
                    identity: None,
                    is_dir: false,
                    is_reparse_point: true,
                    is_symlink_or_junction,
                    is_cloud_placeholder: false,
                    reparse_tag,
                    attrs,
                    detail_reason: Some("followed_target_attrs_unverifiable".to_string()),
                };
            }
            let eff_attrs = h_attrs.unwrap_or(attrs);
            let eff_tag = h_tag.unwrap_or(reparse_tag);
            let eff_dir = (eff_attrs & FILE_ATTRIBUTE_DIRECTORY.0) != 0;
            let eff_reparse = (eff_attrs & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0;
            let eff_sym_junc = eff_reparse && is_symlink_or_junction_tag(eff_tag);

            if is_cloud_recall_risk(eff_attrs, eff_tag) {
                return ProbeResult {
                    state: LocationState::Offline,
                    identity: None,
                    is_dir: eff_dir,
                    is_reparse_point: eff_reparse,
                    is_symlink_or_junction: eff_sym_junc,
                    is_cloud_placeholder: true,
                    reparse_tag: eff_tag,
                    attrs: eff_attrs,
                    detail_reason: Some("cloud_placeholder".to_string()),
                };
            }

            ProbeResult {
                state: LocationState::Present,
                identity,
                is_dir: eff_dir,
                is_reparse_point: eff_reparse,
                is_symlink_or_junction: eff_sym_junc,
                is_cloud_placeholder: false,
                reparse_tag: eff_tag,
                attrs: eff_attrs,
                detail_reason: None,
            }
        }
        Err(ProbeAttrErr::Missing) => ProbeResult {
            state: LocationState::Missing,
            identity: None,
            is_dir: false,
            is_reparse_point: false,
            is_symlink_or_junction: false,
            is_cloud_placeholder: false,
            reparse_tag: 0,
            attrs: 0,
            detail_reason: None,
        },
        Err(ProbeAttrErr::Inaccessible(msg)) => ProbeResult {
            state: LocationState::Inaccessible,
            identity: None,
            is_dir: false,
            is_reparse_point: false,
            is_symlink_or_junction: false,
            is_cloud_placeholder: false,
            reparse_tag: 0,
            attrs: 0,
            detail_reason: Some(msg),
        },
        Err(ProbeAttrErr::Unresolved(msg)) => ProbeResult {
            state: LocationState::Unresolved,
            identity: None,
            is_dir: false,
            is_reparse_point: false,
            is_symlink_or_junction: false,
            is_cloud_placeholder: false,
            reparse_tag: 0,
            attrs: 0,
            detail_reason: Some(msg),
        },
    }
}

enum ProbeAttrErr {
    Missing,
    Inaccessible(String),
    Unresolved(String),
}

fn is_drive_root(path: &Path) -> bool {
    let s = path.to_string_lossy();
    let trimmed = s.strip_prefix(r"\\?\").unwrap_or(&s);
    let b = trimmed.as_bytes();
    b.len() == 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\'
}

fn query_attrs_and_tag_without_open(path: &Path) -> std::result::Result<(u32, u32), ProbeAttrErr> {
    let wide = to_win32_wide_path(path);

    if is_drive_root(path) {
        let attrs = unsafe { GetFileAttributesW(PCWSTR(wide.as_ptr())) };
        if attrs == INVALID_FILE_ATTRIBUTES {
            return Err(classify_last_error());
        }
        return Ok((attrs, 0));
    }

    let mut query_wide = wide;
    while query_wide.len() > 2 && query_wide[query_wide.len() - 2] == b'\\' as u16 {
        let idx = query_wide.len() - 2;
        query_wide.remove(idx);
    }

    let mut data = WIN32_FIND_DATAW::default();
    let handle = unsafe {
        FindFirstFileExW(
            PCWSTR(query_wide.as_ptr()),
            FINDEX_INFO_LEVELS(1),
            (&mut data as *mut WIN32_FIND_DATAW).cast(),
            FINDEX_SEARCH_OPS(0),
            None,
            FIND_FIRST_EX_FLAGS(0),
        )
    };

    match handle {
        Ok(h) if !h.is_invalid() && h != INVALID_HANDLE_VALUE => {
            unsafe {
                let _ = FindClose(h);
            }
            let attrs = data.dwFileAttributes;
            let reparse_tag = if (attrs & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0 {
                data.dwReserved0
            } else {
                0
            };
            Ok((attrs, reparse_tag))
        }
        Ok(_) => Err(classify_last_error()),
        Err(_) => {
            let attrs = unsafe { GetFileAttributesW(PCWSTR(query_wide.as_ptr())) };
            if attrs == INVALID_FILE_ATTRIBUTES {
                Err(classify_last_error())
            } else {
                Ok((attrs, 0))
            }
        }
    }
}

fn classify_last_error() -> ProbeAttrErr {
    let err = std::io::Error::last_os_error();
    let code = err.raw_os_error().unwrap_or(0) as u32;
    if code == ERROR_FILE_NOT_FOUND.0 || code == ERROR_PATH_NOT_FOUND.0 || code == 3 || code == 2 {
        ProbeAttrErr::Missing
    } else if code == ERROR_ACCESS_DENIED.0 || code == ERROR_SHARING_VIOLATION.0 {
        ProbeAttrErr::Inaccessible(format!("win32_err_{code}"))
    } else if code == ERROR_NOT_READY.0 {
        ProbeAttrErr::Unresolved(format!("device_not_ready_{code}"))
    } else {
        ProbeAttrErr::Unresolved(format!("win32_err_{code}"))
    }
}

pub fn read_handle_identity(handle: HANDLE) -> Option<FileIdentity> {
    let mut info = FILE_ID_INFO::default();
    let ok = unsafe {
        GetFileInformationByHandleEx(
            handle,
            FileIdInfo,
            (&mut info as *mut FILE_ID_INFO).cast(),
            size_of::<FILE_ID_INFO>() as u32,
        )
    };
    if ok.is_ok() {
        Some(FileIdentity {
            volume: info.VolumeSerialNumber.to_le_bytes(),
            fid: info.FileId.Identifier,
        })
    } else {
        None
    }
}

fn read_handle_identity_and_attrs(
    path: &Path,
    open_reparse_point: bool,
) -> std::result::Result<(Option<FileIdentity>, Option<u32>, Option<u32>), ProbeAttrErr> {
    let wide = to_win32_wide_path(path);
    let mut flags = FILE_FLAG_BACKUP_SEMANTICS;
    if open_reparse_point {
        flags |= FILE_FLAG_OPEN_REPARSE_POINT;
    }
    let handle = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            FILE_READ_ATTRIBUTES.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            flags,
            None,
        )
    };
    let handle = match handle {
        Ok(h) if !h.is_invalid() => OwnedHandle(h),
        _ => return Err(classify_last_error()),
    };
    let mut tag = FILE_ATTRIBUTE_TAG_INFO::default();
    let tag_ok = unsafe {
        GetFileInformationByHandleEx(
            handle.0,
            FileAttributeTagInfo,
            (&mut tag as *mut FILE_ATTRIBUTE_TAG_INFO).cast(),
            size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
        )
    }
    .is_ok();
    let id = read_handle_identity(handle.0);
    if tag_ok {
        Ok((id, Some(tag.FileAttributes), Some(tag.ReparseTag)))
    } else {
        Ok((id, None, None))
    }
}

pub fn read_file_standard_info(path: &Path) -> Result<Option<Win32FileStandardInfo>> {
    let probe = probe_location(path, false);
    if probe.is_cloud_placeholder || probe.state != LocationState::Present {
        return Ok(None);
    }
    let wide = to_win32_wide_path(path);
    let handle = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            FILE_READ_ATTRIBUTES.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        )
    };
    let handle = match handle {
        Ok(h) if !h.is_invalid() => OwnedHandle(h),
        Err(e) => return Err(AtlasError::Platform(format!("CreateFileW failed: {e}"))),
        _ => return Ok(None),
    };

    let mut info = FILE_STANDARD_INFO::default();
    let ok = unsafe {
        GetFileInformationByHandleEx(
            handle.0,
            FileStandardInfo,
            (&mut info as *mut FILE_STANDARD_INFO).cast(),
            size_of::<FILE_STANDARD_INFO>() as u32,
        )
    };
    if ok.is_ok() {
        Ok(Some(Win32FileStandardInfo {
            end_of_file: info.EndOfFile.max(0) as u64,
            allocation_size: info.AllocationSize.max(0) as u64,
            number_of_links: info.NumberOfLinks,
            is_directory: info.Directory,
        }))
    } else {
        Ok(None)
    }
}

/// Stat a regular local non-cloud, non-reparse file using ONE metadata-only handle (`FILE_READ_ATTRIBUTES`),
/// verifying `FileAttributeTagInfo`, `FileStandardInfo`, `FileIdInfo`, AND `FileCompressionInfo`
/// (for sparse/compressed physical allocation) ALL from the SAME open handle (Fixes P2-5!).
pub fn stat_file_for_sizing(path: &Path, attrs: u32, reparse_tag: u32) -> Option<FileSizingStat> {
    if is_cloud_recall_risk(attrs, reparse_tag) {
        return None;
    }
    if (attrs & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0 {
        return None;
    }

    let wide = to_win32_wide_path(path);
    let handle = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            FILE_READ_ATTRIBUTES.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        )
    }
    .ok()?;
    if handle.is_invalid() {
        return None;
    }
    let handle = OwnedHandle(handle);

    // Fail-closed handle attribute/reparse verification on the open handle!
    let mut tag_info = FILE_ATTRIBUTE_TAG_INFO::default();
    unsafe {
        GetFileInformationByHandleEx(
            handle.0,
            FileAttributeTagInfo,
            (&mut tag_info as *mut FILE_ATTRIBUTE_TAG_INFO).cast(),
            size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
        )
    }
    .ok()?;
    if is_cloud_recall_risk(tag_info.FileAttributes, tag_info.ReparseTag)
        || (tag_info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0
        || (tag_info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY.0) != 0
    {
        return None;
    }

    let mut std_info = FILE_STANDARD_INFO::default();
    unsafe {
        GetFileInformationByHandleEx(
            handle.0,
            FileStandardInfo,
            (&mut std_info as *mut FILE_STANDARD_INFO).cast(),
            size_of::<FILE_STANDARD_INFO>() as u32,
        )
    }
    .ok()?;

    let identity = read_handle_identity(handle.0);
    let end_of_file = std_info.EndOfFile.max(0) as u64;
    let allocation_size = std_info.AllocationSize.max(0) as u64;
    let is_sparse_or_compressed =
        (tag_info.FileAttributes & (FILE_ATTRIBUTE_SPARSE_FILE.0 | FILE_ATTRIBUTE_COMPRESSED.0))
            != 0;

    let physical_bytes = if is_sparse_or_compressed {
        let mut comp = FILE_COMPRESSION_INFO::default();
        let ok = unsafe {
            GetFileInformationByHandleEx(
                handle.0,
                FileCompressionInfo,
                (&mut comp as *mut FILE_COMPRESSION_INFO).cast(),
                size_of::<FILE_COMPRESSION_INFO>() as u32,
            )
        };
        if ok.is_ok() {
            comp.CompressedFileSize.max(0) as u64
        } else {
            // Fail closed: cannot read true sparse/compressed allocation -> return None so caller counts as unknown!
            return None;
        }
    } else {
        allocation_size
    };

    Some(FileSizingStat {
        identity,
        end_of_file,
        allocation_size,
        physical_bytes,
        number_of_links: std_info.NumberOfLinks,
        is_sparse_or_compressed,
    })
}

pub fn resolve_final_path(path: &Path) -> Option<String> {
    let probe = probe_location(path, false);
    if probe.is_cloud_placeholder || probe.state != LocationState::Present {
        return None;
    }
    let wide = to_win32_wide_path(path);
    let handle = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            FILE_READ_ATTRIBUTES.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            None,
        )
    }
    .ok()?;
    let handle = OwnedHandle(handle);
    final_path_from_handle(handle.0)
}

/// Read the exact lossless native UTF-16 final path for an open handle with `VOLUME_NAME_GUID`
/// (`\\?\Volume{GUID}\...`). Fails automatically on remote SMB/UNC shares and is immune to drive
/// letter (`subst`) rebinding (Fixes Finding 2!).
pub fn final_path_guid_u16_from_handle(handle: HANDLE) -> Option<Vec<u16>> {
    final_path_u16_with_flags(handle, VOLUME_NAME_GUID)
}

/// Read the exact lossless native UTF-16 final path with `VOLUME_NAME_DOS` (`\\?\C:\...` or `\\?\UNC\...`).
pub fn final_path_dos_u16_from_handle(handle: HANDLE) -> Option<Vec<u16>> {
    final_path_u16_with_flags(handle, VOLUME_NAME_DOS)
}

fn final_path_u16_with_flags(
    handle: HANDLE,
    flags: windows::Win32::Storage::FileSystem::GETFINALPATHNAMEBYHANDLE_FLAGS,
) -> Option<Vec<u16>> {
    let mut buf = vec![0u16; 512];
    let len = unsafe { GetFinalPathNameByHandleW(handle, &mut buf, flags) };
    if len == 0 {
        return None;
    }
    if (len as usize) >= buf.len() {
        buf.resize(len as usize + 1, 0);
        let len2 = unsafe { GetFinalPathNameByHandleW(handle, &mut buf, flags) };
        if len2 == 0 {
            return None;
        }
        buf.truncate(len2 as usize);
    } else {
        buf.truncate(len as usize);
    }
    Some(buf)
}

/// Human-readable display path for an open handle (correctly maps `\\?\UNC\...` to `\\...`).
/// Display ONLY — never reconstruct security-sensitive filesystem operations from this string!
pub fn final_path_from_handle(handle: HANDLE) -> Option<String> {
    let u16s = final_path_dos_u16_from_handle(handle)?;
    Some(display_from_verbatim_u16(&u16s))
}

/// Stream directory entries using `FindFirstFileExW(FindExInfoBasic, LARGE_FETCH)`.
/// Fixes P1-12 & P2-9:
/// - Callback can stop enumeration immediately on entry budget or cancellation (never buffers huge dirs).
/// - Unexpected `FindNextFileW` errors are reported explicitly via `EnumDirStopReason::IoError(code)`!
pub fn enumerate_dir_streaming<F>(
    dir: &Path,
    mut on_entry: F,
) -> std::result::Result<EnumDirStopReason, LocationState>
where
    F: FnMut(Win32DirEntry) -> bool,
{
    let dir_str = dir.to_string_lossy();
    if is_wsl_unc_path(&dir_str) {
        return Err(LocationState::Unresolved);
    }

    let mut pattern_wide = to_win32_wide_path(dir);
    if pattern_wide.last() == Some(&0) {
        pattern_wide.pop();
    }
    if pattern_wide.last() != Some(&(b'\\' as u16)) {
        pattern_wide.push(b'\\' as u16);
    }
    pattern_wide.push(b'*' as u16);
    pattern_wide.push(0);

    let mut data = WIN32_FIND_DATAW::default();
    let handle = unsafe {
        FindFirstFileExW(
            PCWSTR(pattern_wide.as_ptr()),
            FINDEX_INFO_LEVELS(1),
            (&mut data as *mut WIN32_FIND_DATAW).cast(),
            FINDEX_SEARCH_OPS(0),
            None,
            FIND_FIRST_EX_LARGE_FETCH,
        )
    };

    let handle = match handle {
        Ok(h) if !h.is_invalid() && h != INVALID_HANDLE_VALUE => h,
        _ => {
            return match classify_last_error() {
                ProbeAttrErr::Missing => Err(LocationState::Missing),
                ProbeAttrErr::Inaccessible(_) => Err(LocationState::Inaccessible),
                ProbeAttrErr::Unresolved(_) => Err(LocationState::Unresolved),
            };
        }
    };

    let mut stop_reason = EnumDirStopReason::Complete;
    loop {
        let name_len = data
            .cFileName
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(data.cFileName.len());
        let name_slice = &data.cFileName[..name_len];

        let is_dot =
            name_slice == [b'.' as u16] || name_slice == [b'.' as u16, b'.' as u16];

        if !is_dot && !name_slice.is_empty() {
            let attrs = data.dwFileAttributes;
            let is_dir = (attrs & FILE_ATTRIBUTE_DIRECTORY.0) != 0;
            let is_reparse_point = (attrs & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0;
            let reparse_tag = if is_reparse_point { data.dwReserved0 } else { 0 };
            let is_symlink_or_junction =
                is_reparse_point && is_symlink_or_junction_tag(reparse_tag);
            let is_cloud_placeholder = is_cloud_recall_risk(attrs, reparse_tag);
            let file_size = ((data.nFileSizeHigh as u64) << 32) | (data.nFileSizeLow as u64);

            let keep_going = on_entry(Win32DirEntry {
                name: OsString::from_wide(name_slice),
                is_dir,
                attrs,
                reparse_tag,
                file_size,
                is_reparse_point,
                is_symlink_or_junction,
                is_cloud_placeholder,
            });
            if !keep_going {
                stop_reason = EnumDirStopReason::CallbackStopped;
                break;
            }
        }

        let next_ok = unsafe { FindNextFileW(handle, &mut data) };
        if next_ok.is_err() {
            let code = std::io::Error::last_os_error().raw_os_error().unwrap_or(0) as u32;
            if code != ERROR_NO_MORE_FILES.0 {
                stop_reason = EnumDirStopReason::IoError(code);
            }
            break;
        }
    }

    unsafe {
        let _ = FindClose(handle);
    }
    Ok(stop_reason)
}

/// Convenience wrapper for callers that want a complete `Vec<Win32DirEntry>`, returning
/// `Err(LocationState::Inaccessible)` if `FindNextFileW` fails mid-directory (Fixes P1-12).
pub fn enumerate_dir(dir: &Path) -> std::result::Result<Vec<Win32DirEntry>, LocationState> {
    let mut entries = Vec::new();
    match enumerate_dir_streaming(dir, |e| {
        entries.push(e);
        true
    })? {
        EnumDirStopReason::Complete => Ok(entries),
        EnumDirStopReason::CallbackStopped => Ok(entries),
        EnumDirStopReason::IoError(_) => Err(LocationState::Inaccessible),
    }
}

/// Validated, open Win32 directory handle that pins a strictly LOCAL output directory against
/// rename/deletion/reparse swaps for the entire duration of artifact staging and publication (Fixes P0-2 & Finding 2!).
///
/// Bound via lossless native `VOLUME_NAME_GUID` UTF-16 (`\\?\Volume{GUID}\...`), rejecting remote/UNC
/// paths automatically and eliminating drive-letter (`subst`) indirection and lossy UTF-8 round-trips.
pub struct BoundOutputDir {
    handle: OwnedHandle,
    identity: FileIdentity,
    final_guid_u16: Vec<u16>,
    display_path: String,
}

// SAFETY: `BoundOutputDir` owns a Win32 directory HANDLE exclusively and closes it on Drop.
unsafe impl Send for BoundOutputDir {}
// SAFETY: `&BoundOutputDir` exposes only immutable Win32 kernel handle queries (thread-safe).
unsafe impl Sync for BoundOutputDir {}

fn validate_bare_filename(name: &str) -> Result<()> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('\\')
        || name.contains('/')
        || name.contains(':')
        || name.contains('\0')
    {
        return Err(AtlasError::InvalidArgument(format!(
            "child filename must be a bare filename without path separators or drive specifiers: {name}"
        )));
    }
    Ok(())
}

fn append_wide_child(dir_u16: &[u16], child: &str) -> Vec<u16> {
    let mut out = Vec::with_capacity(dir_u16.len() + child.len() + 2);
    out.extend_from_slice(dir_u16);
    if out.last() != Some(&(b'\\' as u16)) {
        out.push(b'\\' as u16);
    }
    out.extend(child.encode_utf16());
    out.push(0);
    out
}

impl BoundOutputDir {
    /// Open and pin `dir` without `FILE_SHARE_DELETE` (blocking rename/delete of the directory
    /// or its ancestors while open!), verify it is a strictly LOCAL non-reparse, non-cloud directory,
    /// and require both a trustworthy `FileIdentity` and a `VOLUME_NAME_GUID` final path (fail-closed!).
    pub fn open_and_pin(dir: &Path, expected_identity: Option<FileIdentity>) -> Result<Self> {
        Self::open_and_pin_inner(dir, expected_identity, false)
    }

    /// Open and pin a freshly created temporary directory with `DELETE | FILE_WRITE_ATTRIBUTES` access
    /// and WITHOUT `FILE_SHARE_DELETE` so it can be emptied and marked for deletion on THIS EXACT handle
    /// without EVER unpinning or reopening by pathname! (Fixes R5 Item 7!)
    pub fn open_and_pin_deletable(dir: &Path) -> Result<Self> {
        Self::open_and_pin_inner(dir, None, true)
    }

    fn open_and_pin_inner(
        dir: &Path,
        expected_identity: Option<FileIdentity>,
        include_delete_access: bool,
    ) -> Result<Self> {
        let probe = probe_location(dir, false);
        if probe.is_cloud_placeholder || probe.state == LocationState::Offline {
            return Err(AtlasError::InvalidArgument(format!(
                "output directory is an offline cloud placeholder: {}",
                dir.display()
            )));
        }
        if probe.is_reparse_point || probe.is_symlink_or_junction {
            return Err(AtlasError::InvalidArgument(format!(
                "output directory cannot be a reparse point / symlink / junction: {}",
                dir.display()
            )));
        }
        if probe.state != LocationState::Present || !probe.is_dir {
            return Err(AtlasError::InvalidArgument(format!(
                "output directory is not an existing local directory: {}",
                dir.display()
            )));
        }

        let wide = to_win32_wide_path(dir);
        let desired_access = if include_delete_access {
            (FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | DELETE).0
        } else {
            (FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES).0
        };
        let raw_h = unsafe {
            CreateFileW(
                PCWSTR(wide.as_ptr()),
                desired_access,
                FILE_SHARE_READ | FILE_SHARE_WRITE, // Intentionally NO FILE_SHARE_DELETE!
                None,
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                None,
            )
        }
        .map_err(|e| {
            AtlasError::InvalidArgument(format!(
                "failed to open and pin output directory {}: {e}",
                dir.display()
            ))
        })?;
        let handle = OwnedHandle(raw_h);

        // Fail-closed handle verification on the pinned directory handle!
        let mut tag = FILE_ATTRIBUTE_TAG_INFO::default();
        unsafe {
            GetFileInformationByHandleEx(
                handle.0,
                FileAttributeTagInfo,
                (&mut tag as *mut FILE_ATTRIBUTE_TAG_INFO).cast(),
                size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
            )
        }
        .map_err(|e| {
            AtlasError::Platform(format!(
                "failed to verify output directory handle attributes: {e}"
            ))
        })?;
        if (tag.FileAttributes & FILE_ATTRIBUTE_DIRECTORY.0) == 0
            || (tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0
            || is_cloud_recall_risk(tag.FileAttributes, tag.ReparseTag)
        {
            return Err(AtlasError::InvalidArgument(format!(
                "output directory handle failed non-reparse/non-cloud check: {}",
                dir.display()
            )));
        }

        let identity = read_handle_identity(handle.0).ok_or_else(|| {
            AtlasError::Platform(format!(
                "failed to read trustworthy FileId128 for output directory: {}",
                dir.display()
            ))
        })?;
        if let Some(exp) = expected_identity {
            if exp != identity {
                return Err(AtlasError::InvalidArgument(format!(
                    "output directory physical identity changed since plan creation: {}",
                    dir.display()
                )));
            }
        }

        // Require local VOLUME_NAME_GUID path (`\\?\Volume{GUID}\...`): automatically rejects
        // remote SMB/UNC shares and eliminates drive-letter (`subst`) indirection (Fixes Finding 2!).
        let final_guid_u16 = final_path_guid_u16_from_handle(handle.0).ok_or_else(|| {
            AtlasError::InvalidArgument(format!(
                "output directory must reside on a local NTFS/ReFS volume with a volume GUID (remote/UNC shares are unsupported): {}",
                dir.display()
            ))
        })?;
        let guid_prefix: Vec<u16> = r"\\?\Volume{".encode_utf16().collect();
        if !final_guid_u16.starts_with(&guid_prefix) {
            return Err(AtlasError::InvalidArgument(format!(
                "output directory does not resolve to a local volume GUID path: {}",
                dir.display()
            )));
        }

        let display_path = final_path_from_handle(handle.0).ok_or_else(|| {
            AtlasError::Platform(format!(
                "failed to resolve display path of pinned output directory: {}",
                dir.display()
            ))
        })?;

        Ok(Self {
            handle,
            identity,
            final_guid_u16,
            display_path,
        })
    }

    pub fn identity(&self) -> FileIdentity {
        self.identity
    }

    /// Display-only DOS path string (NEVER reconstruct security-critical paths from this!).
    pub fn final_path(&self) -> &str {
        &self.display_path
    }

    /// Exact lossless native `\\?\Volume{GUID}\...` UTF-16 path of this pinned directory.
    pub fn final_guid_u16(&self) -> &[u16] {
        &self.final_guid_u16
    }

    /// Display-only `PathBuf` (for intent receipts and UI presentation only).
    pub fn dir_path(&self) -> std::path::PathBuf {
        std::path::PathBuf::from(&self.display_path)
    }

    pub fn raw_handle(&self) -> HANDLE {
        self.handle.0
    }

    /// Build a null-terminated native UTF-16 path (`\\?\Volume{GUID}\...\<file_name>\0`)
    /// directly under this pinned directory (lossless, immune to UTF-8 replacement & drive swaps).
    pub fn join_child_wide(&self, file_name: &str) -> Result<Vec<u16>> {
        validate_bare_filename(file_name)?;
        // Belt-and-suspenders check on the pinned directory handle before resolving a child path.
        let current_guid = final_path_guid_u16_from_handle(self.handle.0).ok_or_else(|| {
            AtlasError::Platform("pinned output directory handle lost its volume GUID path".to_string())
        })?;
        if current_guid != self.final_guid_u16 {
            return Err(AtlasError::Platform(
                "pinned output directory native path drifted unexpectedly".to_string(),
            ));
        }
        Ok(append_wide_child(&self.final_guid_u16, file_name))
    }

    /// Fail-closed metadata-only check verifying `file_name` is positively absent
    /// (`ERROR_FILE_NOT_FOUND` ONLY — never treating `ERROR_PATH_NOT_FOUND` as proven child absence!)
    /// directly under this pinned directory without reading any file contents (Fixes R3 Finding 6!).
    pub fn child_is_missing(&self, file_name: &str) -> Result<bool> {
        let wide = self.join_child_wide(file_name)?;
        match unsafe {
            CreateFileW(
                PCWSTR(wide.as_ptr()),
                FILE_READ_ATTRIBUTES.0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                None,
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                None,
            )
        } {
            Ok(h) if !h.is_invalid() => {
                let _ = OwnedHandle(h);
                Ok(false)
            }
            Err(_) => {
                let code = std::io::Error::last_os_error().raw_os_error().unwrap_or(0) as u32;
                Ok(code == ERROR_FILE_NOT_FOUND.0)
            }
            _ => Ok(false),
        }
    }
}

/// Exclusively created temporary directory pinned with a single handle holding `DELETE` access
/// and WITHOUT `FILE_SHARE_DELETE` for its entire lifetime (Fixes R3 Finding 11!).
///
/// Cleanup deletes ONLY allowlisted bare-repo artifacts strictly under its pinned `VOLUME_NAME_GUID`
/// path (refusing to follow reparses, verifying exact descendant containment, clearing readonly bits
/// on Git packs/objects via `FileBasicInfo`, and never deleting unrelated sibling files), then marks
/// the pinned directory handle itself for deletion via `SetFileInformationByHandle(FileDispositionInfo)`
/// while still pinned — NTFS deletes the dir ONLY if empty, eliminating BOTH the unpin-then-`remove_dir_all`
/// race AND deletion of unrelated files!
pub struct ExclusiveTempDir {
    dir: BoundOutputDir,
}

unsafe impl Send for ExclusiveTempDir {}

impl ExclusiveTempDir {
    pub fn new(prefix: &str) -> Result<Self> {
        let base = std::env::temp_dir();
        let path = base.join(format!("{prefix}-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&path)?;
        let dir = BoundOutputDir::open_and_pin_inner(&path, None, true)?;
        Ok(Self { dir })
    }

    pub fn bound_dir(&self) -> &BoundOutputDir {
        &self.dir
    }

    pub fn display_path(&self) -> std::path::PathBuf {
        self.dir.dir_path()
    }

    /// Clean up ONLY strict Git bare-repository files inside an already-pinned `BoundOutputDir`
    /// (`verify.bare`, created exclusively via `create_dir` + `open_and_pin` + verified empty!).
    ///
    /// - ALL file deletions inside `verify.bare` happen WHILE `pinned_bare` is STILL HELD (no unpin race!).
    /// - Only strict bare-repo artifacts + `expected_refs` are deleted; unrelated files are NEVER touched.
    /// - After emptying, `pinned_bare` is released ONLY to acquire `DELETE` access on the exact
    ///   `bare_guid` + `bare_identity` (non-reparse verified!), then marked with `FileDispositionInfo`
    ///   (which NTFS refuses if ANY entry remains — zero recursive removal!). (Fixes R5 Item 7!)
    pub fn remove_pinned_bare_repo(pinned_bare: BoundOutputDir, expected_refs: &[String]) {
        let bare_guid = pinned_bare.final_guid_u16().to_vec();
        let bare_id = pinned_bare.identity();
        // Verify pinned handle still resolves to its original GUID path before deleting inside it.
        if final_path_guid_u16_from_handle(pinned_bare.raw_handle()).as_deref()
            != Some(bare_guid.as_slice())
        {
            return;
        }
        // 1. Delete ONLY strict bare-repo contents WHILE `pinned_bare` remains pinned (NO unpin race!).
        clean_strict_bare_contents_under_guid(&bare_guid, expected_refs);

        // 2. Drop read-pin so we can acquire DELETE on the now-empty directory handle itself,
        //    re-verify exact `bare_id` + non-reparse + `bare_guid`, and mark with `FileDispositionInfo`
        //    (NTFS deletes ONLY if empty — NEVER deletes any file!).
        drop(pinned_bare);

        let mut bare_wide = bare_guid.clone();
        bare_wide.push(0);
        let Ok(dh) = (unsafe {
            CreateFileW(
                PCWSTR(bare_wide.as_ptr()),
                (FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | DELETE).0,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                None,
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                None,
            )
        }) else {
            return;
        };
        let guard = OwnedHandle(dh);
        let mut tag = FILE_ATTRIBUTE_TAG_INFO::default();
        if unsafe {
            GetFileInformationByHandleEx(
                guard.0,
                FileAttributeTagInfo,
                (&mut tag as *mut FILE_ATTRIBUTE_TAG_INFO).cast(),
                size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
            )
        }
        .is_err()
            || (tag.FileAttributes & FILE_ATTRIBUTE_DIRECTORY.0) == 0
            || (tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0
            || is_cloud_recall_risk(tag.FileAttributes, tag.ReparseTag)
        {
            return;
        }
        if read_handle_identity(guard.0) != Some(bare_id)
            || final_path_guid_u16_from_handle(guard.0).as_deref() != Some(bare_guid.as_slice())
        {
            return;
        }
        mark_dir_delete_if_empty(guard, tag.FileAttributes);
    }
}

fn clean_strict_bare_contents_under_guid(bare_guid: &[u16], expected_refs: &[String]) {
        // 1. Exact bare-repo top-level files.
        for fname in ["HEAD", "config", "description", "FETCH_HEAD", "packed-refs", "shallow"] {
            delete_regular_child_under_guid(bare_guid, fname);
        }

        // 2. `info/` exact files + empty dir.
        let info_wide = join_guid_child_no_nul(bare_guid, "info");
        if let Some((ig, iguid, iattrs)) = open_pinned_dir_for_delete(&info_wide, bare_guid) {
            for f in ["exclude", "refs", "packs"] {
                delete_regular_child_under_guid(&iguid, f);
            }
            mark_dir_delete_if_empty(ig, iattrs);
        }

        // 3. `objects/` — strict packfile & loose-object filename patterns ONLY!
        let obj_wide = join_guid_child_no_nul(bare_guid, "objects");
        if let Some((og, oguid, oattrs)) = open_pinned_dir_for_delete(&obj_wide, bare_guid) {
            let oinfo_wide = join_guid_child_no_nul(&oguid, "info");
            if let Some((oig, oiguid, oiattrs)) = open_pinned_dir_for_delete(&oinfo_wide, &oguid) {
                delete_regular_child_under_guid(&oiguid, "packs");
                mark_dir_delete_if_empty(oig, oiattrs);
            }

            let opack_wide = join_guid_child_no_nul(&oguid, "pack");
            if let Some((opg, opguid, opattrs)) = open_pinned_dir_for_delete(&opack_wide, &oguid) {
                for (name, is_dir, is_reparse) in list_direct_children_guid(&opguid) {
                    if !is_dir && !is_reparse && is_git_pack_artifact_name(&name) {
                        delete_regular_child_under_guid(&opguid, &name);
                    }
                }
                mark_dir_delete_if_empty(opg, opattrs);
            }

            // Loose object fan-out dirs: ONLY exact 2-hex-digit directories containing 38/62-hex files!
            for (dname, is_dir, is_reparse) in list_direct_children_guid(&oguid) {
                if is_dir
                    && !is_reparse
                    && dname.len() == 2
                    && dname.bytes().all(|b| b.is_ascii_hexdigit())
                {
                    let fan_wide = join_guid_child_no_nul(&oguid, &dname);
                    if let Some((fg, fguid, fattrs)) = open_pinned_dir_for_delete(&fan_wide, &oguid)
                    {
                        for (fname, f_is_dir, f_is_reparse) in list_direct_children_guid(&fguid) {
                            if !f_is_dir && !f_is_reparse && is_git_loose_object_name(&fname) {
                                delete_regular_child_under_guid(&fguid, &fname);
                            }
                        }
                        mark_dir_delete_if_empty(fg, fattrs);
                    }
                }
            }
            mark_dir_delete_if_empty(og, oattrs);
        }

        // 4. `refs/` — delete ONLY the exact expected ref files we created, then prune empty parent dirs!
        let mut ref_parent_dirs: Vec<Vec<String>> = Vec::new();
        for refname in expected_refs {
            let segs: Vec<&str> = refname.split('/').collect();
            if segs.len() < 2
                || segs[0] != "refs"
                || segs
                    .iter()
                    .any(|s| s.is_empty() || *s == "." || *s == ".." || s.contains('\\') || s.contains('\0'))
            {
                continue;
            }
            let mut cur = bare_guid.to_vec();
            let mut ok = true;
            for seg in &segs[..segs.len() - 1] {
                let next = join_guid_child_no_nul(&cur, seg);
                if let Some((_g, next_guid, _)) = open_pinned_dir_for_delete(&next, &cur) {
                    cur = next_guid;
                } else {
                    ok = false;
                    break;
                }
            }
            if ok {
                delete_regular_child_under_guid(&cur, segs[segs.len() - 1]);
                let mut prefix_chain = Vec::new();
                for depth in 1..segs.len() {
                    prefix_chain.push(segs[..depth].iter().map(|s| (*s).to_string()).collect::<Vec<_>>());
                }
                for p in prefix_chain.into_iter().rev() {
                    ref_parent_dirs.push(p);
                }
            }
        }
        // Sort deepest-first so empty nested ref namespaces (e.g. `refs/heads/feat/sub`) prune cleanly!
        ref_parent_dirs.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        ref_parent_dirs.dedup();
        for chain in ref_parent_dirs {
            try_remove_empty_rel_dir_under_guid(bare_guid, &chain);
        }
        for empty_std in [
            &["refs", "heads"][..],
            &["refs", "tags"][..],
            &["refs"][..],
            &["hooks"][..],
            &["branches"][..],
        ] {
            let chain: Vec<String> = empty_std.iter().map(|s| (*s).to_string()).collect();
            try_remove_empty_rel_dir_under_guid(bare_guid, &chain);
        }
}

impl Drop for ExclusiveTempDir {
    fn drop(&mut self) {
        // Mark our single pinned directory handle for deletion ONLY if empty (NTFS refuses if non-empty!).
        let disp = FILE_DISPOSITION_INFO { DeleteFile: true };
        unsafe {
            let _ = SetFileInformationByHandle(
                self.dir.raw_handle(),
                FileDispositionInfo,
                (&disp as *const FILE_DISPOSITION_INFO).cast(),
                size_of::<FILE_DISPOSITION_INFO>() as u32,
            );
        }
    }
}

fn clear_readonly_if_needed(handle: HANDLE, attrs: u32) {
    if (attrs & FILE_ATTRIBUTE_READONLY.0) == 0 {
        return;
    }
    let cleared = attrs & !FILE_ATTRIBUTE_READONLY.0;
    let new_attrs = if cleared == 0 {
        FILE_ATTRIBUTE_NORMAL.0
    } else {
        cleared
    };
    let basic = FILE_BASIC_INFO {
        CreationTime: 0,
        LastAccessTime: 0,
        LastWriteTime: 0,
        ChangeTime: 0,
        FileAttributes: new_attrs,
    };
    unsafe {
        let _ = SetFileInformationByHandle(
            handle,
            FileBasicInfo,
            (&basic as *const FILE_BASIC_INFO).cast(),
            size_of::<FILE_BASIC_INFO>() as u32,
        );
    }
}

fn join_guid_child_no_nul(parent_guid_no_nul: &[u16], child: &str) -> Vec<u16> {
    let mut out = parent_guid_no_nul.to_vec();
    if out.last() != Some(&(b'\\' as u16)) {
        out.push(b'\\' as u16);
    }
    out.extend(child.encode_utf16());
    out
}

fn open_pinned_dir_for_delete(
    dir_u16_no_nul: &[u16],
    parent_guid_u16: &[u16],
) -> Option<(OwnedHandle, Vec<u16>, u32)> {
    let mut dir_wide = dir_u16_no_nul.to_vec();
    dir_wide.push(0);
    let dh = unsafe {
        CreateFileW(
            PCWSTR(dir_wide.as_ptr()),
            (FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | DELETE).0,
            FILE_SHARE_READ | FILE_SHARE_WRITE, // NO FILE_SHARE_DELETE!
            None,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        )
    }
    .ok()?;
    let guard = OwnedHandle(dh);
    let mut tag = FILE_ATTRIBUTE_TAG_INFO::default();
    if unsafe {
        GetFileInformationByHandleEx(
            guard.0,
            FileAttributeTagInfo,
            (&mut tag as *mut FILE_ATTRIBUTE_TAG_INFO).cast(),
            size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
        )
    }
    .is_err()
        || (tag.FileAttributes & FILE_ATTRIBUTE_DIRECTORY.0) == 0
        || (tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0
        || is_cloud_recall_risk(tag.FileAttributes, tag.ReparseTag)
    {
        return None;
    }
    let actual_guid = final_path_guid_u16_from_handle(guard.0)?;
    if !is_strict_descendant_verbatim_u16(&actual_guid, parent_guid_u16) {
        return None;
    }
    Some((guard, actual_guid, tag.FileAttributes))
}

fn mark_dir_delete_if_empty(dir_guard: OwnedHandle, attrs: u32) {
    clear_readonly_if_needed(dir_guard.0, attrs);
    let disp = FILE_DISPOSITION_INFO { DeleteFile: true };
    unsafe {
        let _ = SetFileInformationByHandle(
            dir_guard.0,
            FileDispositionInfo,
            (&disp as *const FILE_DISPOSITION_INFO).cast(),
            size_of::<FILE_DISPOSITION_INFO>() as u32,
        );
    }
}

fn delete_regular_child_under_guid(parent_guid_no_nul: &[u16], child_name: &str) {
    if validate_bare_filename(child_name).is_err() {
        return;
    }
    let mut f = join_guid_child_no_nul(parent_guid_no_nul, child_name);
    f.push(0);
    let Ok(fh) = (unsafe {
        CreateFileW(
            PCWSTR(f.as_ptr()),
            (FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | DELETE).0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        )
    }) else {
        return;
    };
    let fguard = OwnedHandle(fh);
    let mut ftag = FILE_ATTRIBUTE_TAG_INFO::default();
    if unsafe {
        GetFileInformationByHandleEx(
            fguard.0,
            FileAttributeTagInfo,
            (&mut ftag as *mut FILE_ATTRIBUTE_TAG_INFO).cast(),
            size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
        )
    }
    .is_ok()
        && (ftag.FileAttributes & (FILE_ATTRIBUTE_DIRECTORY.0 | FILE_ATTRIBUTE_REPARSE_POINT.0))
            == 0
        && !is_cloud_recall_risk(ftag.FileAttributes, ftag.ReparseTag)
        && final_path_guid_u16_from_handle(fguard.0)
            .is_some_and(|fg| is_strict_descendant_verbatim_u16(&fg, parent_guid_no_nul))
    {
        clear_readonly_if_needed(fguard.0, ftag.FileAttributes);
        let disp = FILE_DISPOSITION_INFO { DeleteFile: true };
        unsafe {
            let _ = SetFileInformationByHandle(
                fguard.0,
                FileDispositionInfo,
                (&disp as *const FILE_DISPOSITION_INFO).cast(),
                size_of::<FILE_DISPOSITION_INFO>() as u32,
            );
        }
    }
}

fn list_direct_children_guid(dir_guid_no_nul: &[u16]) -> Vec<(String, bool, bool)> {
    let mut pat = dir_guid_no_nul.to_vec();
    if pat.last() != Some(&(b'\\' as u16)) {
        pat.push(b'\\' as u16);
    }
    pat.push(b'*' as u16);
    pat.push(0);

    let mut data = WIN32_FIND_DATAW::default();
    let Ok(find_h) = (unsafe {
        FindFirstFileExW(
            PCWSTR(pat.as_ptr()),
            FINDEX_INFO_LEVELS(1),
            (&mut data as *mut WIN32_FIND_DATAW).cast(),
            FINDEX_SEARCH_OPS(0),
            None,
            FIND_FIRST_EX_LARGE_FETCH,
        )
    }) else {
        return Vec::new();
    };
    if find_h == INVALID_HANDLE_VALUE {
        return Vec::new();
    }

    let mut out = Vec::new();
    loop {
        let name_len = data
            .cFileName
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(data.cFileName.len());
        let name_slice = &data.cFileName[..name_len];
        let is_dot = (name_len == 1 && name_slice[0] == b'.' as u16)
            || (name_len == 2 && name_slice[0] == b'.' as u16 && name_slice[1] == b'.' as u16);
        if !is_dot && !name_slice.is_empty() {
            if let Ok(name) = String::from_utf16(name_slice) {
                let is_dir = (data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY.0) != 0;
                let is_reparse = (data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0;
                out.push((name, is_dir, is_reparse));
            }
        }
        if unsafe { FindNextFileW(find_h, &mut data) }.is_err() {
            break;
        }
    }
    unsafe {
        let _ = FindClose(find_h);
    }
    out
}

fn try_remove_empty_rel_dir_under_guid(root_guid: &[u16], rel_segments: &[String]) {
    if rel_segments.is_empty() {
        return;
    }
    let mut cur = root_guid.to_vec();
    let mut guards: Vec<OwnedHandle> = Vec::new();
    for (idx, seg) in rel_segments.iter().enumerate() {
        let next = join_guid_child_no_nul(&cur, seg);
        let Some((guard, next_guid, attrs)) = open_pinned_dir_for_delete(&next, &cur) else {
            return;
        };
        if idx + 1 == rel_segments.len() {
            mark_dir_delete_if_empty(guard, attrs);
            return;
        }
        cur = next_guid;
        guards.push(guard);
    }
}

fn is_git_pack_artifact_name(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("pack-") else {
        return false;
    };
    let Some((hex, ext)) = rest.split_once('.') else {
        return false;
    };
    matches!(ext, "pack" | "idx" | "rev" | "mtimes" | "bitmap")
        && (hex.len() == 40 || hex.len() == 64)
        && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_git_loose_object_name(name: &str) -> bool {
    (name.len() == 38 || name.len() == 62) && name.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Exclusively created staging file handle locked against external writes, deletes, and renames
/// (`CREATE_NEW` + `FILE_SHARE_READ` ONLY, Fixes P0-1 & P0-2!).
///
/// Supports:
/// - Exclusive write & identity-verified independent re-open without ever releasing the lock;
/// - Handle-bound atomic no-overwrite publish directly into `BoundOutputDir` via
///   `SetFileInformationByHandle(FileRenameInfo)` (`ReplaceIfExists = false`) over lossless
///   `\\?\Volume{GUID}\...` UTF-16 while `bound_dir` pins all ancestors without `FILE_SHARE_DELETE`;
/// - Handle-bound deletion via `SetFileInformationByHandle(FileDispositionInfo)` so cleanup
///   can ONLY delete the exact file object created by this run!
pub struct LockedStagingFile {
    file: File,
    raw_handle: HANDLE,
    identity: FileIdentity,
}

// SAFETY: `LockedStagingFile` exclusively owns `file` (`raw_handle` is borrowed from `file`).
unsafe impl Send for LockedStagingFile {}

impl LockedStagingFile {
    /// Exclusively create a new staging file inside `bound_dir` (`CREATE_NEW`, never truncates!).
    pub fn create_exclusive(bound_dir: &BoundOutputDir, file_name: &str) -> Result<Self> {
        let wide = bound_dir.join_child_wide(file_name)?;
        let handle = unsafe {
            CreateFileW(
                PCWSTR(wide.as_ptr()),
                (FILE_GENERIC_READ | FILE_GENERIC_WRITE | DELETE).0,
                FILE_SHARE_READ, // NO WRITE, NO DELETE share!
                None,
                CREATE_NEW, // EXCLUSIVE! Fails if file or hardlink already exists!
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                None,
            )
        }
        .map_err(|e| {
            AtlasError::Platform(format!(
                "exclusive staging file creation failed for '{}': {e}",
                file_name
            ))
        })?;

        let file = unsafe { File::from_raw_handle(handle.0) };
        let identity = read_handle_identity(handle).ok_or_else(|| {
            AtlasError::Platform("failed to read FileId128 of exclusive staging file".to_string())
        })?;
        Ok(Self {
            file,
            raw_handle: handle,
            identity,
        })
    }

    pub fn file(&self) -> &File {
        &self.file
    }

    pub fn file_mut(&mut self) -> &mut File {
        &mut self.file
    }

    pub fn identity(&self) -> FileIdentity {
        self.identity
    }

    /// Independently reopen THIS staged file read-only via `bound_dir`'s native volume-GUID UTF-16 path
    /// (allowed by `FILE_SHARE_READ` while our exclusive write/delete lock stays held!) AND prove
    /// on the reopened handle that it is a non-reparse, non-cloud regular file with the EXACT SAME
    /// `FileIdentity` as `self` (Fixes Finding 2!).
    pub fn reopen_readonly_verified(
        &self,
        bound_dir: &BoundOutputDir,
        file_name: &str,
    ) -> Result<File> {
        let wide = bound_dir.join_child_wide(file_name)?;
        let handle = unsafe {
            CreateFileW(
                PCWSTR(wide.as_ptr()),
                FILE_GENERIC_READ.0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                None,
                OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT,
                None,
            )
        }
        .map_err(|e| {
            AtlasError::Platform(format!(
                "independent re-open of staging file '{}' failed: {e}",
                file_name
            ))
        })?;
        let file = unsafe { File::from_raw_handle(handle.0) };

        let mut tag = FILE_ATTRIBUTE_TAG_INFO::default();
        unsafe {
            GetFileInformationByHandleEx(
                handle,
                FileAttributeTagInfo,
                (&mut tag as *mut FILE_ATTRIBUTE_TAG_INFO).cast(),
                size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
            )
        }
        .map_err(|e| {
            AtlasError::Platform(format!("failed to verify reopened staging attrs: {e}"))
        })?;
        if (tag.FileAttributes & (FILE_ATTRIBUTE_DIRECTORY.0 | FILE_ATTRIBUTE_REPARSE_POINT.0)) != 0
            || is_cloud_recall_risk(tag.FileAttributes, tag.ReparseTag)
        {
            return Err(AtlasError::Platform(
                "reopened staging handle is not a regular local non-reparse file".to_string(),
            ));
        }
        if read_handle_identity(handle) != Some(self.identity) {
            return Err(AtlasError::Platform(
                "reopened staging handle FileIdentity mismatch (possible swap)".to_string(),
            ));
        }
        Ok(file)
    }

    /// Atomically publish THIS exact open, verified file handle into `bound_dir` under `dest_file_name`
    /// with `ReplaceIfExists = false` over lossless native `\\?\Volume{GUID}\...` UTF-16 (Fixes P0-2 & Finding 2!).
    pub fn publish_into_bound_dir(
        self,
        bound_dir: &BoundOutputDir,
        dest_file_name: &str,
    ) -> Result<FileIdentity> {
        let mut dest_wide = bound_dir.join_child_wide(dest_file_name)?;
        if dest_wide.last() == Some(&0) {
            dest_wide.pop();
        }
        let name_bytes_len = dest_wide.len() * size_of::<u16>();
        let header_offset = std::mem::offset_of!(FILE_RENAME_INFO, FileName);
        let total_bytes = header_offset + name_bytes_len + size_of::<u16>();
        let words = total_bytes.div_ceil(size_of::<u64>());
        let mut aligned_buf = vec![0u64; words];

        unsafe {
            let info = aligned_buf.as_mut_ptr().cast::<FILE_RENAME_INFO>();
            (*info).Anonymous.ReplaceIfExists = false;
            (*info).RootDirectory = HANDLE::default();
            (*info).FileNameLength = name_bytes_len as u32;
            let dst_chars = std::ptr::addr_of_mut!((*info).FileName).cast::<u16>();
            std::ptr::copy_nonoverlapping(dest_wide.as_ptr(), dst_chars, dest_wide.len());
            *dst_chars.add(dest_wide.len()) = 0;

            SetFileInformationByHandle(
                self.raw_handle,
                FileRenameInfo,
                aligned_buf.as_ptr().cast(),
                total_bytes as u32,
            )
            .map_err(|e| {
                AtlasError::Platform(format!(
                    "handle-bound atomic no-overwrite publish to '{}' failed: {e}",
                    dest_file_name
                ))
            })?;
        }

        let id = self.identity;
        drop(self.file);
        Ok(id)
    }

    /// Delete ONLY this exact file object via `FileDispositionInfo` on our held handle (Fixes P0-1!).
    pub fn delete_self(self) {
        let disp = FILE_DISPOSITION_INFO { DeleteFile: true };
        unsafe {
            let _ = SetFileInformationByHandle(
                self.raw_handle,
                FileDispositionInfo,
                (&disp as *const FILE_DISPOSITION_INFO).cast(),
                size_of::<FILE_DISPOSITION_INFO>() as u32,
            );
        }
        drop(self.file);
    }
}

/// Result of inspecting a single child entry directly under a pinned `BoundOutputDir` using ONE open handle
/// (Fixes Finding 6: identity, attributes, length, and SHA-256 come from the EXACT SAME file object!).
#[derive(Debug, Clone)]
pub enum PinnedChildInspect {
    Missing,
    RegularFile {
        identity: FileIdentity,
        bytes: u64,
        sha256: String,
    },
    Ambiguous(String),
}

/// Open `file_name` directly under `bound_dir` ONCE (`FILE_GENERIC_READ`, `FILE_SHARE_READ` ONLY —
/// denying external writers/renamers while hashing!), and return proven `Missing`, or single-handle
/// `(FileIdentity, bytes, sha256)`, or `Ambiguous(reason)` (Fixes Finding 6!).
pub fn inspect_child_under_pinned_dir(
    bound_dir: &BoundOutputDir,
    file_name: &str,
) -> Result<PinnedChildInspect> {
    let wide = bound_dir.join_child_wide(file_name)?;
    let handle = match unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            FILE_GENERIC_READ.0,
            FILE_SHARE_READ, // Block concurrent writes/renames/deletes while reading!
            None,
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        )
    } {
        Ok(h) if !h.is_invalid() => h,
        Err(_) => {
            // ONLY `ERROR_FILE_NOT_FOUND` (code 2) positively proves the final child does not exist
            // under the pinned directory! `ERROR_PATH_NOT_FOUND` (code 3) is ambiguous (Fixes R3 Finding 6!).
            let code = std::io::Error::last_os_error().raw_os_error().unwrap_or(0) as u32;
            if code == ERROR_FILE_NOT_FOUND.0 {
                return Ok(PinnedChildInspect::Missing);
            }
            return Ok(PinnedChildInspect::Ambiguous(format!("win32_err_{code}")));
        }
        _ => return Ok(PinnedChildInspect::Ambiguous("invalid_handle".to_string())),
    };
    let mut file = unsafe { File::from_raw_handle(handle.0) };

    let mut tag = FILE_ATTRIBUTE_TAG_INFO::default();
    if unsafe {
        GetFileInformationByHandleEx(
            handle,
            FileAttributeTagInfo,
            (&mut tag as *mut FILE_ATTRIBUTE_TAG_INFO).cast(),
            size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
        )
    }
    .is_err()
    {
        return Ok(PinnedChildInspect::Ambiguous(
            "inconclusive_handle_attributes".to_string(),
        ));
    }
    if is_cloud_recall_risk(tag.FileAttributes, tag.ReparseTag) {
        return Ok(PinnedChildInspect::Ambiguous("cloud_placeholder".to_string()));
    }
    if (tag.FileAttributes & (FILE_ATTRIBUTE_DIRECTORY.0 | FILE_ATTRIBUTE_REPARSE_POINT.0)) != 0 {
        return Ok(PinnedChildInspect::Ambiguous(
            "not_regular_local_file".to_string(),
        ));
    }

    let Some(identity) = read_handle_identity(handle) else {
        return Ok(PinnedChildInspect::Ambiguous("missing_file_identity".to_string()));
    };

    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                hasher.update(&buf[..n]);
                total = total.saturating_add(n as u64);
            }
            Err(e) => {
                return Ok(PinnedChildInspect::Ambiguous(format!("read_error:{e}")));
            }
        }
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(PinnedChildInspect::RegularFile {
        identity,
        bytes: total,
        sha256: hex,
    })
}

/// Delete a child staging file directly under `bound_dir` ONLY if its current open handle matches
/// `expected_identity` and is a regular non-reparse, non-cloud file (Fixes P0-1 & Finding 6!).
pub fn delete_child_under_pinned_dir_if_identity_matches(
    bound_dir: &BoundOutputDir,
    file_name: &str,
    expected_identity: FileIdentity,
) -> bool {
    let Ok(wide) = bound_dir.join_child_wide(file_name) else {
        return false;
    };
    delete_wide_if_identity_matches(&wide, expected_identity)
}

/// Delete a file by path ONLY if its current open handle matches `expected_identity` and is a regular
/// non-reparse, non-cloud file (Fixes P0-1!).
pub fn delete_file_if_identity_matches(path: &Path, expected_identity: FileIdentity) -> bool {
    let wide = to_win32_wide_path(path);
    delete_wide_if_identity_matches(&wide, expected_identity)
}

fn delete_wide_if_identity_matches(wide: &[u16], expected_identity: FileIdentity) -> bool {
    let Ok(handle) = (unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            (FILE_READ_ATTRIBUTES | DELETE).0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        )
    }) else {
        return false;
    };
    let guard = OwnedHandle(handle);

    let mut tag = FILE_ATTRIBUTE_TAG_INFO::default();
    if unsafe {
        GetFileInformationByHandleEx(
            guard.0,
            FileAttributeTagInfo,
            (&mut tag as *mut FILE_ATTRIBUTE_TAG_INFO).cast(),
            size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
        )
    }
    .is_err()
    {
        return false;
    }
    if (tag.FileAttributes & (FILE_ATTRIBUTE_DIRECTORY.0 | FILE_ATTRIBUTE_REPARSE_POINT.0)) != 0
        || is_cloud_recall_risk(tag.FileAttributes, tag.ReparseTag)
    {
        return false;
    }
    if read_handle_identity(guard.0) != Some(expected_identity) {
        return false;
    }

    let disp = FILE_DISPOSITION_INFO { DeleteFile: true };
    unsafe {
        SetFileInformationByHandle(
            guard.0,
            FileDispositionInfo,
            (&disp as *const FILE_DISPOSITION_INFO).cast(),
            size_of::<FILE_DISPOSITION_INFO>() as u32,
        )
        .is_ok()
    }
}

/// Open a regular file inside `root` by pinning `root` AND EVERY intermediate directory handle
/// (WITHOUT `FILE_SHARE_DELETE`!) simultaneously for the entire walk, requiring `expected_root_identity`,
/// failing CLOSED on every inconclusive attribute/final-path query, and enforcing exact native UTF-16
/// `VOLUME_NAME_GUID` containment with ZERO case folding (Fixes P0-3 & Finding 3!).
pub enum SafeDescendantOpen {
    File(File),
    Skip(String),
}

pub fn open_verified_descendant_file(
    root: &Path,
    expected_root_identity: FileIdentity,
    rel_posix: &str,
) -> Result<SafeDescendantOpen> {
    // 1. Open and PIN root WITHOUT FILE_SHARE_DELETE so it cannot be swapped/renamed while walking!
    let root_wide = to_win32_wide_path(root);
    let root_h = unsafe {
        CreateFileW(
            PCWSTR(root_wide.as_ptr()),
            (FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES).0,
            FILE_SHARE_READ | FILE_SHARE_WRITE, // NO FILE_SHARE_DELETE!
            None,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        )
    }
    .map_err(|e| AtlasError::Platform(format!("failed to open and pin ZIP source root: {e}")))?;
    let root_guard = OwnedHandle(root_h);

    let mut root_tag = FILE_ATTRIBUTE_TAG_INFO::default();
    unsafe {
        GetFileInformationByHandleEx(
            root_guard.0,
            FileAttributeTagInfo,
            (&mut root_tag as *mut FILE_ATTRIBUTE_TAG_INFO).cast(),
            size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
        )
    }
    .map_err(|e| AtlasError::Platform(format!("failed to verify ZIP source root attrs: {e}")))?;
    if (root_tag.FileAttributes & FILE_ATTRIBUTE_DIRECTORY.0) == 0
        || (root_tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0
        || is_cloud_recall_risk(root_tag.FileAttributes, root_tag.ReparseTag)
    {
        return Err(AtlasError::InvalidArgument(
            "source project root is no longer a regular local non-reparse directory".to_string(),
        ));
    }
    if read_handle_identity(root_guard.0) != Some(expected_root_identity) {
        return Err(AtlasError::InvalidArgument(
            "source project root physical identity changed since plan creation".to_string(),
        ));
    }
    let root_guid_u16 = final_path_guid_u16_from_handle(root_guard.0).ok_or_else(|| {
        AtlasError::InvalidArgument(
            "failed to resolve local volume GUID path of ZIP source root".to_string(),
        )
    })?;

    let segments: Vec<&str> = rel_posix.split('/').collect();
    if segments.is_empty()
        || segments
            .iter()
            .any(|s| s.is_empty() || *s == "." || *s == ".." || s.contains('\\') || s.contains('\0'))
    {
        return Ok(SafeDescendantOpen::Skip("invalid_rel_path".to_string()));
    }

    // 2. Walk EVERY intermediate directory component, pinning EACH directory handle WITHOUT
    //    `FILE_SHARE_DELETE` in `pinned_ancestors` until AFTER the leaf handle is opened & verified!
    let mut pinned_ancestors: Vec<OwnedHandle> = Vec::with_capacity(segments.len());
    let mut cur_guid_u16 = root_guid_u16.clone();

    for seg in &segments[..segments.len() - 1] {
        let next_wide = append_wide_child(&cur_guid_u16, seg);
        let dh = match unsafe {
            CreateFileW(
                PCWSTR(next_wide.as_ptr()),
                (FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES).0,
                FILE_SHARE_READ | FILE_SHARE_WRITE, // NO FILE_SHARE_DELETE!
                None,
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                None,
            )
        } {
            Ok(h) if !h.is_invalid() => OwnedHandle(h),
            _ => {
                return Ok(match classify_last_error() {
                    ProbeAttrErr::Missing => SafeDescendantOpen::Skip("missing_ancestor".to_string()),
                    _ => SafeDescendantOpen::Skip("inaccessible_ancestor".to_string()),
                });
            }
        };

        let mut d_tag = FILE_ATTRIBUTE_TAG_INFO::default();
        if unsafe {
            GetFileInformationByHandleEx(
                dh.0,
                FileAttributeTagInfo,
                (&mut d_tag as *mut FILE_ATTRIBUTE_TAG_INFO).cast(),
                size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
            )
        }
        .is_err()
        {
            return Ok(SafeDescendantOpen::Skip(
                "inconclusive_ancestor_handle_check".to_string(),
            ));
        }
        if is_cloud_recall_risk(d_tag.FileAttributes, d_tag.ReparseTag) {
            return Ok(SafeDescendantOpen::Skip(
                "cloud_placeholder_ancestor".to_string(),
            ));
        }
        if (d_tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0 {
            return Ok(SafeDescendantOpen::Skip(
                "reparse_point_ancestor".to_string(),
            ));
        }
        if (d_tag.FileAttributes & FILE_ATTRIBUTE_DIRECTORY.0) == 0 {
            return Ok(SafeDescendantOpen::Skip("non_directory_ancestor".to_string()));
        }

        let Some(next_guid) = final_path_guid_u16_from_handle(dh.0) else {
            return Ok(SafeDescendantOpen::Skip(
                "inconclusive_ancestor_final_path".to_string(),
            ));
        };
        if !is_strict_descendant_verbatim_u16(&next_guid, &cur_guid_u16) {
            return Ok(SafeDescendantOpen::Skip(
                "escaped_ancestor_containment".to_string(),
            ));
        }
        cur_guid_u16 = next_guid;
        pinned_ancestors.push(dh);
    }

    // 3. Open leaf directly under the pinned parent native UTF-16 path WITHOUT following reparse points!
    let leaf_wide = append_wide_child(&cur_guid_u16, segments[segments.len() - 1]);
    // Pre-open metadata-only check so an offline cloud placeholder is NEVER hydrated by FILE_GENERIC_READ!
    let leaf_meta_h = match unsafe {
        CreateFileW(
            PCWSTR(leaf_wide.as_ptr()),
            FILE_READ_ATTRIBUTES.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        )
    } {
        Ok(h) if !h.is_invalid() => OwnedHandle(h),
        _ => {
            return Ok(match classify_last_error() {
                ProbeAttrErr::Missing => SafeDescendantOpen::Skip("missing_in_working_tree".to_string()),
                _ => SafeDescendantOpen::Skip("inaccessible_file".to_string()),
            });
        }
    };
    let mut pre_tag = FILE_ATTRIBUTE_TAG_INFO::default();
    if unsafe {
        GetFileInformationByHandleEx(
            leaf_meta_h.0,
            FileAttributeTagInfo,
            (&mut pre_tag as *mut FILE_ATTRIBUTE_TAG_INFO).cast(),
            size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
        )
    }
    .is_err()
    {
        return Ok(SafeDescendantOpen::Skip(
            "inconclusive_preopen_attribute_check".to_string(),
        ));
    }
    if is_cloud_recall_risk(pre_tag.FileAttributes, pre_tag.ReparseTag) {
        return Ok(SafeDescendantOpen::Skip("cloud_placeholder".to_string()));
    }
    if (pre_tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0 {
        return Ok(SafeDescendantOpen::Skip("reparse_point".to_string()));
    }
    if (pre_tag.FileAttributes & FILE_ATTRIBUTE_DIRECTORY.0) != 0 {
        return Ok(SafeDescendantOpen::Skip(
            "submodule_or_directory_entry".to_string(),
        ));
    }
    drop(leaf_meta_h);

    let fh = unsafe {
        CreateFileW(
            PCWSTR(leaf_wide.as_ptr()),
            FILE_GENERIC_READ.0,
            FILE_SHARE_READ,
            None,
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        )
    }
    .map_err(|e| {
        AtlasError::Platform(format!("open verified file '{}' failed: {e}", rel_posix))
    })?;
    let file = unsafe { File::from_raw_handle(fh.0) };

    let mut f_tag = FILE_ATTRIBUTE_TAG_INFO::default();
    if unsafe {
        GetFileInformationByHandleEx(
            fh,
            FileAttributeTagInfo,
            (&mut f_tag as *mut FILE_ATTRIBUTE_TAG_INFO).cast(),
            size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
        )
    }
    .is_err()
    {
        return Ok(SafeDescendantOpen::Skip(
            "inconclusive_handle_attribute_check".to_string(),
        ));
    }
    if is_cloud_recall_risk(f_tag.FileAttributes, f_tag.ReparseTag) {
        return Ok(SafeDescendantOpen::Skip("cloud_placeholder".to_string()));
    }
    if (f_tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0 {
        return Ok(SafeDescendantOpen::Skip("reparse_point".to_string()));
    }
    if (f_tag.FileAttributes & FILE_ATTRIBUTE_DIRECTORY.0) != 0 {
        return Ok(SafeDescendantOpen::Skip("directory_entry".to_string()));
    }

    // Fail-closed exact native UTF-16 containment check (NEVER falls through on None, ZERO case folding! Fixes Finding 3!).
    let Some(leaf_guid) = final_path_guid_u16_from_handle(fh) else {
        return Ok(SafeDescendantOpen::Skip(
            "inconclusive_leaf_final_path".to_string(),
        ));
    };
    if !is_strict_descendant_verbatim_u16(&leaf_guid, &cur_guid_u16)
        || !is_strict_descendant_verbatim_u16(&leaf_guid, &root_guid_u16)
    {
        return Ok(SafeDescendantOpen::Skip("escaped_project_root".to_string()));
    }

    // Keep pinned_ancestors alive strictly until after leaf verification completes!
    drop(pinned_ancestors);
    drop(root_guard);
    Ok(SafeDescendantOpen::File(file))
}
