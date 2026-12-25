#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use atlas_core::maintenance::whitelist::{
    canonicalize_security_path, is_hard_protected_path, lexical_normalize_windows_key,
};
use atlas_core::platform::BoundOutputDir;
use std::path::Path;
use std::sync::mpsc;
use std::time::Duration;

/// Hard finite watchdog timeout for the elevated `--atlas-mft-scan` helper so a stalled volume
/// or driver call can NEVER leave an elevated process or caller waiting `INFINITE`.
const MFT_SCAN_TIMEOUT: Duration = Duration::from_secs(45);

#[cfg(windows)]
mod mft_safe_io {
    use std::ffi::c_void;
    use std::ptr::{null, null_mut};

    const GENERIC_WRITE: u32 = 0x4000_0000;
    const FILE_READ_ATTRIBUTES: u32 = 0x0000_0080;
    const CREATE_NEW: u32 = 1;
    const FILE_ATTRIBUTE_NORMAL: u32 = 0x0000_0080;
    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_STANDARD_INFO_CLASS: u32 = 1;
    const FILE_ATTRIBUTE_TAG_INFO_CLASS: u32 = 9;
    const INVALID_HANDLE_VALUE: *mut c_void = -1isize as *mut c_void;

    #[repr(C)]
    #[derive(Default)]
    struct FileStandardInfo {
        allocation_size: i64,
        end_of_file: i64,
        number_of_links: u32,
        delete_pending: u8,
        directory: u8,
        _pad: [u8; 2],
    }

    #[repr(C)]
    #[derive(Default)]
    struct FileAttributeTagInfo {
        file_attributes: u32,
        reparse_tag: u32,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateFileW(
            lp_file_name: *const u16,
            dw_desired_access: u32,
            dw_share_mode: u32,
            lp_security_attributes: *mut c_void,
            dw_creation_disposition: u32,
            dw_flags_and_attributes: u32,
            h_template_file: *mut c_void,
        ) -> *mut c_void;

        fn GetFileInformationByHandleEx(
            h_file: *mut c_void,
            file_information_class: u32,
            lp_file_information: *mut c_void,
            dw_buffer_size: u32,
        ) -> i32;

        fn WriteFile(
            h_file: *mut c_void,
            lp_buffer: *const u8,
            n_number_of_bytes_to_write: u32,
            lp_number_of_bytes_written: *mut u32,
            lp_overlapped: *mut c_void,
        ) -> i32;

        fn FlushFileBuffers(h_file: *mut c_void) -> i32;
        fn CloseHandle(h_object: *mut c_void) -> i32;
    }

    struct OwnedRawHandle(*mut c_void);
    impl Drop for OwnedRawHandle {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    /// Exclusively create a brand-new regular file at `wide_nul_path` (`\\?\Volume{GUID}\...\<file>`):
    /// - `CREATE_NEW` refuses to overwrite ANY pre-existing file, symlink, or hardlink.
    /// - `FILE_FLAG_OPEN_REPARSE_POINT` refuses to follow reparse points.
    /// - `dwShareMode = 0` prevents concurrent tampering while writing.
    /// - Post-create `GetFileInformationByHandleEx` verifies non-reparse, non-dir, and `number_of_links == 1`.
    pub fn create_new_verified_file_and_write(
        wide_nul_path: &[u16],
        payload: &[u8],
    ) -> Result<(), String> {
        let raw_h = unsafe {
            CreateFileW(
                wide_nul_path.as_ptr(),
                GENERIC_WRITE | FILE_READ_ATTRIBUTES,
                0, // Exclusive access — zero sharing while writing elevated output
                null_mut(),
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                null_mut(),
            )
        };
        if raw_h.is_null() || raw_h == INVALID_HANDLE_VALUE {
            let err = std::io::Error::last_os_error();
            return Err(format!("refused to create MFT output file (CREATE_NEW): {err}"));
        }
        let handle = OwnedRawHandle(raw_h);

        let mut tag_info = FileAttributeTagInfo::default();
        let tag_ok = unsafe {
            GetFileInformationByHandleEx(
                handle.0,
                FILE_ATTRIBUTE_TAG_INFO_CLASS,
                (&mut tag_info as *mut FileAttributeTagInfo).cast(),
                std::mem::size_of::<FileAttributeTagInfo>() as u32,
            )
        };
        if tag_ok == 0
            || (tag_info.file_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0
            || (tag_info.file_attributes & FILE_ATTRIBUTE_DIRECTORY) != 0
        {
            return Err("MFT output handle failed non-reparse/regular-file verification".to_string());
        }

        let mut std_info = FileStandardInfo::default();
        let std_ok = unsafe {
            GetFileInformationByHandleEx(
                handle.0,
                FILE_STANDARD_INFO_CLASS,
                (&mut std_info as *mut FileStandardInfo).cast(),
                std::mem::size_of::<FileStandardInfo>() as u32,
            )
        };
        if std_ok == 0 || std_info.directory != 0 || std_info.number_of_links != 1 {
            return Err(format!(
                "MFT output handle failed single-link verification (links={})",
                std_info.number_of_links
            ));
        }

        let mut offset = 0usize;
        while offset < payload.len() {
            let chunk = &payload[offset..(offset + 64 * 1024).min(payload.len())];
            let mut written = 0u32;
            let ok = unsafe {
                WriteFile(
                    handle.0,
                    chunk.as_ptr(),
                    chunk.len() as u32,
                    &mut written,
                    null_mut(),
                )
            };
            if ok == 0 || written == 0 {
                let err = std::io::Error::last_os_error();
                return Err(format!("WriteFile failed on MFT output: {err}"));
            }
            offset += written as usize;
        }

        let _ = null::<u16>();
        let _ = unsafe { FlushFileBuffers(handle.0) };
        Ok(())
    }
}

fn is_valid_mft_output_filename(drive: char, file_name: &str) -> bool {
    let expected_prefix = format!("atlas-mft-{}-", drive.to_ascii_uppercase());
    let Some(rest) = file_name.strip_prefix(&expected_prefix) else {
        return false;
    };
    let Some(id_part) = rest.strip_suffix(".json") else {
        return false;
    };
    if id_part.len() < 8 || id_part.len() > 64 {
        return false;
    }
    id_part
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn is_allowed_mft_temp_dir(final_dir: &Path) -> bool {
    if is_hard_protected_path(final_dir).is_some() {
        return false;
    }
    let norm = canonicalize_security_path(final_dir);
    if norm.is_empty() {
        return false;
    }

    // Never allow writing elevated output into Windows / Program Files / ProgramData.
    if norm.starts_with(r"c:\windows")
        || norm.starts_with(r"c:\program files")
        || norm.starts_with(r"c:\programdata")
    {
        return false;
    }
    if let Ok(sys_root) = std::env::var("SystemRoot") {
        let sr = lexical_normalize_windows_key(&sys_root);
        if !sr.is_empty() && (norm == sr || norm.starts_with(&format!(r"{sr}\"))) {
            return false;
        }
    }

    // 1. Exact match to current process temp dir (`std::env::temp_dir()`, `%TEMP%`, `%TMP%`).
    let mut allowed_temps = vec![canonicalize_security_path(&std::env::temp_dir())];
    for var in ["TEMP", "TMP"] {
        if let Ok(v) = std::env::var(var) {
            allowed_temps.push(canonicalize_security_path(Path::new(&v)));
        }
    }
    if allowed_temps.iter().any(|t| !t.is_empty() && norm == *t) {
        return true;
    }

    // 2. Cross-account UAC elevation support: allow `<drive>:\users\<single_user>\appdata\local\temp`
    //    so an elevated Admin helper can write back to the non-elevated invoking user's Local\Temp.
    let bytes = norm.as_bytes();
    if bytes.len() > 10 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\' {
        let parts: Vec<&str> = norm[3..].split('\\').collect();
        if parts.len() == 5
            && parts[0] == "users"
            && !parts[1].is_empty()
            && parts[1] != "."
            && parts[1] != ".."
            && parts[2] == "appdata"
            && parts[3] == "local"
            && parts[4] == "temp"
        {
            return true;
        }
    }

    false
}

/// Anti-EoP safe output writer for elevated `--atlas-mft-scan`:
/// - Strictly validates filename format (`atlas-mft-<DRIVE>-<id>.json`), rejecting traversal & arbitrary paths.
/// - Pins the parent directory via `BoundOutputDir::open_and_pin` (rejecting symlinks/junctions/UNC/cloud,
///   holding it without `FILE_SHARE_DELETE`, and resolving its local `VOLUME_NAME_GUID` path).
/// - Verifies the resolved canonical parent is an allowed user Temp directory (never System32/Windows/etc.).
/// - Exclusively creates a brand-new regular file via `CREATE_NEW | FILE_FLAG_OPEN_REPARSE_POINT`
///   and verifies `number_of_links == 1` + non-reparse before writing a single byte.
fn safe_write_mft_output(drive: char, out_path: &Path, payload: &[u8]) -> Result<(), String> {
    if !drive.is_ascii_alphabetic() {
        return Err("invalid drive letter".to_string());
    }
    let raw_str = out_path.to_string_lossy();
    if raw_str.contains("..") || raw_str.contains('\0') {
        return Err("MFT output path contains forbidden traversal characters".to_string());
    }

    let file_name = out_path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| "missing MFT output filename".to_string())?;
    if !is_valid_mft_output_filename(drive, file_name) {
        return Err(format!(
            "MFT output filename does not match expected pattern: {file_name}"
        ));
    }

    let parent = out_path
        .parent()
        .ok_or_else(|| "missing MFT output parent directory".to_string())?;
    let pinned_dir = BoundOutputDir::open_and_pin(parent, None)
        .map_err(|e| format!("MFT output parent failed pinned local-dir verification: {e}"))?;

    let final_parent = Path::new(pinned_dir.final_path());
    if !is_allowed_mft_temp_dir(final_parent) {
        return Err(format!(
            "refused to write elevated MFT output outside user Temp directory: {}",
            final_parent.display()
        ));
    }

    let child_wide = pinned_dir
        .join_child_wide(file_name)
        .map_err(|e| format!("failed to construct pinned volume-GUID child path: {e}"))?;

    #[cfg(windows)]
    {
        mft_safe_io::create_new_verified_file_and_write(&child_wide, payload)
    }
    #[cfg(not(windows))]
    {
        let _ = (child_wide, payload);
        Err("elevated MFT scan output is only supported on Windows".to_string())
    }
}

fn run_elevated_mft_helper(drive_arg: &str, out_path: &Path) -> i32 {
    if drive_arg.len() != 1 {
        return 2;
    }
    let Some(drive) = drive_arg.chars().next().filter(|c| c.is_ascii_alphabetic()) else {
        return 2;
    };

    // Fail-fast path validation BEFORE spending time reading $MFT!
    let Some(fname) = out_path.file_name().and_then(|s| s.to_str()) else {
        return 2;
    };
    if !is_valid_mft_output_filename(drive, fname) {
        return 2;
    }
    let Some(parent) = out_path.parent() else {
        return 2;
    };
    let Ok(pinned_precheck) = BoundOutputDir::open_and_pin(parent, None) else {
        return 2;
    };
    if !is_allowed_mft_temp_dir(Path::new(pinned_precheck.final_path())) {
        return 2;
    }
    drop(pinned_precheck);

    // Run `$MFT` scan under a strict finite timeout (`MFT_SCAN_TIMEOUT = 45s`) instead of unbounded wait.
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let res = atlas_core::maintenance::analyze::analyze_drive_mft_tree(drive);
        let _ = tx.send(res);
    });

    match rx.recv_timeout(MFT_SCAN_TIMEOUT) {
        Ok(Ok(tree)) => match serde_json::to_vec(&tree) {
            Ok(json) => match safe_write_mft_output(drive, out_path, &json) {
                Ok(()) => 0,
                Err(_) => 3,
            },
            Err(_) => 1,
        },
        Ok(Err(_)) => 1,
        Err(mpsc::RecvTimeoutError::Timeout) => 124,
        Err(mpsc::RecvTimeoutError::Disconnected) => 1,
    }
}

fn main() {
    // Opt-in UAC-elevated one-shot NTFS $MFT turbo scanner invoked ONLY when user clicks "极速全盘 (MFT)"
    let args: Vec<String> = std::env::args().collect();
    if args.len() >= 4 && args[1] == "--atlas-mft-scan" {
        let code = run_elevated_mft_helper(&args[2], Path::new(&args[3]));
        std::process::exit(code);
    }

    atlas_desktop_lib::run();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn unique_id() -> String {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        format!("{:x}{:x}", std::process::id(), nanos)
    }

    #[test]
    fn mft_safe_writer_accepts_fresh_temp_file_and_rejects_overwrite() {
        let fname = format!("atlas-mft-C-{}.json", unique_id());
        let target = std::env::temp_dir().join(&fname);
        let _ = std::fs::remove_file(&target);

        safe_write_mft_output('C', &target, br#"{"ok":true}"#).expect("fresh temp output succeeds");
        assert_eq!(std::fs::read_to_string(&target).unwrap(), r#"{"ok":true}"#);

        // Pre-existing file MUST be rejected (`CREATE_NEW` anti-EoP guard).
        let err = safe_write_mft_output('C', &target, br#"{"evil":true}"#).unwrap_err();
        assert!(err.contains("CREATE_NEW"));
        assert_eq!(std::fs::read_to_string(&target).unwrap(), r#"{"ok":true}"#);

        let _ = std::fs::remove_file(&target);
    }

    #[test]
    fn mft_safe_writer_rejects_system_paths_traversal_and_bad_names() {
        assert!(
            safe_write_mft_output(
                'C',
                Path::new(r"C:\Windows\System32\atlas-mft-C-12345678.json"),
                b"{}"
            )
            .is_err()
        );
        assert!(
            safe_write_mft_output(
                'C',
                &std::env::temp_dir().join(r"..\atlas-mft-C-12345678.json"),
                b"{}"
            )
            .is_err()
        );
        assert!(
            safe_write_mft_output('C', &std::env::temp_dir().join("evil.dll"), b"{}").is_err()
        );
        // Drive mismatch in filename
        assert!(
            safe_write_mft_output(
                'D',
                &std::env::temp_dir().join("atlas-mft-C-12345678.json"),
                b"{}"
            )
            .is_err()
        );
    }

    #[test]
    fn mft_safe_writer_rejects_junction_parent_directory() {
        let base = std::env::temp_dir().join(format!("repoastra-mft-junc-{}", unique_id()));
        let real_target = base.join("real_target");
        let junc = base.join("junc_parent");
        std::fs::create_dir_all(&real_target).unwrap();

        let status = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &junc.to_string_lossy(),
                &real_target.to_string_lossy(),
            ])
            .status()
            .expect("mklink /J");
        assert!(status.success());

        let out_file: PathBuf = junc.join(format!("atlas-mft-C-{}.json", unique_id()));
        let res = safe_write_mft_output('C', &out_file, b"{}");
        assert!(res.is_err(), "junction parent MUST be rejected");
        assert!(!real_target.join(out_file.file_name().unwrap()).exists());

        let _ = std::fs::remove_dir(&junc);
        let _ = std::fs::remove_dir_all(&base);
    }
}
