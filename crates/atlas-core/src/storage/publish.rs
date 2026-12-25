use crate::error::{AtlasError, Result};
use crate::model::FileIdentity;
use crate::plan::OutputDirBinding;
use crate::platform::{
    BoundOutputDir, LockedStagingFile, delete_file_if_identity_matches, probe_location,
    resolve_final_path,
};
use crate::storage::size::is_same_or_inside_path;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

/// Compute lowercase hex SHA-256 and exact byte length of a local file by path.
pub fn hash_file_sha256(path: &Path) -> Result<(String, u64)> {
    let mut file = File::open(path)?;
    hash_open_file_from_start(&mut file)
}

/// Compute lowercase hex SHA-256 and exact byte length directly from an already-open locked handle!
pub fn hash_open_file_from_start(file: &mut File) -> Result<(String, u64)> {
    file.seek(SeekFrom::Start(0))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok((hex, total))
}

/// Open, pin, and validate the bound output parent directory against handle identity AND all
/// forbidden source/repo/worktree/gitdir paths (Fixes P0-2!).
///
/// The returned `BoundOutputDir` holds an open directory HANDLE without `FILE_SHARE_DELETE`,
/// preventing deletion/rename/redirection of the directory or its ancestors through publication!
pub fn pin_and_verify_output_dir(
    output_dir: &Path,
    expected_identity: Option<FileIdentity>,
    forbidden_dirs: &[PathBuf],
) -> Result<(BoundOutputDir, OutputDirBinding)> {
    let pinned = BoundOutputDir::open_and_pin(output_dir, expected_identity)?;
    let pinned_final = PathBuf::from(pinned.final_path());
    let pinned_id = pinned.identity();

    for forb in forbidden_dirs {
        if is_same_or_inside_path(output_dir, forb) || is_same_or_inside_path(&pinned_final, forb) {
            return Err(AtlasError::InvalidArgument(format!(
                "output directory {} cannot be inside source/repo path {}",
                pinned.final_path(),
                forb.display()
            )));
        }
        let f_probe = probe_location(forb, false);
        if f_probe.identity == Some(pinned_id) {
            return Err(AtlasError::InvalidArgument(format!(
                "output directory {} aliases forbidden source/repo path {}",
                pinned.final_path(),
                forb.display()
            )));
        }
        if let Some(forb_final) = resolve_final_path(forb) {
            if is_same_or_inside_path(&pinned_final, Path::new(&forb_final)) {
                return Err(AtlasError::InvalidArgument(format!(
                    "output directory {} resolves inside forbidden path {}",
                    pinned.final_path(),
                    forb_final
                )));
            }
        }
    }

    let binding = OutputDirBinding {
        output_dir: pinned.final_path().to_string(),
        final_path: pinned.final_path().to_string(),
        identity: Some(pinned_id),
    };
    Ok((pinned, binding))
}

/// Atomically publish a locked, verified staging file handle directly into `bound_dir` under
/// `dest_file_name` WITHOUT EVER OVERWRITING an existing file (Fixes P0-2 & Finding 2!).
pub fn publish_locked_no_overwrite(
    staged: LockedStagingFile,
    bound_dir: &BoundOutputDir,
    dest_file_name: &str,
) -> Result<FileIdentity> {
    staged.publish_into_bound_dir(bound_dir, dest_file_name)
}

/// Delete a staged temp file ONLY when its exact `FileIdentity` matches the object created by THIS run
/// (Fixes P0-1: impossible to delete any foreign file or hardlink!).
pub fn cleanup_temp_verified_identity(path: &Path, expected_identity: Option<FileIdentity>) {
    if let Some(id) = expected_identity {
        let _ = delete_file_if_identity_matches(path, id);
    }
}

/// Construct a unique private staging filename (relative to `BoundOutputDir`).
pub fn make_private_temp_filename(run_id: &str, item_n: i64, ext: &str) -> String {
    let short_run = &run_id[..run_id.len().min(12)];
    format!(".atlas-tmp-{short_run}-{item_n}.{ext}.part")
}

/// Sanitize a project name into a Windows-safe filename stem.
pub fn sanitize_filename_stem(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for ch in name.chars() {
        let invalid = matches!(
            ch,
            '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*' | '\0'..='\x1f'
        );
        if invalid {
            out.push('_');
        } else {
            out.push(ch);
        }
    }
    let trimmed = out.trim().trim_matches('.');
    let stem = if trimmed.is_empty() { "project" } else { trimmed };
    let upper = stem.to_ascii_uppercase();
    let is_reserved = matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    );
    if is_reserved {
        format!("_{stem}")
    } else {
        stem.chars().take(64).collect()
    }
}
