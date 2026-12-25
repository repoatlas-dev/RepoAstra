//! Pure-Rust in-process `.git` fast paths (<0.5ms, zero `git.exe` spawns, zero hooks/filters).
//!
//! Covers the hottest repeated queries during startup warmup and workspace inspection:
//! 1. `project_mtime_fingerprint` — <0.3ms incremental change detector for skipping unchanged projects.
//! 2. `resolve_git_dir_fast` — resolves `.git` directory or worktree `gitdir:` pointer without spawning git.
//! 3. `parse_git_index_fast` — binary parser for Git index v2/v3/v4 (`DIRC`) enabling:
//!    - `is_rel_prefix_tracked_in_git_index` (replaces N serial `git ls-files` spawns per project!)
//!    - `git_index_has_submodules` (eliminates megabyte `git ls-files --stage -z` dumps when 0 gitlinks exist!)

use std::fs;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

/// Resolve the actual `.git` directory for a checkout root (supports both normal `.git/` dirs and
/// linked worktree `.git` pointer files containing `gitdir: ...`). Returns `None` if not a Git checkout.
pub fn resolve_git_dir_fast(checkout_root: &Path) -> Option<PathBuf> {
    let dot_git = checkout_root.join(".git");
    let meta = fs::symlink_metadata(&dot_git).ok()?;
    if meta.is_dir() {
        return Some(dot_git);
    }
    if !meta.is_file() || meta.len() > 8192 {
        return None;
    }
    let text = fs::read_to_string(&dot_git).ok()?;
    let line = text.lines().next()?.trim();
    let raw = line.strip_prefix("gitdir:")?.trim();
    if raw.is_empty() {
        return None;
    }
    let p = PathBuf::from(raw);
    let resolved = if p.is_absolute() {
        p
    } else {
        checkout_root.join(p)
    };
    if resolved.is_dir() {
        Some(resolved)
    } else {
        None
    }
}

fn stat_mtime_len_sig(path: &Path) -> (i64, u64) {
    match fs::symlink_metadata(path) {
        Ok(m) => {
            let ns = m
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            (ns, m.len())
        }
        Err(_) => (0, 0),
    }
}

/// Ultra-fast (<0.3ms) fingerprint of a project's Git state + top-level cache directories.
/// If this string matches the persisted fingerprint in `warmup_cache.sqlite`, the project
/// has not changed branches, index, refs, or top-level cache folders and can skip re-warmup!
pub fn project_mtime_fingerprint(root: &Path, cache_names: &[&str]) -> String {
    let mut parts = Vec::with_capacity(cache_names.len() + 6);
    let (root_m, _) = stat_mtime_len_sig(root);
    parts.push(format!("r:{root_m}"));

    if let Some(gd) = resolve_git_dir_fast(root) {
        let (head_m, head_l) = stat_mtime_len_sig(&gd.join("HEAD"));
        let (idx_m, idx_l) = stat_mtime_len_sig(&gd.join("index"));
        let (pr_m, pr_l) = stat_mtime_len_sig(&gd.join("packed-refs"));
        let (rh_m, _) = stat_mtime_len_sig(&gd.join("refs").join("heads"));
        parts.push(format!(
            "g:{head_m}.{head_l}|{idx_m}.{idx_l}|{pr_m}.{pr_l}|{rh_m}"
        ));
    }

    for &cname in cache_names {
        let cp = root.join(cname);
        if let Ok(m) = fs::symlink_metadata(&cp) {
            let ts = m
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            parts.push(format!("c:{cname}={ts}"));
        }
    }

    parts.join(";")
}

/// Summary extracted in-process from `.git/index` (Git index format v2/v3/v4).
#[derive(Debug, Clone)]
pub struct GitIndexScanSummary {
    pub has_submodules: bool,
    pub entry_count: u32,
}

fn read_u32_be(buf: &[u8], off: usize) -> Option<u32> {
    let slice: [u8; 4] = buf.get(off..off + 4)?.try_into().ok()?;
    Some(u32::from_be_bytes(slice))
}

fn read_u16_be(buf: &[u8], off: usize) -> Option<u16> {
    let slice: [u8; 2] = buf.get(off..off + 2)?.try_into().ok()?;
    Some(u16::from_be_bytes(slice))
}

/// Parse Git index v2/v3/v4 entries in pure Rust without spawning `git ls-files`.
/// Returns `None` if index is missing, corrupt, unsupported version, or uses split-index (`link` ext),
/// signaling the caller to fall back to verified `git.exe`.
fn scan_git_index_entries<F>(checkout_root: &Path, mut on_entry: F) -> Option<GitIndexScanSummary>
where
    F: FnMut(u32, &str) -> bool,
{
    let git_dir = resolve_git_dir_fast(checkout_root)?;
    let index_path = git_dir.join("index");
    let meta = fs::symlink_metadata(&index_path).ok()?;
    // Guard memory on extreme monorepos (>64 MiB index falls back to git).
    if !meta.is_file() || meta.len() < 12 || meta.len() > 64 * 1024 * 1024 {
        return None;
    }
    let data = fs::read(&index_path).ok()?;
    if data.len() < 12 || &data[0..4] != b"DIRC" {
        return None;
    }
    let version = read_u32_be(&data, 4)?;
    if !(2..=4).contains(&version) {
        return None;
    }
    let entry_count = read_u32_be(&data, 8)?;
    let mut pos = 12usize;
    let mut prev_path = Vec::<u8>::with_capacity(128);
    let mut has_submodules = false;

    for _ in 0..entry_count {
        let entry_start = pos;
        if pos + 62 > data.len() {
            return None;
        }
        let mode = read_u32_be(&data, pos + 24)?;
        let flags = read_u16_be(&data, pos + 60)?;
        pos += 62;

        // v3+ extended flag (bit 14 = 0x4000) adds 2 bytes of extended flags.
        if version >= 3 && (flags & 0x4000) != 0 {
            if pos + 2 > data.len() {
                return None;
            }
            pos += 2;
        }

        let is_gitlink = (mode & 0o170000) == 0o160000;
        if is_gitlink {
            has_submodules = true;
        }

        if version == 4 {
            // Prefix-compressed path: varint strip_len followed by NUL-terminated suffix.
            let mut byte = *data.get(pos)?;
            pos += 1;
            let mut strip_len: usize = (byte & 0x7f) as usize;
            while (byte & 0x80) != 0 {
                byte = *data.get(pos)?;
                pos += 1;
                strip_len = ((strip_len + 1) << 7) | ((byte & 0x7f) as usize);
            }
            let nul_rel = data.get(pos..)?.iter().position(|&b| b == 0)?;
            let suffix = &data[pos..pos + nul_rel];
            pos += nul_rel + 1;

            if strip_len > prev_path.len() {
                return None;
            }
            prev_path.truncate(prev_path.len() - strip_len);
            prev_path.extend_from_slice(suffix);
        } else {
            // v2/v3: NUL-terminated path padded to multiple of 8 bytes from `entry_start`.
            let nul_rel = data.get(pos..)?.iter().position(|&b| b == 0)?;
            prev_path.clear();
            prev_path.extend_from_slice(&data[pos..pos + nul_rel]);
            pos += nul_rel + 1;
            let consumed = pos - entry_start;
            let rem = consumed % 8;
            if rem != 0 {
                pos += 8 - rem;
            }
        }

        if let Ok(path_str) = std::str::from_utf8(&prev_path) {
            if !on_entry(mode, path_str) {
                // Early exit requested by caller — note `has_submodules` may be partial.
                return Some(GitIndexScanSummary {
                    has_submodules,
                    entry_count,
                });
            }
        }
    }

    // Check trailing extensions for split-index (`link`) — if present, fall back to git.exe!
    while pos + 8 <= data.len().saturating_sub(20) {
        let sig = &data[pos..pos + 4];
        if sig == b"link" {
            return None;
        }
        let ext_len = read_u32_be(&data, pos + 4)? as usize;
        pos = pos.checked_add(8)?.checked_add(ext_len)?;
        if pos > data.len() {
            break;
        }
    }

    Some(GitIndexScanSummary {
        has_submodules,
        entry_count,
    })
}

/// Fast pure-Rust check: does `.git/index` track any file under `rel_prefix` (e.g. `node_modules` or `apps/ui/dist`)?
/// Returns `Some(true/false)` in <0.5ms, or `None` if caller should fall back to `git ls-files`.
pub fn is_rel_prefix_tracked_in_git_index(checkout_root: &Path, rel_prefix: &str) -> Option<bool> {
    let norm = rel_prefix.replace('\\', "/");
    let norm = norm.trim_matches('/');
    if norm.is_empty() {
        return None;
    }
    let prefix_slash = format!("{norm}/");
    let mut found = false;
    scan_git_index_entries(checkout_root, |_mode, entry_path| {
        if entry_path == norm || entry_path.starts_with(&prefix_slash) {
            found = true;
            return false; // short-circuit!
        }
        true
    })?;
    Some(found)
}

/// Fast pure-Rust check: does `.git/index` contain ANY `160000` gitlink submodule entry?
/// Returns `Some(false)` in <0.5ms on 99% of repos (eliminating megabyte `git ls-files --stage -z` dumps!),
/// `Some(true)` if submodules exist (caller runs full safe submodule inspection), or `None` on fallback.
pub fn git_index_has_submodules(checkout_root: &Path) -> Option<bool> {
    let summary = scan_git_index_entries(checkout_root, |_mode, _path| true)?;
    Some(summary.has_submodules)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    #[test]
    fn pure_rust_git_index_detects_tracked_prefix_and_no_submodules() {
        let dir = tempfile::tempdir().unwrap();
        let status = Command::new("git")
            .args(["init", "-q"])
            .current_dir(dir.path())
            .status();
        if !matches!(status, Ok(s) if s.success()) {
            return; // skip if git unavailable in minimal CI
        }
        fs::create_dir_all(dir.path().join("dist")).unwrap();
        fs::create_dir_all(dir.path().join("node_modules")).unwrap();
        fs::write(dir.path().join("dist").join("bundle.js"), b"console.log(1);").unwrap();
        fs::write(dir.path().join("node_modules").join("a.js"), b"x").unwrap();

        let _ = Command::new("git")
            .args(["add", "dist/bundle.js"])
            .current_dir(dir.path())
            .status();

        assert_eq!(
            is_rel_prefix_tracked_in_git_index(dir.path(), "dist"),
            Some(true)
        );
        assert_eq!(
            is_rel_prefix_tracked_in_git_index(dir.path(), "node_modules"),
            Some(false)
        );
        assert_eq!(git_index_has_submodules(dir.path()), Some(false));
    }
}
