use crate::model::{LocationState, ScanRoot};
use crate::platform::path::{is_same_or_inside_path_components, utf16le_bytes_to_osstring};
use crate::platform::{is_dangerous_root_path, probe_location};
use crate::sniff::disk::DiskWalkRoot;
use crate::warmup_cache::norm_cache_path_key;
use crate::workspace::classify_ephemeral_path;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

/// Entry budget per auto-discovered root so background discovery stays fast (<800ms total).
pub const AUTO_ROOT_MAX_ENTRIES: usize = 30_000;

/// Shallow general user folders where users often store repos alongside non-code docs.
const USER_SHALLOW_ROOTS: &[&str] = &["Documents", "Desktop"];

/// Dedicated developer root directories under `%USERPROFILE%`.
const USER_DEV_ROOTS: &[&str] = &[
    "Projects",
    "Dev",
    "Code",
    "Workspace",
    "Workspaces",
    "Repos",
    "src",
    "work",
    "github",
    "gitlab",
    r"source\repos",
];

/// Dedicated developer root directories at the top level of every local fixed drive (`<Drive>:\...`).
const FIXED_DRIVE_DEV_ROOTS: &[&str] = &[
    "Projects",
    "Code",
    "Dev",
    "Workspace",
    "Repos",
    "Work",
    "src",
    "github",
];

/// Automatically discover zero-config local code roots:
/// 1. Well-known `%USERPROFILE%` roots (`Documents`, `Desktop` at depth 2; `Projects`, `Dev`, `Code`, ... at depth 3).
/// 2. Fixed local drive top-level dev folders (`<Drive>:\Projects`, `Code`, `Dev`, ... at depth 3).
/// 3. High-frequency parent directories containing `>= 2` distinct known real projects from AI/IDE collectors (depth 2).
///
/// Deduplicates case-insensitively and skips roots already subsumed by explicit `scan_roots`
/// or matching any excluded/whitelisted path key.
pub fn discover_auto_disk_roots(
    known_project_paths: &[PathBuf],
    explicit_db_roots: &[ScanRoot],
    excluded_keys: &[String],
) -> Vec<DiskWalkRoot> {
    let user_home = std::env::var("USERPROFILE")
        .or_else(|_| std::env::var("HOME"))
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from);
    let fixed_drives = list_fixed_drive_roots();
    discover_auto_disk_roots_with_env(
        user_home.as_deref(),
        &fixed_drives,
        known_project_paths,
        explicit_db_roots,
        excluded_keys,
    )
}

fn discover_auto_disk_roots_with_env(
    user_home: Option<&Path>,
    fixed_drives: &[PathBuf],
    known_project_paths: &[PathBuf],
    explicit_db_roots: &[ScanRoot],
    excluded_keys: &[String],
) -> Vec<DiskWalkRoot> {
    let explicit_paths: Vec<PathBuf> = explicit_db_roots
        .iter()
        .filter(|r| r.enabled)
        .map(|r| {
            if !r.path16.is_empty() {
                PathBuf::from(utf16le_bytes_to_osstring(&r.path16))
            } else {
                PathBuf::from(&r.path_display)
            }
        })
        .collect();

    let norm_excluded: Vec<String> = excluded_keys
        .iter()
        .map(|k| norm_cache_path_key(k))
        .filter(|k| !k.is_empty())
        .collect();

    let mut candidates: Vec<(PathBuf, String, usize)> = Vec::new();

    // 1. Well-known %USERPROFILE% folders
    if let Some(home) = user_home {
        for rel in USER_SHALLOW_ROOTS {
            candidates.push((home.join(rel), format!("auto:user:{rel}"), 2));
        }
        for rel in USER_DEV_ROOTS {
            candidates.push((home.join(rel), format!("auto:dev:{rel}"), 3));
        }
    }

    // 2. Fixed local drive top-level dev folders (<Drive>:\Projects, Code, Dev, ...)
    for drive_root in fixed_drives {
        for rel in FIXED_DRIVE_DEV_ROOTS {
            candidates.push((drive_root.join(rel), format!("auto:drive:{rel}"), 3));
        }
    }

    // 3. Inferred parent directories with >= 2 distinct known real projects
    for inferred in infer_parent_dev_roots_impl(known_project_paths, true) {
        candidates.push((inferred, "auto:inferred".to_string(), 2));
    }

    let mut seen_keys: HashSet<String> = HashSet::new();
    let mut out: Vec<DiskWalkRoot> = Vec::new();

    for (path, label, max_depth) in candidates {
        let key = norm_cache_path_key(&path.to_string_lossy());
        if key.is_empty() || !seen_keys.insert(key.clone()) {
            continue;
        }
        if is_dangerous_root_path(&path) {
            continue;
        }
        if is_excluded_key(&key, &norm_excluded) {
            continue;
        }
        if explicit_paths
            .iter()
            .any(|exp| is_same_or_inside_path_components(&path, exp))
        {
            continue;
        }
        let probe = probe_location(&path, false);
        if probe.is_cloud_placeholder
            || probe.is_reparse_point
            || probe.state != LocationState::Present
            || !probe.is_dir
        {
            continue;
        }

        out.push(DiskWalkRoot {
            path,
            label,
            follow_symlinks: false,
            max_depth,
            max_entries: AUTO_ROOT_MAX_ENTRIES,
            emit_leaf_containers: false,
            detect_manifest_projects: true,
            is_auto_root: true,
        });
    }

    out
}

/// Infer parent directories hosting `>= 2` distinct known real projects (e.g. `D:\MyRepos`),
/// strictly excluding ephemeral agent/temp trees and dangerous OS/user roots.
pub fn infer_parent_dev_roots(known_project_paths: &[PathBuf]) -> Vec<PathBuf> {
    infer_parent_dev_roots_impl(known_project_paths, true)
}

fn infer_parent_dev_roots_impl(
    known_project_paths: &[PathBuf],
    require_present_on_disk: bool,
) -> Vec<PathBuf> {
    let mut children_by_parent: HashMap<String, (PathBuf, HashSet<String>)> = HashMap::new();

    for proj_path in known_project_paths {
        let disp = proj_path.to_string_lossy();
        if classify_ephemeral_path(&disp).is_some() {
            continue;
        }
        let proj_key = norm_cache_path_key(&disp);
        if proj_key.is_empty() || is_ephemeral_or_system_segment(&proj_key) {
            continue;
        }

        let Some(parent) = proj_path.parent() else {
            continue;
        };
        if is_dangerous_root_path(parent) {
            continue;
        }
        let parent_key = norm_cache_path_key(&parent.to_string_lossy());
        if parent_key.is_empty() || is_blocked_inferred_parent(&parent_key) {
            continue;
        }

        let entry = children_by_parent
            .entry(parent_key)
            .or_insert_with(|| (parent.to_path_buf(), HashSet::new()));
        entry.1.insert(proj_key);
    }

    let mut inferred: Vec<PathBuf> = children_by_parent
        .into_values()
        .filter(|(parent, children)| {
            if children.len() < 2 {
                return false;
            }
            if !require_present_on_disk {
                return true;
            }
            let p = probe_location(parent, false);
            !p.is_cloud_placeholder
                && !p.is_reparse_point
                && p.state == LocationState::Present
                && p.is_dir
        })
        .map(|(parent, _)| parent)
        .collect();

    inferred.sort_by(|a, b| {
        a.to_string_lossy()
            .to_ascii_lowercase()
            .cmp(&b.to_string_lossy().to_ascii_lowercase())
    });
    inferred
}

fn is_excluded_key(key: &str, excluded: &[String]) -> bool {
    excluded
        .iter()
        .any(|ex| key == ex || key.starts_with(&format!(r"{ex}\")))
}

fn is_ephemeral_or_system_segment(norm_lower_backslash: &str) -> bool {
    const FORBIDDEN_SUBSTRS: &[&str] = &[
        r"\.gemini\antigravity\scratch",
        r"\.gemini\antigravity\brain",
        r"\.gemini\antigravity\worktrees",
        r"\.codex\worktrees",
        r"\.claude\worktrees",
        r"\appdata\",
        r"\local\temp",
        r"\windows\temp",
        r"\$recycle.bin",
        r"\node_modules",
    ];
    FORBIDDEN_SUBSTRS
        .iter()
        .any(|s| norm_lower_backslash.contains(s))
}

fn is_blocked_inferred_parent(norm_lower_backslash: &str) -> bool {
    if is_ephemeral_or_system_segment(norm_lower_backslash) {
        return true;
    }
    if norm_lower_backslash.ends_with(r"\appdata")
        || norm_lower_backslash.ends_with(r"\temp")
        || norm_lower_backslash.ends_with(r"\tmp")
        || norm_lower_backslash.ends_with(r"\.gemini")
        || norm_lower_backslash.ends_with(r"\.codex")
        || norm_lower_backslash.ends_with(r"\.claude")
        || norm_lower_backslash.ends_with(r"\.cursor")
        || norm_lower_backslash.ends_with(r"\.vscode")
        || norm_lower_backslash.ends_with(r"\.windsurf")
        || norm_lower_backslash.ends_with(r"\worktrees")
        || norm_lower_backslash.ends_with(r"\scratch")
    {
        return true;
    }
    if norm_lower_backslash.starts_with(r"c:\windows")
        || norm_lower_backslash.starts_with(r"c:\program files")
        || norm_lower_backslash.starts_with(r"c:\programdata")
    {
        return true;
    }
    false
}

#[cfg(windows)]
fn list_fixed_drive_roots() -> Vec<PathBuf> {
    use windows::Win32::Storage::FileSystem::{GetDriveTypeW, GetLogicalDrives};
    use windows::core::PCWSTR;

    const DRIVE_FIXED: u32 = 3;
    let mask = unsafe { GetLogicalDrives() };
    let mut drives = Vec::new();
    for idx in 0..26u32 {
        if (mask & (1 << idx)) == 0 {
            continue;
        }
        let letter = (b'A' + idx as u8) as char;
        let root = format!("{letter}:\\");
        let wide: Vec<u16> = root.encode_utf16().chain(std::iter::once(0)).collect();
        let dtype = unsafe { GetDriveTypeW(PCWSTR(wide.as_ptr())) };
        if dtype == DRIVE_FIXED {
            drives.push(PathBuf::from(root));
        }
    }
    drives
}

#[cfg(not(windows))]
fn list_fixed_drive_roots() -> Vec<PathBuf> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::path::normalize_native_path;
    use tempfile::TempDir;

    #[test]
    fn infers_parent_dirs_with_at_least_two_real_siblings_and_excludes_ephemeral_and_roots() {
        let user_home = std::env::var("USERPROFILE").unwrap_or_else(|_| r"C:\Users\Dev".to_string());
        let known = vec![
            // 2 distinct siblings under D:\MyStudio -> MUST infer D:\MyStudio
            PathBuf::from(r"D:\MyStudio\Alpha"),
            PathBuf::from(r"D:\MyStudio\Beta"),
            // Duplicate casing of same project -> only 1 distinct project under D:\Solo -> MUST NOT infer
            PathBuf::from(r"D:\Solo\OnlyOne"),
            PathBuf::from(r"d:\solo\onlyone"),
            // Ephemeral paths -> MUST NOT infer
            PathBuf::from(format!(r"{user_home}\.gemini\antigravity\scratch\swarm-1")),
            PathBuf::from(format!(r"{user_home}\.gemini\antigravity\scratch\swarm-2")),
            PathBuf::from(format!(r"{user_home}\.codex\worktrees\wt-1")),
            PathBuf::from(format!(r"{user_home}\.codex\worktrees\wt-2")),
            PathBuf::from(format!(r"{user_home}\AppData\Local\Temp\exp1")),
            PathBuf::from(format!(r"{user_home}\AppData\Local\Temp\exp2")),
            PathBuf::from(format!(r"{user_home}\AppData\Roaming\toolA")),
            PathBuf::from(format!(r"{user_home}\AppData\Roaming\toolB")),
            // Dangerous roots (C:\ and %USERPROFILE%) -> MUST NOT infer
            PathBuf::from(r"C:\ProjA"),
            PathBuf::from(r"C:\ProjB"),
            PathBuf::from(format!(r"{user_home}\DirectA")),
            PathBuf::from(format!(r"{user_home}\DirectB")),
        ];

        let inferred = infer_parent_dev_roots_impl(&known, false);
        assert_eq!(inferred, vec![PathBuf::from(r"D:\MyStudio")]);
    }

    #[test]
    fn discovers_user_and_drive_roots_dedups_and_respects_explicit_and_excluded() {
        let tmp = TempDir::new().unwrap();
        let fake_home = tmp.path().join("Home");
        let fake_drive = tmp.path().join("FakeD");

        let docs = fake_home.join("Documents");
        let projects = fake_home.join("Projects");
        let excluded_code = fake_home.join("Code");
        let explicit_dev = fake_home.join("Dev");
        let drive_repos = fake_drive.join("Repos");

        for d in [&docs, &projects, &excluded_code, &explicit_dev, &drive_repos] {
            std::fs::create_dir_all(d).unwrap();
        }

        let explicit_norm = normalize_native_path(&explicit_dev);
        let explicit_db_roots = vec![ScanRoot {
            id: 1,
            path_display: explicit_norm.display_path,
            path16: explicit_norm.path16,
            label: "manual_dev".to_string(),
            enabled: true,
            follow_symlinks: false,
            max_depth: 5,
        }];
        let excluded_keys = vec![norm_cache_path_key(&excluded_code.to_string_lossy())];

        let roots = discover_auto_disk_roots_with_env(
            Some(&fake_home),
            &[fake_drive],
            &[],
            &explicit_db_roots,
            &excluded_keys,
        );

        let by_name: HashMap<String, &DiskWalkRoot> = roots
            .iter()
            .map(|r| {
                (
                    r.path
                        .file_name()
                        .unwrap()
                        .to_string_lossy()
                        .into_owned(),
                    r,
                )
            })
            .collect();

        assert!(by_name.contains_key("Documents"));
        assert_eq!(by_name["Documents"].max_depth, 2);
        assert!(by_name["Documents"].detect_manifest_projects);
        assert!(by_name["Documents"].is_auto_root);
        assert_eq!(by_name["Documents"].max_entries, AUTO_ROOT_MAX_ENTRIES);

        assert!(by_name.contains_key("Projects"));
        assert_eq!(by_name["Projects"].max_depth, 3);

        assert!(by_name.contains_key("Repos"));
        assert_eq!(by_name["Repos"].max_depth, 3);

        assert!(
            !by_name.contains_key("Code"),
            "excluded key must be skipped"
        );
        assert!(
            !by_name.contains_key("Dev"),
            "root subsumed by explicit scan_root must be skipped"
        );
    }
}
