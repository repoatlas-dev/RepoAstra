use crate::error::AtlasError;
use crate::model::LocationState;
use crate::platform::path::{NormalizedLocator, normalize_raw_locator};
use crate::platform::{is_dangerous_root_path, probe_location};
use crate::sniff::agy::{CollectedEvidence, CollectorOutput};
use crate::sniff::sqlite_ro::read_live_sqlite;
use crate::state::db::now_unix_s;
use rusqlite::OptionalExtension;
use rusqlite::types::ValueRef;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use tokio_util::sync::CancellationToken;

/// Hard upper bound for reading IDE `storage.json` files (16 MiB).
const MAX_STORAGE_JSON_BYTES: u64 = 16 * 1024 * 1024;
/// Hard upper bound for reading `.code-workspace` files (512 KiB).
const MAX_WORKSPACE_FILE_BYTES: u64 = 512 * 1024;

/// Configurable IDE `globalStorage` roots for production and hermetic unit tests.
#[derive(Debug, Clone, Default)]
pub struct IdeRoots {
    /// `(ide_label, global_storage_dir)` pairs, e.g. `("vscode", "%APPDATA%\\Code\\User\\globalStorage")`.
    pub global_storage_dirs: Vec<(String, PathBuf)>,
}

impl IdeRoots {
    pub fn empty() -> Self {
        Self {
            global_storage_dirs: Vec::new(),
        }
    }
}

pub fn default_ide_roots() -> IdeRoots {
    let appdata = std::env::var("APPDATA")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var("USERPROFILE")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .map(|h| PathBuf::from(h).join("AppData").join("Roaming"))
        });

    let Some(base) = appdata else {
        return IdeRoots::empty();
    };

    let candidates = [
        ("vscode", "Code"),
        ("vscode", "Code - Insiders"),
        ("cursor", "Cursor"),
        ("windsurf", "Windsurf"),
    ];

    let global_storage_dirs = candidates
        .into_iter()
        .map(|(ide, folder)| (ide.to_string(), base.join(folder).join("User").join("globalStorage")))
        .collect();

    IdeRoots {
        global_storage_dirs,
    }
}

/// Read-only, cloud-placeholder-gated collector for VS Code / Cursor / Windsurf recent workspaces.
pub fn collect_ide(roots: Option<&IdeRoots>, cancel: &CancellationToken) -> CollectorOutput {
    let owned_default;
    let roots = match roots {
        Some(r) => r,
        None => {
            owned_default = default_ide_roots();
            &owned_default
        }
    };

    let now_s = now_unix_s();
    let mut evidences = Vec::new();
    let mut warnings = Vec::new();
    let mut unknown_count = 0usize;
    let mut any_source_present = false;
    let mut seen_keys: HashSet<(String, String)> = HashSet::new();

    for (ide_label, storage_dir) in &roots.global_storage_dirs {
        if cancel.is_cancelled() {
            return CollectorOutput {
                source: "ide".to_string(),
                complete: false,
                status: "cancelled".to_string(),
                evidences,
                extra_disk_roots: Vec::new(),
                unknown_count,
                warnings,
            };
        }

        let dir_probe = probe_location(storage_dir, false);
        if dir_probe.is_cloud_placeholder || dir_probe.state == LocationState::Offline {
            any_source_present = true;
            unknown_count += 1;
            warnings.push(format!(
                "skipped offline cloud placeholder {}",
                storage_dir.display()
            ));
            continue;
        }
        if dir_probe.state != LocationState::Present || !dir_probe.is_dir {
            continue;
        }
        any_source_present = true;

        let mut raw_entries: Vec<(String, bool)> = Vec::new(); // (raw_uri_or_path, is_workspace_file)

        // 1. Read `state.vscdb` via bounded live SQLite reader (`ItemTable.history.recentlyOpenedPathsList`).
        let vscdb_path = storage_dir.join("state.vscdb");
        let vscdb_probe = probe_location(&vscdb_path, false);
        if vscdb_probe.is_cloud_placeholder || vscdb_probe.state == LocationState::Offline {
            unknown_count += 1;
            warnings.push(format!(
                "skipped offline cloud placeholder {}",
                vscdb_path.display()
            ));
        } else if vscdb_probe.state == LocationState::Present && !vscdb_probe.is_dir {
            match read_vscdb_recent_entries(&vscdb_path, cancel) {
                Ok(mut rows) => raw_entries.append(&mut rows),
                Err(AtlasError::Cancelled) => {
                    return CollectorOutput {
                        source: "ide".to_string(),
                        complete: false,
                        status: "cancelled".to_string(),
                        evidences,
                        extra_disk_roots: Vec::new(),
                        unknown_count,
                        warnings,
                    };
                }
                Err(err) => {
                    warnings.push(format!(
                        "failed to read {} state.vscdb: {err}",
                        ide_label
                    ));
                }
            }
        }

        // 2. Read `storage.json` (< 16 MiB guard, cloud-placeholder gated).
        let storage_json_path = storage_dir.join("storage.json");
        let sj_probe = probe_location(&storage_json_path, false);
        if sj_probe.is_cloud_placeholder || sj_probe.state == LocationState::Offline {
            unknown_count += 1;
            warnings.push(format!(
                "skipped offline cloud placeholder {}",
                storage_json_path.display()
            ));
        } else if sj_probe.state == LocationState::Present && !sj_probe.is_dir {
            match read_storage_json_entries(&storage_json_path) {
                Ok(mut rows) => raw_entries.append(&mut rows),
                Err(err) => {
                    warnings.push(format!(
                        "failed to parse {} storage.json: {err}",
                        ide_label
                    ));
                }
            }
        }

        // 3. Decode, resolve `.code-workspace`, filter dangerous/non-local/missing, and deduplicate.
        for (raw, is_workspace_file) in raw_entries {
            if cancel.is_cancelled() {
                return CollectorOutput {
                    source: "ide".to_string(),
                    complete: false,
                    status: "cancelled".to_string(),
                    evidences,
                    extra_disk_roots: Vec::new(),
                    unknown_count,
                    warnings,
                };
            }
            for resolved_dir in resolve_ide_locator_dirs(&raw, is_workspace_file) {
                if is_blocked_ide_project_dir(&resolved_dir.os_path) {
                    continue;
                }
                let p = probe_location(&resolved_dir.os_path, false);
                if p.is_cloud_placeholder
                    || p.state != LocationState::Present
                    || !p.is_dir
                {
                    continue;
                }
                let dedup_key = (
                    ide_label.clone(),
                    resolved_dir.display_path.to_ascii_lowercase(),
                );
                if !seen_keys.insert(dedup_key) {
                    continue;
                }
                let seen_s = dir_mtime_unix_s(&resolved_dir.os_path, now_s);
                let hash = short_sha256(&resolved_dir.path16);
                evidences.push(CollectedEvidence {
                    source: "ide".to_string(),
                    native_id: format!("ide:{ide_label}:{hash}").into_bytes(),
                    raw_locators: vec![resolved_dir.display_path.clone()],
                    seen_s,
                    meta: json!({
                        "record_kind": "ide_recent_workspace",
                        "ide": ide_label,
                    }),
                    hint_origin_url_norm: None,
                });
            }
        }
    }

    if !any_source_present {
        return CollectorOutput {
            source: "ide".to_string(),
            complete: false,
            status: "unavailable".to_string(),
            evidences: Vec::new(),
            extra_disk_roots: Vec::new(),
            unknown_count: 0,
            warnings,
        };
    }

    let complete = warnings.is_empty();
    CollectorOutput {
        source: "ide".to_string(),
        complete,
        status: if complete { "complete" } else { "partial" }.to_string(),
        evidences,
        extra_disk_roots: Vec::new(),
        unknown_count,
        warnings,
    }
}

fn read_vscdb_recent_entries(
    db_path: &Path,
    cancel: &CancellationToken,
) -> crate::error::Result<Vec<(String, bool)>> {
    let raw_json_opt = read_live_sqlite(db_path, cancel, |conn| {
        let has_table: Option<String> = conn
            .query_row(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'ItemTable'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        if has_table.is_none() {
            return Ok(None);
        }
        let val: Option<String> = conn
            .query_row(
                "SELECT value FROM ItemTable WHERE key = 'history.recentlyOpenedPathsList'",
                [],
                |r| match r.get_ref(0)? {
                    ValueRef::Text(bytes) | ValueRef::Blob(bytes) => {
                        Ok(String::from_utf8_lossy(bytes).into_owned())
                    }
                    _ => Ok(String::new()),
                },
            )
            .optional()?;
        Ok(val.filter(|s| !s.trim().is_empty()))
    })?;

    let Some(raw_json) = raw_json_opt else {
        return Ok(Vec::new());
    };

    let parsed: serde_json::Value = serde_json::from_str(&raw_json)?;
    let mut out = Vec::new();
    if let Some(entries) = parsed.get("entries").and_then(|v| v.as_array()) {
        for ent in entries {
            if let Some(folder_uri) = ent.get("folderUri").and_then(|v| v.as_str()) {
                let t = folder_uri.trim();
                if !t.is_empty() {
                    out.push((t.to_string(), false));
                }
            }
            if let Some(config_path) = ent
                .get("workspace")
                .and_then(|w| w.get("configPath"))
                .and_then(|v| v.as_str())
            {
                let t = config_path.trim();
                if !t.is_empty() {
                    out.push((t.to_string(), true));
                }
            }
        }
    }
    Ok(out)
}

fn read_storage_json_entries(path: &Path) -> crate::error::Result<Vec<(String, bool)>> {
    let meta = std::fs::metadata(path)?;
    if meta.len() > MAX_STORAGE_JSON_BYTES {
        return Err(AtlasError::Platform(format!(
            "storage.json exceeds {} bytes limit ({} bytes)",
            MAX_STORAGE_JSON_BYTES,
            meta.len()
        )));
    }
    let bytes = std::fs::read(path)?;
    let root: serde_json::Value = serde_json::from_slice(&bytes)?;
    let mut out = Vec::new();

    // 1. backupWorkspaces.folders[].folderUri & backupWorkspaces.workspaces[].configURIPath
    if let Some(bw) = root.get("backupWorkspaces") {
        if let Some(folders) = bw.get("folders").and_then(|v| v.as_array()) {
            for f in folders {
                if let Some(uri) = f.get("folderUri").and_then(|v| v.as_str()) {
                    let t = uri.trim();
                    if !t.is_empty() {
                        out.push((t.to_string(), false));
                    }
                }
            }
        }
        if let Some(workspaces) = bw.get("workspaces").and_then(|v| v.as_array()) {
            for w in workspaces {
                if let Some(uri) = w.get("configURIPath").and_then(|v| v.as_str()) {
                    let t = uri.trim();
                    if !t.is_empty() {
                        out.push((t.to_string(), true));
                    }
                }
            }
        }
    }

    // 2. profileAssociations.workspaces object keys
    if let Some(ws_map) = root
        .get("profileAssociations")
        .and_then(|p| p.get("workspaces"))
        .and_then(|w| w.as_object())
    {
        for (key, _val) in ws_map {
            let t = key.trim();
            if !t.is_empty() {
                let is_ws_file = t.to_ascii_lowercase().ends_with(".code-workspace");
                out.push((t.to_string(), is_ws_file));
            }
        }
    }

    // 3. windowsState.openedWindows[] and windowsState.lastActiveWindow
    if let Some(ws_state) = root.get("windowsState") {
        if let Some(opened) = ws_state.get("openedWindows").and_then(|v| v.as_array()) {
            for win in opened {
                extract_window_state_locators(win, &mut out);
            }
        }
        if let Some(last) = ws_state.get("lastActiveWindow") {
            extract_window_state_locators(last, &mut out);
        }
    }

    Ok(out)
}

fn extract_window_state_locators(win: &serde_json::Value, out: &mut Vec<(String, bool)>) {
    for key in ["folder", "folderUri"] {
        if let Some(v) = win.get(key).and_then(|x| x.as_str()) {
            let t = v.trim();
            if !t.is_empty() {
                out.push((t.to_string(), false));
            }
        }
    }
    if let Some(cfg) = win
        .get("workspaceIdentifier")
        .and_then(|w| w.get("configURIPath"))
        .and_then(|v| v.as_str())
    {
        let t = cfg.trim();
        if !t.is_empty() {
            out.push((t.to_string(), true));
        }
    }
}

fn resolve_ide_locator_dirs(raw: &str, is_workspace_file_hint: bool) -> Vec<NormalizedLocator> {
    let Some(norm) = normalize_raw_locator(raw) else {
        return Vec::new();
    };
    if norm.is_non_local || norm.is_wsl {
        return Vec::new();
    }

    let is_ws_file = is_workspace_file_hint
        || norm
            .display_path
            .to_ascii_lowercase()
            .ends_with(".code-workspace");

    if !is_ws_file {
        return vec![norm];
    }

    // For `.code-workspace`, try reading `folders[].path` / `folders[].uri` safely (cloud-gated),
    // falling back to the `.code-workspace` file's parent directory.
    let mut dirs = Vec::new();
    let probe = probe_location(&norm.os_path, false);
    if probe.state == LocationState::Present && !probe.is_dir && !probe.is_cloud_placeholder {
        if let Ok(meta) = std::fs::metadata(&norm.os_path) {
            if meta.len() <= MAX_WORKSPACE_FILE_BYTES {
                if let Ok(bytes) = std::fs::read(&norm.os_path) {
                    if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&bytes) {
                        if let Some(folders) = val.get("folders").and_then(|v| v.as_array()) {
                            let base_dir = norm.os_path.parent();
                            for f in folders {
                                if let Some(uri) = f.get("uri").and_then(|v| v.as_str()) {
                                    if let Some(loc) = normalize_raw_locator(uri) {
                                        if !loc.is_non_local && !loc.is_wsl {
                                            dirs.push(loc);
                                        }
                                    }
                                } else if let Some(p_str) = f.get("path").and_then(|v| v.as_str()) {
                                    let p = PathBuf::from(p_str.trim());
                                    let joined = if p.is_absolute() {
                                        p
                                    } else if let Some(parent) = base_dir {
                                        clean_relative_join(parent, &p)
                                    } else {
                                        continue;
                                    };
                                    if let Some(loc) =
                                        normalize_raw_locator(&joined.to_string_lossy())
                                    {
                                        if !loc.is_non_local && !loc.is_wsl {
                                            dirs.push(loc);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if !dirs.is_empty() {
        return dirs;
    }

    if probe.state == LocationState::Present && probe.is_dir {
        return vec![norm];
    }

    if let Some(parent) = norm.os_path.parent() {
        if let Some(parent_loc) = normalize_raw_locator(&parent.to_string_lossy()) {
            if !parent_loc.is_non_local && !parent_loc.is_wsl {
                return vec![parent_loc];
            }
        }
    }

    Vec::new()
}

fn clean_relative_join(base: &Path, rel: &Path) -> PathBuf {
    use std::path::Component;
    let mut acc = base.to_path_buf();
    for comp in rel.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                acc.pop();
            }
            Component::Normal(seg) => acc.push(seg),
            Component::RootDir | Component::Prefix(_) => {}
        }
    }
    acc
}

/// Filter out dangerous OS/drive/user roots and standard top-level user container directories
/// so opening `C:\Users\Dev` or `C:\Users\Dev\Documents` in VS Code never pollutes Projects.
pub(crate) fn is_blocked_ide_project_dir(path: &Path) -> bool {
    if is_dangerous_root_path(path) {
        return true;
    }
    let norm = path
        .to_string_lossy()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase();
    if norm.is_empty() {
        return true;
    }
    if let Ok(home) = std::env::var("USERPROFILE") {
        let home_norm = home
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_ascii_lowercase();
        if !home_norm.is_empty() {
            const USER_CONTAINERS: &[&str] = &[
                "documents",
                "desktop",
                "downloads",
                "pictures",
                "videos",
                "music",
                "appdata",
                r"appdata\local",
                r"appdata\roaming",
                r"appdata\locallow",
                r"appdata\local\temp",
                ".vscode",
                ".cursor",
                ".windsurf",
                ".gemini",
                ".codex",
                ".claude",
            ];
            for rel in USER_CONTAINERS {
                if norm == format!(r"{home_norm}\{rel}") {
                    return true;
                }
            }
            // Never treat IDE own config/globalStorage directories under AppData\Roaming as projects.
            let roaming_prefix = format!(r"{home_norm}\appdata\roaming\");
            if norm.starts_with(&roaming_prefix) {
                return true;
            }
        }
    }
    false
}

fn dir_mtime_unix_s(dir: &Path, fallback_now_s: i64) -> i64 {
    std::fs::metadata(dir)
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| (d.as_secs() as i64).min(fallback_now_s))
        .unwrap_or(fallback_now_s)
}

fn short_sha256(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut hex = String::with_capacity(16);
    for b in &digest[..8] {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::Connection;
    use tempfile::TempDir;

    fn file_uri_for(path: &Path) -> String {
        let s = path.to_string_lossy().replace('\\', "/");
        if s.len() >= 2 && s.as_bytes()[1] == b':' {
            let drive = &s[0..1];
            let rest = &s[2..];
            format!("file:///{drive}%3A{rest}")
        } else {
            format!("file:///{}", s.trim_start_matches('/'))
        }
    }

    #[test]
    fn collects_storage_json_and_vscdb_and_filters_dangerous_and_remote_uris() {
        let tmp = TempDir::new().unwrap();
        let proj_vscdb = tmp.path().join("proj_from_vscdb");
        let proj_ws_folder = tmp.path().join("proj_from_code_workspace");
        let proj_backup = tmp.path().join("proj_from_backup");
        let proj_profile = tmp.path().join("proj_from_profile");
        let proj_opened = tmp.path().join("proj_from_opened_win");
        let proj_last = tmp.path().join("proj_from_last_win");
        let missing_dir = tmp.path().join("does_not_exist");

        for d in [
            &proj_vscdb,
            &proj_ws_folder,
            &proj_backup,
            &proj_profile,
            &proj_opened,
            &proj_last,
        ] {
            std::fs::create_dir_all(d).unwrap();
        }

        // Write a real `.code-workspace` pointing to `proj_from_code_workspace`
        let ws_holder = tmp.path().join("ws_holder");
        std::fs::create_dir_all(&ws_holder).unwrap();
        let ws_file = ws_holder.join("demo.code-workspace");
        std::fs::write(
            &ws_file,
            json!({
                "folders": [{ "path": "../proj_from_code_workspace" }]
            })
            .to_string(),
        )
        .unwrap();

        let gs_dir = tmp.path().join("Code").join("User").join("globalStorage");
        std::fs::create_dir_all(&gs_dir).unwrap();

        // Populate state.vscdb with folderUri, workspace.configPath, remote URI, WSL URI, dangerous C:\, missing dir
        let vscdb_path = gs_dir.join("state.vscdb");
        {
            let conn = Connection::open(&vscdb_path).unwrap();
            conn.execute_batch(
                "CREATE TABLE ItemTable (key TEXT UNIQUE ON CONFLICT REPLACE, value BLOB);",
            )
            .unwrap();
            let payload = json!({
                "entries": [
                    { "folderUri": file_uri_for(&proj_vscdb) },
                    { "workspace": { "id": "ws1", "configPath": file_uri_for(&ws_file) } },
                    { "folderUri": "vscode-remote://ssh-remote+prod/home/ubuntu/app" },
                    { "folderUri": "file://wsl.localhost/Ubuntu/home/zero/linux_app" },
                    { "folderUri": "file:///c%3A/" },
                    { "folderUri": "file:///c%3A/Windows" },
                    { "folderUri": file_uri_for(&missing_dir) },
                    { "fileUri": file_uri_for(&ws_file) }
                ]
            })
            .to_string();
            conn.execute(
                "INSERT INTO ItemTable(key, value) VALUES('history.recentlyOpenedPathsList', ?1)",
                rusqlite::params![payload],
            )
            .unwrap();
        }

        // Populate storage.json with backupWorkspaces, profileAssociations, windowsState
        let storage_json_path = gs_dir.join("storage.json");
        let user_home_uri = std::env::var("USERPROFILE")
            .ok()
            .map(|h| file_uri_for(Path::new(&h)))
            .unwrap_or_else(|| "file:///c%3A/Users".to_string());
        std::fs::write(
            &storage_json_path,
            json!({
                "backupWorkspaces": {
                    "folders": [
                        { "folderUri": file_uri_for(&proj_backup) },
                        { "folderUri": user_home_uri }
                    ]
                },
                "profileAssociations": {
                    "workspaces": {
                        file_uri_for(&proj_profile): "__default__profile__",
                        "vscode-remote://wsl+Ubuntu/root/proj": "__default__profile__"
                    }
                },
                "windowsState": {
                    "openedWindows": [
                        { "folder": file_uri_for(&proj_opened) },
                        { "folder": file_uri_for(&proj_vscdb) }
                    ],
                    "lastActiveWindow": {
                        "folder": file_uri_for(&proj_last)
                    }
                }
            })
            .to_string(),
        )
        .unwrap();

        let roots = IdeRoots {
            global_storage_dirs: vec![("vscode".to_string(), gs_dir)],
        };
        let out = collect_ide(Some(&roots), &CancellationToken::new());
        assert_eq!(out.source, "ide");
        assert!(out.complete, "warnings: {:?}", out.warnings);
        assert_eq!(out.status, "complete");

        let found_paths: HashSet<String> = out
            .evidences
            .iter()
            .flat_map(|e| e.raw_locators.iter().map(|s| s.to_ascii_lowercase()))
            .collect();

        // Exactly the 6 valid local directories must be collected (deduplicated!).
        assert_eq!(out.evidences.len(), 6, "evidences: {:#?}", out.evidences);
        for expected in [
            &proj_vscdb,
            &proj_ws_folder,
            &proj_backup,
            &proj_profile,
            &proj_opened,
            &proj_last,
        ] {
            let norm = normalize_raw_locator(&expected.to_string_lossy()).unwrap();
            assert!(
                found_paths.contains(&norm.display_path.to_ascii_lowercase()),
                "missing expected IDE project {} in {:?}",
                norm.display_path,
                found_paths
            );
        }
        assert!(out.evidences.iter().all(|e| e.meta["ide"] == "vscode"));
        assert!(
            out.evidences
                .iter()
                .all(|e| e.meta["record_kind"] == "ide_recent_workspace")
        );
    }

    #[test]
    fn filters_user_home_and_system_roots_strictly() {
        assert!(is_blocked_ide_project_dir(Path::new(r"C:\")));
        assert!(is_blocked_ide_project_dir(Path::new(r"C:\Windows")));
        assert!(is_blocked_ide_project_dir(Path::new(r"C:\Users")));
        if let Ok(home) = std::env::var("USERPROFILE") {
            assert!(is_blocked_ide_project_dir(Path::new(&home)));
            assert!(is_blocked_ide_project_dir(&Path::new(&home).join("Documents")));
            assert!(is_blocked_ide_project_dir(&Path::new(&home).join("Desktop")));
            assert!(is_blocked_ide_project_dir(&Path::new(&home).join("AppData")));
            // A real project *inside* Documents MUST be allowed!
            assert!(!is_blocked_ide_project_dir(
                &Path::new(&home).join("Documents").join("RepoAstra")
            ));
        }
    }
}
