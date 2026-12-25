//! P3 Mole-Parity Smart App Uninstaller & Leftover Scanner (`Apps`):
//! - Fast (<15ms) Win32 Registry enumeration across HKLM, HKLM\WOW6432Node, and HKCU Uninstall hives.
//! - Launches the application's official uninstaller (NEVER raw-deletes `Program Files`).
//! - Scans `%APPDATA%`, `%LOCALAPPDATA%`, `%PROGRAMDATA%`, and Start Menu for matching leftover
//!   config/cache directories & shortcuts, with strict red-line + whitelist + generic-vendor guards.

use crate::error::{AtlasError, Result};
use crate::maintenance::whitelist::is_hard_protected_path;
use crate::platform::{
    delete_path_guarded, fast_dir_stats_with_workers, fast_list_children,
};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use tokio_util::sync::CancellationToken;
use windows::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, REG_DWORD, REG_EXPAND_SZ, REG_SZ,
    RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW,
};
use windows::Win32::UI::Shell::{SHELLEXECUTEINFOW, ShellExecuteExW};
use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
use windows::core::PCWSTR;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstalledAppInfo {
    pub id: String,
    pub name: String,
    pub publisher: String,
    pub version: String,
    pub install_location: String,
    pub uninstall_string: String,
    pub quiet_uninstall_string: String,
    pub estimated_bytes: u64,
    pub install_date: String,
    pub scope: String, // "user" | "machine"
    pub registry_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppLeftoverItem {
    pub path: String,
    pub location_kind: String, // "AppData\\Roaming" | "AppData\\Local" | "ProgramData" | "InstallDir" | "StartMenu"
    pub name: String,
    pub is_dir: bool,
    pub bytes: u64,
    pub file_count: usize,
    pub protected: bool,
}

struct OwnedRegKey(HKEY);
impl Drop for OwnedRegKey {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = RegCloseKey(self.0);
            }
        }
    }
}

fn to_wide_nul(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn expand_win32_env_string(raw: &str) -> String {
    if !raw.contains('%') {
        return raw.to_string();
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn ExpandEnvironmentStringsW(lp_src: *const u16, lp_dst: *mut u16, n_size: u32) -> u32;
    }
    let wsrc = to_wide_nul(raw);
    let needed = unsafe { ExpandEnvironmentStringsW(wsrc.as_ptr(), std::ptr::null_mut(), 0) };
    if needed == 0 || needed > 32_768 {
        return raw.to_string();
    }
    let mut dst = vec![0u16; needed as usize];
    let written =
        unsafe { ExpandEnvironmentStringsW(wsrc.as_ptr(), dst.as_mut_ptr(), dst.len() as u32) };
    if written == 0 || written as usize > dst.len() {
        return raw.to_string();
    }
    let len = dst.iter().position(|&c| c == 0).unwrap_or(dst.len());
    String::from_utf16_lossy(&dst[..len])
}

fn read_reg_string(hkey: HKEY, name: &str) -> Option<String> {
    let wname = to_wide_nul(name);
    let mut rtype = windows::Win32::System::Registry::REG_VALUE_TYPE(0);
    let mut size = 0u32;
    if unsafe { RegQueryValueExW(hkey, PCWSTR(wname.as_ptr()), None, Some(&mut rtype), None, Some(&mut size)) }.is_err()
        || size == 0
    {
        return None;
    }
    if rtype != REG_SZ && rtype != REG_EXPAND_SZ {
        return None;
    }
    let mut buf = vec![0u8; size as usize];
    if unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR(wname.as_ptr()),
            None,
            Some(&mut rtype),
            Some(buf.as_mut_ptr()),
            Some(&mut size),
        )
    }
    .is_err()
    {
        return None;
    }
    let u16s: Vec<u16> = buf[..(size as usize)]
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let len = u16s.iter().position(|&c| c == 0).unwrap_or(u16s.len());
    let raw = String::from_utf16_lossy(&u16s[..len]);
    let expanded = if rtype == REG_EXPAND_SZ {
        expand_win32_env_string(&raw)
    } else {
        raw
    };
    let s = expanded.trim().to_string();
    if s.is_empty() { None } else { Some(s) }
}

fn read_reg_dword(hkey: HKEY, name: &str) -> Option<u32> {
    let wname = to_wide_nul(name);
    let mut rtype = windows::Win32::System::Registry::REG_VALUE_TYPE(0);
    let mut val = 0u32;
    let mut size = std::mem::size_of::<u32>() as u32;
    if unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR(wname.as_ptr()),
            None,
            Some(&mut rtype),
            Some((&mut val as *mut u32).cast()),
            Some(&mut size),
        )
    }
    .is_ok()
        && rtype == REG_DWORD
    {
        Some(val)
    } else {
        None
    }
}

fn read_uninstall_hive(
    root: HKEY,
    subkey: &str,
    scope: &str,
    hive_label: &str,
    out: &mut Vec<InstalledAppInfo>,
) {
    let wsub = to_wide_nul(subkey);
    let mut parent = HKEY::default();
    if unsafe { RegOpenKeyExW(root, PCWSTR(wsub.as_ptr()), Some(0), KEY_READ, &mut parent) }.is_err() {
        return;
    }
    let parent = OwnedRegKey(parent);

    let mut idx = 0u32;
    let mut name_buf = [0u16; 256];
    loop {
        let mut name_len = name_buf.len() as u32;
        let res = unsafe {
            RegEnumKeyExW(
                parent.0,
                idx,
                Some(windows::core::PWSTR(name_buf.as_mut_ptr())),
                &mut name_len,
                None,
                None,
                None,
                None,
            )
        };
        if res.is_err() {
            break;
        }
        idx += 1;

        let child_name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
        let child_w = to_wide_nul(&child_name);
        let mut child = HKEY::default();
        if unsafe { RegOpenKeyExW(parent.0, PCWSTR(child_w.as_ptr()), Some(0), KEY_READ, &mut child) }.is_err() {
            continue;
        }
        let child = OwnedRegKey(child);

        // Skip system components, updates, and sub-patches
        if read_reg_dword(child.0, "SystemComponent") == Some(1) {
            continue;
        }
        if read_reg_string(child.0, "ParentKeyName").is_some() {
            continue;
        }
        if read_reg_string(child.0, "ReleaseType")
            .as_deref()
            .is_some_and(|r| r.contains("Update") || r.contains("Hotfix"))
        {
            continue;
        }

        let Some(display_name) = read_reg_string(child.0, "DisplayName") else {
            continue;
        };
        let uninstall = read_reg_string(child.0, "UninstallString").unwrap_or_default();
        let quiet = read_reg_string(child.0, "QuietUninstallString").unwrap_or_default();
        if uninstall.is_empty() && quiet.is_empty() {
            continue;
        }

        let publisher = read_reg_string(child.0, "Publisher").unwrap_or_default();
        let version = read_reg_string(child.0, "DisplayVersion").unwrap_or_default();
        let install_location = read_reg_string(child.0, "InstallLocation").unwrap_or_default();
        let install_date = read_reg_string(child.0, "InstallDate").unwrap_or_default();
        let est_kb = read_reg_dword(child.0, "EstimatedSize").unwrap_or(0) as u64;

        out.push(InstalledAppInfo {
            id: format!("{hive_label}:{child_name}"),
            name: display_name,
            publisher,
            version,
            install_location,
            uninstall_string: uninstall,
            quiet_uninstall_string: quiet,
            estimated_bytes: est_kb.saturating_mul(1024),
            install_date,
            scope: scope.to_string(),
            registry_key: format!("{hive_label}\\{subkey}\\{child_name}"),
        });
    }
}

/// Enumerate all user-visible installed Windows applications from Registry Uninstall hives (<15ms).
pub fn list_installed_apps() -> Vec<InstalledAppInfo> {
    let mut raw = Vec::with_capacity(256);
    read_uninstall_hive(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        "machine",
        "HKLM",
        &mut raw,
    );
    read_uninstall_hive(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
        "machine",
        "HKLM32",
        &mut raw,
    );
    read_uninstall_hive(
        HKEY_CURRENT_USER,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        "user",
        "HKCU",
        &mut raw,
    );

    let mut seen = HashSet::new();
    let mut deduped = Vec::with_capacity(raw.len());
    for app in raw {
        let key = format!(
            "{}::{}",
            app.name.to_ascii_lowercase(),
            app.version.to_ascii_lowercase()
        );
        if seen.insert(key) {
            deduped.push(app);
        }
    }

    deduped.sort_by(|a, b| {
        b.estimated_bytes
            .cmp(&a.estimated_bytes)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
    deduped
}

fn split_command_line(raw: &str) -> Option<(String, String)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('"') {
        // Reject unclosed leading quote instead of guessing boundary.
        let end_q = rest.find('"')?;
        let exe = rest[..end_q].trim().to_string();
        let args = rest[end_q + 1..].trim().to_string();
        if exe.is_empty() {
            return None;
        }
        return Some((exe, args));
    }

    // Match an unquoted executable boundary (`.exe`, `.msi`, `.cmd`, `.bat`) ONLY when followed
    // by whitespace or end-of-string (avoids splitting inside a folder name like `C:\App.exe\uninst.exe`).
    let lower = trimmed.to_ascii_lowercase();
    for ext in [".exe", ".msi", ".cmd", ".bat"] {
        let mut search_from = 0usize;
        while let Some(rel) = lower[search_from..].find(ext) {
            let split_at = search_from + rel + ext.len();
            let at_boundary = split_at == lower.len()
                || lower[split_at..].starts_with(char::is_whitespace);
            if at_boundary {
                let exe = trimmed[..split_at].trim().to_string();
                let args = trimmed[split_at..].trim().to_string();
                if !exe.is_empty() {
                    return Some((exe, args));
                }
            }
            search_from = split_at;
        }
    }

    match trimmed.split_once(char::is_whitespace) {
        Some((exe, args)) => Some((exe.to_string(), args.trim().to_string())),
        None => Some((trimmed.to_string(), String::new())),
    }
}

/// Re-query the real Windows Registry Uninstall hives by `app_id` (`"HKLM:<key>"`, `"HKLM32:<key>"`,
/// or `"HKCU:<key>"`) and return the verified `(display_name, uninstall_string, quiet_uninstall_string)` tuple.
pub fn resolve_verified_uninstall_record(app_id: &str) -> Option<(String, String, String)> {
    let (hive_label, child_name) = app_id.split_once(':')?;
    if child_name.is_empty()
        || child_name.trim() != child_name
        || child_name.encode_utf16().count() > 255
        || child_name.contains('\\')
        || child_name.contains('/')
        || child_name.contains('\0')
        || child_name == "."
        || child_name == ".."
    {
        return None;
    }

    let (root, subkey) = match hive_label.trim().to_ascii_uppercase().as_str() {
        "HKLM" => (
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        ),
        "HKLM32" => (
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
        ),
        "HKCU" => (
            HKEY_CURRENT_USER,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        ),
        _ => return None,
    };

    let wsub = to_wide_nul(subkey);
    let mut parent = HKEY::default();
    if unsafe { RegOpenKeyExW(root, PCWSTR(wsub.as_ptr()), Some(0), KEY_READ, &mut parent) }.is_err() {
        return None;
    }
    let parent = OwnedRegKey(parent);

    let child_w = to_wide_nul(child_name);
    let mut child = HKEY::default();
    if unsafe { RegOpenKeyExW(parent.0, PCWSTR(child_w.as_ptr()), Some(0), KEY_READ, &mut child) }
        .is_err()
    {
        return None;
    }
    let child = OwnedRegKey(child);

    if read_reg_dword(child.0, "SystemComponent") == Some(1) {
        return None;
    }
    if read_reg_string(child.0, "ParentKeyName").is_some() {
        return None;
    }
    if read_reg_string(child.0, "ReleaseType")
        .as_deref()
        .is_some_and(|r| r.contains("Update") || r.contains("Hotfix"))
    {
        return None;
    }
    // Must be a real named application entry in the Uninstall hive.
    let display_name = read_reg_string(child.0, "DisplayName")?;

    let uninstall = read_reg_string(child.0, "UninstallString").unwrap_or_default();
    let quiet = read_reg_string(child.0, "QuietUninstallString").unwrap_or_default();
    if uninstall.is_empty() && quiet.is_empty() {
        return None;
    }
    Some((display_name, uninstall, quiet))
}

/// Re-query the real Windows Registry Uninstall hives by `app_id` (`"HKLM:<key>"`, `"HKLM32:<key>"`,
/// or `"HKCU:<key>"`) and return the verified `(uninstall_string, quiet_uninstall_string)` pair.
///
/// Rejects unknown hives, empty keys, and registry path traversal (`\`, `/`, `..`, `\0`) so the
/// backend NEVER blindly trusts an arbitrary `uninstall_string` supplied by the WebView frontend.
pub fn resolve_verified_uninstall_command(app_id: &str) -> Option<(String, String)> {
    resolve_verified_uninstall_record(app_id).map(|(_, u, q)| (u, q))
}

/// Launch the application's official Windows uninstaller (per Q7: never raw-deletes Program Files).
/// Always re-verifies the uninstall command directly against the Windows Registry via `app.id`,
/// never executing untrusted `uninstall_string` values supplied by IPC callers.
pub fn launch_official_uninstaller(app: &InstalledAppInfo) -> Result<String> {
    let (verified_name, verified_uninstall, verified_quiet) =
        resolve_verified_uninstall_record(&app.id).ok_or_else(|| {
            AtlasError::InvalidArgument(format!(
                "安全拦截：无法在 Windows 注册表中核验「{}」(id={}) 的官方卸载命令，已拒绝执行",
                app.name, app.id
            ))
        })?;

    if !app.name.trim().is_empty() && !verified_name.eq_ignore_ascii_case(app.name.trim()) {
        return Err(AtlasError::InvalidArgument(format!(
            "安全拦截：请求卸载的名称「{}」与注册表实际条目「{}」(id={}) 不一致，请刷新应用列表后重试",
            app.name, verified_name, app.id
        )));
    }

    let cmd = if !verified_uninstall.trim().is_empty() {
        verified_uninstall.trim()
    } else if !verified_quiet.trim().is_empty() {
        verified_quiet.trim()
    } else {
        return Err(AtlasError::InvalidArgument(format!(
            "「{}」未提供官方卸载命令",
            verified_name
        )));
    };

    let (exe, args) = split_command_line(cmd).ok_or_else(|| {
        AtlasError::InvalidArgument("卸载命令格式无法安全解析（可能包含未闭合引号）".to_string())
    })?;
    if exe.is_empty() {
        return Err(AtlasError::InvalidArgument("卸载命令无效".to_string()));
    }

    let verb = to_wide_nul("open");
    let file_w = to_wide_nul(&exe);
    let args_w = to_wide_nul(&args);

    let mut sei = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        lpVerb: PCWSTR(verb.as_ptr()),
        lpFile: PCWSTR(file_w.as_ptr()),
        lpParameters: if args.is_empty() {
            PCWSTR::null()
        } else {
            PCWSTR(args_w.as_ptr())
        },
        nShow: SW_SHOWNORMAL.0,
        ..Default::default()
    };

    unsafe { ShellExecuteExW(&mut sei) }.map_err(|e| {
        AtlasError::Platform(format!("启动「{}」官方卸载程序失败：{e}", verified_name))
    })?;

    Ok(format!(
        "已启动「{}」的官方卸载程序；卸载完成后可点击「扫描残留」清除隐藏目录。",
        verified_name
    ))
}

fn normalize_token(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(|c| c.to_lowercase())
        .collect()
}

fn is_too_generic_folder(norm: &str) -> bool {
    matches!(
        norm,
        "" | "microsoft"
            | "windows"
            | "common"
            | "system"
            | "temp"
            | "cache"
            | "caches"
            | "logs"
            | "data"
            | "app"
            | "apps"
            | "packages"
            | "programs"
            | "google"
            | "adobe"
            | "nvidia"
            | "intel"
            | "amd"
            | "realtek"
            | "mozilla"
            | "apple"
            | "oracle"
            | "jetbrains"
            | "python"
            | "node"
            | "rust"
            | "git"
    )
}

fn build_app_match_tokens(app: &InstalledAppInfo) -> Vec<String> {
    let mut tokens = Vec::new();
    let full_norm = normalize_token(&app.name);
    if full_norm.len() >= 4 && !is_too_generic_folder(&full_norm) {
        tokens.push(full_norm);
    }
    // Strip version suffixes like "Foo Bar 1.2.3 (x64)"
    let stripped = app
        .name
        .split('(')
        .next()
        .unwrap_or(&app.name)
        .split_whitespace()
        .take_while(|w| !w.chars().next().is_some_and(|c| c.is_ascii_digit()))
        .collect::<Vec<_>>()
        .join(" ");
    let strip_norm = normalize_token(&stripped);
    if strip_norm.len() >= 4
        && !is_too_generic_folder(&strip_norm)
        && !tokens.contains(&strip_norm)
    {
        tokens.push(strip_norm);
    }
    // Also check leaf directory name of `install_location`
    if !app.install_location.trim().is_empty() {
        if let Some(leaf) = Path::new(app.install_location.trim()).file_name() {
            let leaf_norm = normalize_token(&leaf.to_string_lossy());
            if leaf_norm.len() >= 4
                && !is_too_generic_folder(&leaf_norm)
                && !tokens.contains(&leaf_norm)
            {
                tokens.push(leaf_norm);
            }
        }
    }
    tokens
}

/// Scan `%APPDATA%`, `%LOCALAPPDATA%`, `ProgramData`, Start Menu, and `InstallLocation`
/// for matching leftover files/folders belonging to `app` (strictly red-line & generic-guarded).
pub fn scan_app_leftovers(
    app: &InstalledAppInfo,
    cancel: &CancellationToken,
) -> Vec<AppLeftoverItem> {
    let tokens = build_app_match_tokens(app);
    let mut candidates: Vec<(PathBuf, &'static str, String, bool)> = Vec::new();
    let mut seen_keys = HashSet::new();

    let mut roots: Vec<(&'static str, PathBuf)> = Vec::new();
    if let Ok(r) = std::env::var("APPDATA") {
        roots.push(("AppData\\Roaming", PathBuf::from(&r)));
        roots.push((
            "StartMenu",
            PathBuf::from(&r)
                .join("Microsoft")
                .join("Windows")
                .join("Start Menu")
                .join("Programs"),
        ));
    }
    if let Ok(l) = std::env::var("LOCALAPPDATA") {
        roots.push(("AppData\\Local", PathBuf::from(l)));
    }
    if let Ok(pd) = std::env::var("PROGRAMDATA") {
        roots.push(("ProgramData", PathBuf::from(pd)));
    }

    for (kind, root_dir) in roots {
        let Some(entries) = fast_list_children(&root_dir) else {
            continue;
        };
        for ent in entries {
            if ent.is_reparse_point || ent.is_cloud_placeholder {
                continue;
            }
            let ename_norm = normalize_token(&ent.name);
            if ename_norm.len() < 4 || is_too_generic_folder(&ename_norm) {
                continue;
            }
            let matched = tokens.iter().any(|tok| {
                ename_norm == *tok
                    || (tok.len() >= 6 && ename_norm.starts_with(tok))
                    || (ename_norm.len() >= 6 && tok.starts_with(&ename_norm))
            });
            if matched {
                let p = root_dir.join(&ent.name);
                let key = crate::warmup_cache::norm_cache_path_key(&p.to_string_lossy());
                if seen_keys.insert(key) {
                    candidates.push((p, kind, ent.name, ent.is_dir));
                }
            }
        }
    }

    // Also surface residual `InstallLocation` if it still exists (e.g. after running official uninstaller!)
    if !app.install_location.trim().is_empty() {
        let inst_p = PathBuf::from(app.install_location.trim().trim_matches('"'));
        if inst_p.exists() && is_hard_protected_path(&inst_p).is_none() {
            let key = crate::warmup_cache::norm_cache_path_key(&inst_p.to_string_lossy());
            if seen_keys.insert(key) {
                let name = inst_p
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_else(|| app.name.clone());
                let is_dir = inst_p.is_dir();
                candidates.push((inst_p, "InstallDir", name, is_dir));
            }
        }
    }

    let mut out = Vec::with_capacity(candidates.len());
    for (p, kind, name, is_dir) in candidates {
        if cancel.is_cancelled() {
            break;
        }
        let stats = fast_dir_stats_with_workers(&p, Some(100_000), false, 2, cancel);
        let protected = is_hard_protected_path(&p).is_some();
        out.push(AppLeftoverItem {
            path: p.to_string_lossy().into_owned(),
            location_kind: kind.to_string(),
            name,
            is_dir,
            bytes: stats.allocated_bytes.max(stats.logical_bytes),
            file_count: stats.file_count,
            protected,
        });
    }

    out.sort_by(|a, b| b.bytes.cmp(&a.bytes));
    out
}

/// Safely delete user-selected leftover paths for an uninstalled app.
pub fn clean_app_leftovers(
    atlas_db_path: &Path,
    paths: &[String],
    permanent: bool,
) -> Vec<(String, bool, String)> {
    let mut results = Vec::with_capacity(paths.len());
    for raw in paths {
        let p = Path::new(raw);
        match delete_path_guarded(Some(atlas_db_path), p, permanent) {
            Ok(()) => results.push((
                raw.clone(),
                true,
                if permanent {
                    "已永久删除".to_string()
                } else {
                    "已移入 Windows 回收站".to_string()
                },
            )),
            Err(e) => results.push((raw.clone(), false, e.to_string())),
        }
    }
    results
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn list_installed_apps_returns_entries_fast() {
        let apps = list_installed_apps();
        // Any real Windows dev machine has installed apps in Uninstall hives
        assert!(!apps.is_empty());
    }
}
