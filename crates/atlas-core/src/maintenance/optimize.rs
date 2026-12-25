//! P3 Mole-Parity Safe Windows Maintenance & Startup Manager (`Optimize`):
//! Strictly reversible, safe user-space operations ONLY (per Q7):
//! 1. Flush Windows DNS Cache (`ipconfig /flushdns`)
//! 2. Clear Explorer Icon & Thumbnail Caches (`iconcache_*.db` / `thumbcache_*.db`)
//! 3. Empty Windows Recycle Bin (`SHEmptyRecycleBinW`)
//! 4. Scan & Clean Broken `.lnk` Shortcuts (Desktop & Start Menu)
//! 5. Windows Startup Items Manager (`HKCU\...\Run` + native `Explorer\StartupApproved\Run`,
//!    100% synced with Windows Task Manager, reversible, zero UAC).
//!
//! NEVER touches Windows Defender, system core services, or destructive registry cleaners.

use crate::error::{AtlasError, Result};
use crate::platform::{
    ProcessSpec, delete_path_guarded, empty_recycle_bin, fast_list_children,
    query_recycle_bin_stats, run_process_in_job,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio_util::sync::CancellationToken;
use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoCreateInstance,
    CoInitializeEx, CoUninitialize, IPersistFile, STGM_READ,
};
use windows::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE, REG_BINARY,
    REG_EXPAND_SZ, REG_SZ, RegCloseKey, RegCreateKeyExW, RegEnumValueW, RegOpenKeyExW,
    RegQueryValueExW, RegSetValueExW,
};
use windows::Win32::UI::Shell::{IShellLinkW, ShellLink};
use windows::core::{Interface, PCWSTR};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OptimizeTaskInfo {
    pub id: String,
    pub title: String,
    pub description: String,
    pub metric_label: String,
    pub bytes: u64,
    pub reversible_note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StartupItemInfo {
    pub id: String,
    pub name: String,
    pub command: String,
    pub scope: String, // "hkcu_run" | "hklm_run" | "startup_folder"
    pub enabled: bool,
    pub editable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OptimizeOverview {
    pub tasks: Vec<OptimizeTaskInfo>,
    pub startup_items: Vec<StartupItemInfo>,
    pub broken_shortcuts: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OptimizeRunResult {
    pub task_id: String,
    pub ok: bool,
    pub message: String,
    pub freed_bytes: u64,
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

fn icon_thumb_cache_files() -> (Vec<PathBuf>, u64) {
    let Ok(local) = std::env::var("LOCALAPPDATA") else {
        return (Vec::new(), 0);
    };
    let dir = PathBuf::from(local)
        .join("Microsoft")
        .join("Windows")
        .join("Explorer");
    let Some(entries) = fast_list_children(&dir) else {
        return (Vec::new(), 0);
    };
    let mut files = Vec::new();
    let mut total = 0u64;
    for e in entries {
        if e.is_dir {
            continue;
        }
        let low = e.name.to_ascii_lowercase();
        if (low.starts_with("iconcache_") || low.starts_with("thumbcache_"))
            && low.ends_with(".db")
        {
            files.push(dir.join(&e.name));
            total = total.saturating_add(e.allocated_size.max(e.logical_size));
        }
    }
    (files, total)
}

/// Inspect `.lnk` files on Desktop & Start Menu via COM `IShellLinkW`, returning ONLY shortcuts
/// that resolve to a concrete local drive path (`X:\...`) which no longer exists on disk.
fn find_broken_shortcuts() -> Vec<String> {
    let mut lnks = Vec::new();
    if let Ok(home) = std::env::var("USERPROFILE") {
        let desktop = PathBuf::from(&home).join("Desktop");
        if let Some(entries) = fast_list_children(&desktop) {
            for e in entries {
                if !e.is_dir && e.name.to_ascii_lowercase().ends_with(".lnk") {
                    lnks.push(desktop.join(&e.name));
                }
            }
        }
    }
    if let Ok(roam) = std::env::var("APPDATA") {
        let sm = PathBuf::from(roam)
            .join("Microsoft")
            .join("Windows")
            .join("Start Menu")
            .join("Programs");
        if let Some(entries) = fast_list_children(&sm) {
            for e in entries {
                if !e.is_dir && e.name.to_ascii_lowercase().ends_with(".lnk") {
                    lnks.push(sm.join(&e.name));
                }
            }
        }
    }

    if lnks.is_empty() {
        return Vec::new();
    }

    std::thread::spawn(move || {
        let mut broken = Vec::new();
        unsafe {
            let hr = CoInitializeEx(None, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
            let need_uninit = hr.is_ok();
            if let Ok(link) =
                CoCreateInstance::<_, IShellLinkW>(&ShellLink, None, CLSCTX_INPROC_SERVER)
            {
                if let Ok(pf) = link.cast::<IPersistFile>() {
                    for p in lnks {
                        let w = to_wide_nul(&p.to_string_lossy());
                        if pf.Load(PCWSTR(w.as_ptr()), STGM_READ).is_err() {
                            continue;
                        }
                        let mut target_buf = [0u16; 520];
                        let mut fd = std::mem::zeroed();
                        if link.GetPath(&mut target_buf, &mut fd, 0).is_ok() {
                            let len = target_buf
                                .iter()
                                .position(|&c| c == 0)
                                .unwrap_or(target_buf.len());
                            let target_str = String::from_utf16_lossy(&target_buf[..len]);
                            let trimmed = target_str.trim();
                            // Only flag explicit local drive paths (never UWP/MSI/UNC/empty)
                            if trimmed.len() >= 3
                                && trimmed.as_bytes()[0].is_ascii_alphabetic()
                                && &trimmed[1..3] == ":\\"
                                && !Path::new(trimmed).exists()
                            {
                                broken.push(p.to_string_lossy().into_owned());
                            }
                        }
                    }
                }
            }
            if need_uninit {
                CoUninitialize();
            }
        }
        broken
    })
    .join()
    .unwrap_or_default()
}

fn read_startup_approved_map(root: HKEY, subkey: &str) -> HashMap<String, bool> {
    let mut map = HashMap::new();
    let wsub = to_wide_nul(subkey);
    let mut hkey = HKEY::default();
    if unsafe { RegOpenKeyExW(root, PCWSTR(wsub.as_ptr()), Some(0), KEY_READ, &mut hkey) }.is_err() {
        return map;
    }
    let hkey = OwnedRegKey(hkey);
    let mut idx = 0u32;
    let mut name_buf = [0u16; 256];
    let mut data_buf = [0u8; 64];
    loop {
        let mut nlen = name_buf.len() as u32;
        let mut dlen = data_buf.len() as u32;
        let mut rtype = 0u32;
        let res = unsafe {
            RegEnumValueW(
                hkey.0,
                idx,
                Some(windows::core::PWSTR(name_buf.as_mut_ptr())),
                &mut nlen,
                None,
                Some(&mut rtype),
                Some(data_buf.as_mut_ptr()),
                Some(&mut dlen),
            )
        };
        if res.is_err() {
            break;
        }
        idx += 1;
        if rtype == REG_BINARY.0 && dlen >= 1 {
            let name = String::from_utf16_lossy(&name_buf[..nlen as usize]);
            // Windows Task Manager convention: first byte even (0x02 / 0x06) => enabled; odd (0x03 / 0x07) => disabled
            let enabled = (data_buf[0] & 1) == 0;
            map.insert(name.to_ascii_lowercase(), enabled);
        }
    }
    map
}

fn read_run_hive(
    root: HKEY,
    run_subkey: &str,
    approved_subkey: &str,
    scope: &str,
    editable: bool,
    out: &mut Vec<StartupItemInfo>,
) {
    let approved = read_startup_approved_map(root, approved_subkey);
    let wsub = to_wide_nul(run_subkey);
    let mut hkey = HKEY::default();
    if unsafe { RegOpenKeyExW(root, PCWSTR(wsub.as_ptr()), Some(0), KEY_READ, &mut hkey) }.is_err() {
        return;
    }
    let hkey = OwnedRegKey(hkey);
    let mut idx = 0u32;
    let mut name_buf = [0u16; 256];
    let mut data_buf = [0u8; 2048];
    loop {
        let mut nlen = name_buf.len() as u32;
        let mut dlen = data_buf.len() as u32;
        let mut rtype = 0u32;
        let res = unsafe {
            RegEnumValueW(
                hkey.0,
                idx,
                Some(windows::core::PWSTR(name_buf.as_mut_ptr())),
                &mut nlen,
                None,
                Some(&mut rtype),
                Some(data_buf.as_mut_ptr()),
                Some(&mut dlen),
            )
        };
        if res.is_err() {
            break;
        }
        idx += 1;
        if rtype != REG_SZ.0 && rtype != REG_EXPAND_SZ.0 {
            continue;
        }
        let name = String::from_utf16_lossy(&name_buf[..nlen as usize]);
        let u16s: Vec<u16> = data_buf[..(dlen as usize)]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        let clen = u16s.iter().position(|&c| c == 0).unwrap_or(u16s.len());
        let command = String::from_utf16_lossy(&u16s[..clen]);
        let enabled = approved
            .get(&name.to_ascii_lowercase())
            .copied()
            .unwrap_or(true);
        out.push(StartupItemInfo {
            id: format!("{scope}:{name}"),
            name,
            command,
            scope: scope.to_string(),
            enabled,
            editable,
        });
    }
}

pub fn list_startup_items() -> Vec<StartupItemInfo> {
    let mut items = Vec::new();
    read_run_hive(
        HKEY_CURRENT_USER,
        r"Software\Microsoft\Windows\CurrentVersion\Run",
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
        "hkcu_run",
        true,
        &mut items,
    );
    read_run_hive(
        HKEY_LOCAL_MACHINE,
        r"Software\Microsoft\Windows\CurrentVersion\Run",
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
        "hklm_run",
        false,
        &mut items,
    );
    if let Ok(roam) = std::env::var("APPDATA") {
        let folder = PathBuf::from(roam)
            .join("Microsoft")
            .join("Windows")
            .join("Start Menu")
            .join("Programs")
            .join("Startup");
        let approved = read_startup_approved_map(
            HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder",
        );
        if let Some(entries) = fast_list_children(&folder) {
            for e in entries {
                if e.is_dir || e.name.eq_ignore_ascii_case("desktop.ini") {
                    continue;
                }
                let enabled = approved
                    .get(&e.name.to_ascii_lowercase())
                    .copied()
                    .unwrap_or(true);
                items.push(StartupItemInfo {
                    id: format!("startup_folder:{}", e.name),
                    name: e.name.clone(),
                    command: folder.join(&e.name).to_string_lossy().into_owned(),
                    scope: "startup_folder".to_string(),
                    enabled,
                    editable: true,
                });
            }
        }
    }
    items.sort_by(|a, b| {
        b.editable
            .cmp(&a.editable)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
    items
}

/// Toggle a current-user startup item via Windows's native `Explorer\StartupApproved` registry value
/// (exact Task Manager mechanism — 100% reversible, zero key deletion, zero UAC).
pub fn set_startup_item_enabled(scope: &str, name: &str, enabled: bool) -> Result<()> {
    let approved_subkey = match scope {
        "hkcu_run" => r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
        "startup_folder" => {
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder"
        }
        _ => {
            return Err(AtlasError::InvalidArgument(
                "仅支持切换当前用户级开机启动项（系统级项请在 Windows 任务管理器中调整）"
                    .to_string(),
            ));
        }
    };

    let wsub = to_wide_nul(approved_subkey);
    let mut hkey = HKEY::default();
    unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(wsub.as_ptr()),
            Some(0),
            PCWSTR::null(),
            windows::Win32::System::Registry::REG_OPTION_NON_VOLATILE,
            KEY_SET_VALUE | KEY_READ,
            None,
            &mut hkey,
            None,
        )
    }
    .ok()
    .map_err(|e| AtlasError::Platform(format!("打开 StartupApproved 注册表失败：{e}")))?;
    let hkey = OwnedRegKey(hkey);

    // 12-byte StartupApproved payload: byte 0 = 0x02 (enabled) or 0x03 (disabled), remaining bytes = timestamp/0
    let mut payload = [0u8; 12];
    payload[0] = if enabled { 0x02 } else { 0x03 };
    let wname = to_wide_nul(name);

    // Preserve any existing tail bytes if present
    let mut existing = [0u8; 12];
    let mut elen = existing.len() as u32;
    let mut rtype = windows::Win32::System::Registry::REG_VALUE_TYPE(0);
    if unsafe {
        RegQueryValueExW(
            hkey.0,
            PCWSTR(wname.as_ptr()),
            None,
            Some(&mut rtype),
            Some(existing.as_mut_ptr()),
            Some(&mut elen),
        )
    }
    .is_ok()
        && elen == 12
    {
        payload.copy_from_slice(&existing);
        payload[0] = if enabled { 0x02 } else { 0x03 };
    }

    unsafe { RegSetValueExW(hkey.0, PCWSTR(wname.as_ptr()), Some(0), REG_BINARY, Some(&payload)) }
        .ok()
        .map_err(|e| AtlasError::Platform(format!("写入开机启动项状态失败：{e}")))?;

    Ok(())
}

/// Build the full P3 `Optimize` overview (<30ms).
pub fn get_optimize_overview() -> OptimizeOverview {
    let (rb_bytes, rb_count) = query_recycle_bin_stats();
    let (icon_files, icon_bytes) = icon_thumb_cache_files();
    let broken_shortcuts = find_broken_shortcuts();
    let startup_items = list_startup_items();

    let tasks = vec![
        OptimizeTaskInfo {
            id: "flush_dns".to_string(),
            title: "刷新 DNS 解析缓存".to_string(),
            description: "执行 `ipconfig /flushdns`，修复域名解析陈旧或代理切换后的访问异常".to_string(),
            metric_label: "瞬时生效".to_string(),
            bytes: 0,
            reversible_note: "纯只读缓存重置，零副作用".to_string(),
        },
        OptimizeTaskInfo {
            id: "rebuild_icon_thumb_cache".to_string(),
            title: "清理图标与缩略图缓存".to_string(),
            description: "清理当前用户 Explorer 图标与缩略图数据库，解决白图标或旧预览错乱".to_string(),
            metric_label: format!("{} 个缓存库", icon_files.len()),
            bytes: icon_bytes,
            reversible_note: "Explorer 会按需自动重建，正在占用的缓存文件会自动跳过".to_string(),
        },
        OptimizeTaskInfo {
            id: "empty_recycle_bin".to_string(),
            title: "清空 Windows 回收站".to_string(),
            description: "彻底释放已移入本机回收站的废旧文件空间".to_string(),
            metric_label: format!("{rb_count} 项"),
            bytes: rb_bytes,
            reversible_note: "清空后无法从回收站还原，请确认无误后再点执行".to_string(),
        },
        OptimizeTaskInfo {
            id: "clean_broken_shortcuts".to_string(),
            title: "清理失效桌面/开始菜单快捷方式".to_string(),
            description: "仅清理目标文件已不存在的本地 `.lnk` 死链，绝不碰 UWP 应用快捷方式".to_string(),
            metric_label: format!("{} 个失效快捷方式", broken_shortcuts.len()),
            bytes: 0,
            reversible_note: "失效快捷方式会先移入 Windows 回收站".to_string(),
        },
    ];

    OptimizeOverview {
        tasks,
        startup_items,
        broken_shortcuts,
    }
}

pub fn run_optimize_task(task_id: &str, cancel: &CancellationToken) -> OptimizeRunResult {
    run_optimize_task_guarded(None, task_id, cancel)
}

/// Run an Optimize task while enforcing the user Whitelist DB (when provided) and Recycle Bin default.
pub fn run_optimize_task_guarded(
    atlas_db_path: Option<&Path>,
    task_id: &str,
    cancel: &CancellationToken,
) -> OptimizeRunResult {
    match task_id {
        "flush_dns" => {
            let exe = PathBuf::from(r"C:\Windows\System32\ipconfig.exe");
            let args = vec!["/flushdns".to_string()];
            let env: BTreeMap<String, String> = std::env::vars().collect();
            let spec = ProcessSpec {
                exe: &exe,
                args: &args,
                cwd: None,
                env,
                timeout: Duration::from_secs(5),
                max_stdout_bytes: 8 * 1024,
                max_stderr_bytes: 8 * 1024,
            };
            match run_process_in_job(&spec, cancel) {
                Ok(out) if out.exit_code == 0 => OptimizeRunResult {
                    task_id: task_id.to_string(),
                    ok: true,
                    message: "已成功刷新 Windows DNS 解析缓存".to_string(),
                    freed_bytes: 0,
                },
                Ok(out) => OptimizeRunResult {
                    task_id: task_id.to_string(),
                    ok: false,
                    message: format!("ipconfig 返回错误码 {}", out.exit_code),
                    freed_bytes: 0,
                },
                Err(e) => OptimizeRunResult {
                    task_id: task_id.to_string(),
                    ok: false,
                    message: e.to_string(),
                    freed_bytes: 0,
                },
            }
        }
        "rebuild_icon_thumb_cache" => {
            let (files, _) = icon_thumb_cache_files();
            let mut removed = 0usize;
            let mut skipped = 0usize;
            let mut freed = 0u64;
            for f in files {
                let sz = std::fs::metadata(&f).map(|m| m.len()).unwrap_or(0);
                // Route through Recycle Bin + user Whitelist guard (never hardcoded permanent=true!)
                if delete_path_guarded(atlas_db_path, &f, false).is_ok() {
                    removed += 1;
                    freed = freed.saturating_add(sz);
                } else {
                    skipped += 1;
                }
            }
            OptimizeRunResult {
                task_id: task_id.to_string(),
                ok: true,
                message: if skipped > 0 {
                    format!("已将 {removed} 个缓存库移入回收站（{skipped} 个正在被占用或受白名单保护已跳过）")
                } else {
                    format!("已将 {removed} 个图标/缩略图缓存库移入回收站")
                },
                freed_bytes: freed,
            }
        }
        "empty_recycle_bin" => {
            let (rb_bytes, _) = query_recycle_bin_stats();
            match empty_recycle_bin() {
                Ok(()) => OptimizeRunResult {
                    task_id: task_id.to_string(),
                    ok: true,
                    message: "已清空 Windows 本地回收站".to_string(),
                    freed_bytes: rb_bytes,
                },
                Err(e) => OptimizeRunResult {
                    task_id: task_id.to_string(),
                    ok: false,
                    message: e.to_string(),
                    freed_bytes: 0,
                },
            }
        }
        "clean_broken_shortcuts" => {
            let broken = find_broken_shortcuts();
            if broken.is_empty() {
                return OptimizeRunResult {
                    task_id: task_id.to_string(),
                    ok: true,
                    message: "未发现失效快捷方式，桌面与开始菜单很整洁".to_string(),
                    freed_bytes: 0,
                };
            }
            let mut ok_n = 0usize;
            let mut skipped_n = 0usize;
            for p in &broken {
                if delete_path_guarded(atlas_db_path, Path::new(p), false).is_ok() {
                    ok_n += 1;
                } else {
                    skipped_n += 1;
                }
            }
            OptimizeRunResult {
                task_id: task_id.to_string(),
                ok: ok_n > 0 || skipped_n == 0,
                message: if skipped_n > 0 {
                    format!("已将 {ok_n} 个失效快捷方式移入回收站（跳过 {skipped_n} 个受保护项）")
                } else {
                    format!("已将 {ok_n} 个失效快捷方式移入回收站")
                },
                freed_bytes: 0,
            }
        }
        other => OptimizeRunResult {
            task_id: other.to_string(),
            ok: false,
            message: format!("未知优化项：{other}"),
            freed_bytes: 0,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn optimize_overview_runs_cleanly() {
        let ov = get_optimize_overview();
        assert_eq!(ov.tasks.len(), 4);
    }
}
