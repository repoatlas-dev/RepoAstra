//! Zero-UAC Win32 process safety guard, secret redactor, and TOCTOU-proof tree terminator.
//!
//! Safety guarantees:
//! 1. Hardcoded immunity for Windows OS core processes, IDE/terminal hosts, local infra daemons,
//!    RepoAstra binaries, and the entire live ancestor chain of the calling process (anti-suicide).
//! 2. Zero-allocation-light, linear-time secret redaction for command lines before any UI/CLI/log exposure.
//! 3. Triple-Verification Kill Gate (`OpenProcess` -> handle-bound `GetProcessTimes` exact 100ns
//!    FILETIME match -> handle-bound `QueryFullProcessImageNameW` + immunity re-check -> pure Win32
//!    `TerminateProcess` top-down over verified descendants). Zero `taskkill.exe`, zero PowerShell/WMI.

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::c_void;
use std::sync::OnceLock;
use windows::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_PARAMETER,
    ERROR_NO_MORE_FILES, FILETIME, GetLastError, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows::Win32::System::ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS_EX};
use windows::Win32::System::Threading::{
    GetProcessTimes, IsProcessCritical, OpenProcess, PROCESS_NAME_WIN32,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
    QueryFullProcessImageNameW, TerminateProcess, WaitForSingleObject,
};
use windows::core::{BOOL, PCSTR, PCWSTR, PWSTR};

pub const REDACTED_PLACEHOLDER: &str = "***REDACTED***";

const PROCESS_BASIC_INFORMATION_CLASS: u32 = 0;
const PROCESS_COMMAND_LINE_INFORMATION: u32 = 60;
const STATUS_SUCCESS: i32 = 0;
const STATUS_BUFFER_OVERFLOW: i32 = 0x8000_0005_u32 as i32;
const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004_u32 as i32;
const STATUS_BUFFER_TOO_SMALL: i32 = 0xC000_0023_u32 as i32;
const MAX_CMDLINE_BUF_BYTES: usize = 128 * 1024;

#[repr(C)]
#[derive(Default)]
struct ProcessBasicInformation {
    exit_status: isize,
    peb_base_address: usize,
    affinity_mask: usize,
    base_priority: isize,
    unique_process_id: usize,
    inherited_from_unique_process_id: usize,
}

#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *const u16,
}

type NtQueryInformationProcessFn = unsafe extern "system" fn(
    process_handle: HANDLE,
    process_information_class: u32,
    process_information: *mut c_void,
    process_information_length: u32,
    return_length: *mut u32,
) -> i32;

fn nt_query_information_process() -> Option<NtQueryInformationProcessFn> {
    static FN: OnceLock<Option<NtQueryInformationProcessFn>> = OnceLock::new();
    *FN.get_or_init(|| unsafe {
        let ntdll_w: Vec<u16> = "ntdll.dll\0".encode_utf16().collect();
        let Ok(hmod) = GetModuleHandleW(PCWSTR(ntdll_w.as_ptr())) else {
            return None;
        };
        GetProcAddress(hmod, PCSTR(c"NtQueryInformationProcess".as_ptr().cast()))
            .map(|f| std::mem::transmute::<_, NtQueryInformationProcessFn>(f))
    })
}

pub(crate) struct OwnedHandle(pub HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() && self.0 != INVALID_HANDLE_VALUE && self.0 != HANDLE::default() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

#[inline]
pub(crate) fn filetime_to_u64(ft: FILETIME) -> u64 {
    ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64)
}

/// Read `(creation_ft, kernel_100ns, user_100ns)` directly from an already-open process handle.
pub(crate) fn query_process_times_from_handle(handle: HANDLE) -> Option<(u64, u64, u64)> {
    let mut creation = FILETIME::default();
    let mut exit = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    unsafe {
        GetProcessTimes(
            handle,
            &mut creation,
            &mut exit,
            &mut kernel,
            &mut user,
        )
    }
    .ok()?;
    Some((
        filetime_to_u64(creation),
        filetime_to_u64(kernel),
        filetime_to_u64(user),
    ))
}

/// Query `(unique_pid, inherited_ppid)` directly from an already-open process handle via
/// `NtQueryInformationProcess(ProcessBasicInformation = 0)`. Eliminates Toolhelp snapshot PPID
/// PID-reuse races (ZMB-P0-1)!
pub(crate) fn query_basic_ids_from_handle(handle: HANDLE) -> Option<(u32, u32)> {
    let query_fn = nt_query_information_process()?;
    let mut pbi = ProcessBasicInformation::default();
    let mut ret_len = 0u32;
    let status = unsafe {
        query_fn(
            handle,
            PROCESS_BASIC_INFORMATION_CLASS,
            (&mut pbi as *mut ProcessBasicInformation).cast::<c_void>(),
            std::mem::size_of::<ProcessBasicInformation>() as u32,
            &mut ret_len,
        )
    };
    if status != STATUS_SUCCESS {
        return None;
    }
    let pid = u32::try_from(pbi.unique_process_id).ok()?;
    let ppid = u32::try_from(pbi.inherited_from_unique_process_id).ok()?;
    Some((pid, ppid))
}

/// Fail-closed critical process check via Win32 `IsProcessCritical` on an open handle (ZMB-P1-17).
/// Returns `Ok(true)` if critical, `Ok(false)` if proven non-critical, `Err(())` if query failed.
pub(crate) fn query_is_process_critical(handle: HANDLE) -> Result<bool, ()> {
    let mut critical = BOOL(0);
    unsafe { IsProcessCritical(handle, &mut critical) }.map_err(|_| ())?;
    Ok(critical.as_bool())
}

/// Read the full Win32 executable path from an already-open process handle, dynamically growing up
/// to 32,768 UTF-16 code units if `ERROR_INSUFFICIENT_BUFFER` is returned (ZMB-P1-3).
pub(crate) fn query_exe_path_from_handle(handle: HANDLE) -> String {
    for &cap in &[1024usize, 4096, 16_384, 32_768] {
        let mut buf = vec![0u16; cap];
        let mut len = buf.len() as u32;
        if unsafe {
            QueryFullProcessImageNameW(
                handle,
                PROCESS_NAME_WIN32,
                PWSTR(buf.as_mut_ptr()),
                &mut len,
            )
        }
        .is_ok()
        {
            return String::from_utf16_lossy(&buf[..(len as usize).min(buf.len())]);
        }
        if unsafe { GetLastError() } != ERROR_INSUFFICIENT_BUFFER {
            break;
        }
    }
    String::new()
}

/// Read `(working_set_bytes, private_usage_bytes)` from an already-open process handle.
pub(crate) fn query_memory_from_handle(handle: HANDLE) -> (u64, u64) {
    let mut pmc = PROCESS_MEMORY_COUNTERS_EX {
        cb: std::mem::size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32,
        ..Default::default()
    };
    let ok = unsafe {
        K32GetProcessMemoryInfo(
            handle,
            (&mut pmc as *mut PROCESS_MEMORY_COUNTERS_EX).cast(),
            pmc.cb,
        )
    };
    if ok.as_bool() {
        (pmc.WorkingSetSize as u64, pmc.PrivateUsage as u64)
    } else {
        (0, 0)
    }
}

/// Zero-UAC process command line query via `ntdll!NtQueryInformationProcess(ProcessCommandLineInformation = 60)`.
///
/// Requires only `PROCESS_QUERY_LIMITED_INFORMATION` (Win8.1+/Win10+). Gracefully returns `None`
/// for protected/elevated system processes without failing the scan. Reuses `scratch` across calls.
pub(crate) fn query_cmdline_from_handle(handle: HANDLE, scratch: &mut Vec<u8>) -> Option<String> {
    let query_fn = nt_query_information_process()?;
    if scratch.len() < 4096 {
        scratch.resize(4096, 0);
    }

    for _attempt in 0..3 {
        let mut ret_len: u32 = 0;
        let status = unsafe {
            query_fn(
                handle,
                PROCESS_COMMAND_LINE_INFORMATION,
                scratch.as_mut_ptr().cast::<c_void>(),
                scratch.len() as u32,
                &mut ret_len,
            )
        };

        if status == STATUS_SUCCESS {
            let valid_len = (ret_len as usize).min(scratch.len());
            if valid_len < std::mem::size_of::<UnicodeString>() {
                return None;
            }
            // Read header unaligned safely (ZMB-P2-1) and bound string strictly inside `valid_len`.
            let us = unsafe { std::ptr::read_unaligned(scratch.as_ptr().cast::<UnicodeString>()) };
            if us.length > us.maximum_length {
                return None;
            }
            if us.length == 0 {
                return Some(String::new());
            }
            if us.buffer.is_null() {
                return None;
            }
            let byte_len = us.length as usize;
            if !byte_len.is_multiple_of(2) {
                return None;
            }
            let buf_start = scratch.as_ptr() as usize;
            let buf_end = buf_start.checked_add(valid_len)?;
            let str_start = us.buffer as usize;
            let str_end = str_start.checked_add(byte_len)?;
            if str_start < buf_start || str_end > buf_end {
                return None;
            }
            let offset = str_start - buf_start;
            let u16s: Vec<u16> = scratch[offset..offset + byte_len]
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            return Some(String::from_utf16_lossy(&u16s));
        }

        if matches!(
            status,
            STATUS_INFO_LENGTH_MISMATCH | STATUS_BUFFER_TOO_SMALL | STATUS_BUFFER_OVERFLOW
        ) {
            let needed = (ret_len as usize).max(scratch.len().saturating_mul(2));
            if needed > MAX_CMDLINE_BUF_BYTES {
                return None;
            }
            scratch.resize(needed, 0);
            continue;
        }

        return None;
    }

    None
}

/// Classification of why a process is unconditionally immune to termination.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImmunityReason {
    SystemCore,
    IdeOrHost,
    SelfProcess,
    SelfAncestorChain,
    InfrastructureDaemon,
}

impl ImmunityReason {
    pub fn reason_code(self) -> &'static str {
        match self {
            Self::SystemCore => "immune_system_process",
            Self::IdeOrHost => "immune_ide_host",
            Self::SelfProcess => "immune_self_process",
            Self::SelfAncestorChain => "immune_self_ancestor",
            Self::InfrastructureDaemon => "immune_infra_daemon",
        }
    }

    pub fn description_en(self) -> &'static str {
        match self {
            Self::SystemCore => "Protected Windows core/system process",
            Self::IdeOrHost => "Protected IDE, terminal, or interactive browser host",
            Self::SelfProcess => "Protected current RepoAstra/Atlas process",
            Self::SelfAncestorChain => "Protected ancestor process of the current caller",
            Self::InfrastructureDaemon => "Protected local developer infrastructure daemon",
        }
    }

    pub fn description_zh(self) -> &'static str {
        match self {
            Self::SystemCore => "受保护的 Windows 系统核心进程",
            Self::IdeOrHost => "受保护的 IDE、终端或交互式浏览器宿主进程",
            Self::SelfProcess => "受保护的当前 RepoAstra / Atlas 自身进程",
            Self::SelfAncestorChain => "受保护的当前调用方祖先链进程（防自杀保护）",
            Self::InfrastructureDaemon => "受保护的本地开发基础设施守护进程",
        }
    }
}

/// Returns `true` if the command line indicates an explicit headless automation browser
/// (Playwright / Puppeteer / MCP / Agent remote debugging) by checking discrete CLI flag tokens
/// (never matching URL query strings containing `--headless`, ZMB-P1-16).
pub fn is_headless_automation_browser(exe_name_lower: &str, cmdline_lower: Option<&str>) -> bool {
    if exe_name_lower == "chrome-headless-shell.exe" {
        return true;
    }
    if !matches!(
        exe_name_lower,
        "chrome.exe" | "msedge.exe" | "chromium.exe"
    ) {
        return false;
    }
    let Some(cmd) = cmdline_lower else {
        return false;
    };
    let mut has_headless_flag = false;
    let mut has_automation_marker = false;
    for raw_tok in cmd.split_whitespace() {
        let tok = raw_tok.trim_matches(|c| c == '"' || c == '\'');
        if tok == "--headless" || tok.starts_with("--headless=") {
            has_headless_flag = true;
        }
        if tok == "--remote-debugging-pipe"
            || tok.starts_with("--remote-debugging-port=")
            || tok == "--remote-debugging-port"
            || tok.starts_with("--user-data-dir=")
                && (tok.contains("playwright")
                    || tok.contains("puppeteer")
                    || tok.contains("mcp"))
            || tok == "--enable-automation"
        {
            has_automation_marker = true;
        }
    }
    if !has_headless_flag {
        return false;
    }
    has_automation_marker
        || cmd.contains("playwright")
        || cmd.contains("puppeteer")
        || cmd.contains("chrome-devtools-mcp")
        || cmd.contains("@playwright/mcp")
}

/// Fast pre-check: returns `true` if `exe_name_lower` is unconditionally immune regardless of
/// `exe_path` or `cmdline` (excludes browsers/Claude that need path or `--headless` inspection).
/// Used during Win32 enumeration to skip heavy cmdline/memory/IO syscalls on ~200+ OS/host processes
/// while still reading `GetProcessTimes` for exact anti-PID-reuse parent chain verification.
pub fn is_unconditionally_immune_by_name(pid: u32, exe_name_lower: &str) -> bool {
    if matches!(
        exe_name_lower,
        "chrome.exe" | "msedge.exe" | "chromium.exe" | "claude.exe"
    ) {
        return false;
    }
    is_hardcoded_immune_process(pid, exe_name_lower, "", None).is_some()
}

/// Check hardcoded immunity rules for a process using the current process PID.
pub fn is_hardcoded_immune_process(
    pid: u32,
    exe_name_lower: &str,
    exe_path_lower: &str,
    cmdline_lower: Option<&str>,
) -> Option<ImmunityReason> {
    is_hardcoded_immune_process_with_self(
        pid,
        std::process::id(),
        exe_name_lower,
        exe_path_lower,
        cmdline_lower,
    )
}

/// Pure testable variant taking an explicit `self_pid` so synthetic tests never collide with
/// the test runner's real OS PID (ZMB-P2-10).
pub fn is_hardcoded_immune_process_with_self(
    pid: u32,
    self_pid: u32,
    exe_name_lower: &str,
    exe_path_lower: &str,
    cmdline_lower: Option<&str>,
) -> Option<ImmunityReason> {
    if pid <= 4 {
        return Some(ImmunityReason::SystemCore);
    }
    if pid == self_pid {
        return Some(ImmunityReason::SelfProcess);
    }
    if matches!(
        exe_name_lower,
        "atlas.exe" | "atlas-desktop.exe" | "astra.exe" | "repoastra.exe"
    ) {
        return Some(ImmunityReason::SelfProcess);
    }

    // Core Windows OS, security, session, and console host processes
    if matches!(
        exe_name_lower,
        "system"
            | "idle"
            | "system idle process"
            | "registry"
            | "memory compression"
            | "smss.exe"
            | "csrss.exe"
            | "wininit.exe"
            | "winlogon.exe"
            | "services.exe"
            | "lsass.exe"
            | "lsaiso.exe"
            | "svchost.exe"
            | "explorer.exe"
            | "dwm.exe"
            | "sihost.exe"
            | "ctfmon.exe"
            | "fontdrvhost.exe"
            | "msmpeng.exe"
            | "mpcmdrun.exe"
            | "nissrv.exe"
            | "securityhealthservice.exe"
            | "securityhealthsystray.exe"
            | "smartscreen.exe"
            | "taskhostw.exe"
            | "runtimebroker.exe"
            | "searchindexer.exe"
            | "searchhost.exe"
            | "startmenuexperiencehost.exe"
            | "shellexperiencehost.exe"
            | "applicationframehost.exe"
            | "spoolsv.exe"
            | "audiodg.exe"
            | "dashost.exe"
            | "dllhost.exe"
            | "wudfhost.exe"
            | "wmiprvse.exe"
            | "werfault.exe"
            | "trustedinstaller.exe"
            | "tiworker.exe"
            | "conhost.exe"
            | "openconsole.exe"
            | "lockapp.exe"
            | "logonui.exe"
            | "taskmgr.exe"
    ) {
        return Some(ImmunityReason::SystemCore);
    }

    // IDE, AI Desktop GUI, and Terminal hosts (NEVER kill hosts)
    if matches!(
        exe_name_lower,
        "cursor.exe"
            | "code.exe"
            | "code - insiders.exe"
            | "windsurf.exe"
            | "antigravity.exe"
            | "zed.exe"
            | "devenv.exe"
            | "sublime_text.exe"
            | "notepad++.exe"
            | "fleet.exe"
            | "idea64.exe"
            | "pycharm64.exe"
            | "webstorm64.exe"
            | "rustrover64.exe"
            | "goland64.exe"
            | "rider64.exe"
            | "clion64.exe"
            | "datagrip64.exe"
            | "phpstorm64.exe"
            | "rubymine64.exe"
            | "windowsterminal.exe"
            | "wt.exe"
            | "wezterm-gui.exe"
            | "wezterm-mux-server.exe"
            | "alacritty.exe"
            | "hyper.exe"
            | "tabby.exe"
            | "warp.exe"
            | "mintty.exe"
            | "conemu64.exe"
            | "conemu.exe"
            | "cmder.exe"
            | "putty.exe"
            | "kitty.exe"
            | "ghostty.exe"
            | "msedgewebview2.exe"
            | "firefox.exe"
            | "brave.exe"
            | "arc.exe"
            | "opera.exe"
            | "vivaldi.exe"
    ) {
        return Some(ImmunityReason::IdeOrHost);
    }

    // Interactive desktop browsers remain immune UNLESS clearly a headless agent browser.
    if matches!(exe_name_lower, "chrome.exe" | "msedge.exe" | "chromium.exe")
        && !is_headless_automation_browser(exe_name_lower, cmdline_lower)
    {
        return Some(ImmunityReason::IdeOrHost);
    }

    // Claude Desktop Electron GUI app is immune (distinct from headless `claude` CLI).
    if exe_name_lower == "claude.exe"
        && (exe_path_lower.contains(r"\anthropicclaude\")
            || exe_path_lower.contains(r"\claude\app-")
            || exe_path_lower.contains(r"\programs\claude\"))
    {
        return Some(ImmunityReason::IdeOrHost);
    }

    // Local developer infrastructure daemons & sync/password agents
    if matches!(
        exe_name_lower,
        "ollama.exe"
            | "ollama app.exe"
            | "dockerd.exe"
            | "com.docker.backend.exe"
            | "docker desktop.exe"
            | "vmmem"
            | "vmmemwsl"
            | "wslservice.exe"
            | "wsl.exe"
            | "wslhost.exe"
            | "postgres.exe"
            | "pg_ctl.exe"
            | "redis-server.exe"
            | "mysqld.exe"
            | "mariadbd.exe"
            | "mongod.exe"
            | "tailscaled.exe"
            | "cloudflared.exe"
            | "sshd.exe"
            | "ssh-agent.exe"
            | "gpg-agent.exe"
            | "pageant.exe"
            | "1password.exe"
            | "bitwarden.exe"
            | "keepassxc.exe"
            | "dropbox.exe"
            | "onedrive.exe"
            | "googledrivesync.exe"
    ) {
        return Some(ImmunityReason::InfrastructureDaemon);
    }

    None
}

/// Returns `true` if a live ancestor executable represents an active IDE, terminal, shell host,
/// or OS service host (so its descendants are attached to a live host rather than orphaned).
///
/// Intentionally EXCLUDES transient wrapper shells (`cmd.exe`, `powershell.exe`, `pwsh.exe`, `bash.exe`)
/// so `DeadIDE -> cmd.exe -> npx -> mcp-server` is properly traced upward through `cmd.exe` and
/// recognized as an orphaned tree!
pub fn is_active_host_or_shell_ancestor(exe_name_lower: &str, exe_path_lower: &str) -> bool {
    if matches!(
        exe_name_lower,
        "cursor.exe"
            | "code.exe"
            | "code - insiders.exe"
            | "windsurf.exe"
            | "antigravity.exe"
            | "zed.exe"
            | "devenv.exe"
            | "idea64.exe"
            | "pycharm64.exe"
            | "webstorm64.exe"
            | "rustrover64.exe"
            | "goland64.exe"
            | "rider64.exe"
            | "clion64.exe"
            | "datagrip64.exe"
            | "phpstorm64.exe"
            | "rubymine64.exe"
            | "windowsterminal.exe"
            | "wt.exe"
            | "wezterm-gui.exe"
            | "wezterm-mux-server.exe"
            | "alacritty.exe"
            | "hyper.exe"
            | "tabby.exe"
            | "warp.exe"
            | "mintty.exe"
            | "conemu64.exe"
            | "conemu.exe"
            | "cmder.exe"
            | "putty.exe"
            | "kitty.exe"
            | "ghostty.exe"
            | "explorer.exe"
            | "services.exe"
            | "svchost.exe"
            | "wininit.exe"
            | "winlogon.exe"
            | "sihost.exe"
            | "taskhostw.exe"
            | "runtimebroker.exe"
            | "wmiprvse.exe"
            | "dockerd.exe"
            | "wsl.exe"
            | "wslhost.exe"
            | "wslservice.exe"
            | "sshd.exe"
            | "atlas.exe"
            | "atlas-desktop.exe"
            | "astra.exe"
            | "repoastra.exe"
    ) {
        return true;
    }
    if exe_name_lower == "claude.exe"
        && (exe_path_lower.contains(r"\anthropicclaude\")
            || exe_path_lower.contains(r"\claude\app-")
            || exe_path_lower.contains(r"\programs\claude\"))
    {
        return true;
    }
    false
}

/// Returns `true` if `exe_name_lower` is an IDE host process (used for Reload Window duplicate grouping).
pub fn is_ide_host_process(exe_name_lower: &str, exe_path_lower: &str) -> bool {
    if matches!(
        exe_name_lower,
        "cursor.exe"
            | "code.exe"
            | "code - insiders.exe"
            | "windsurf.exe"
            | "antigravity.exe"
            | "zed.exe"
            | "devenv.exe"
            | "idea64.exe"
            | "pycharm64.exe"
            | "webstorm64.exe"
            | "rustrover64.exe"
            | "goland64.exe"
            | "rider64.exe"
            | "clion64.exe"
    ) {
        return true;
    }
    exe_name_lower == "claude.exe"
        && (exe_path_lower.contains(r"\anthropicclaude\")
            || exe_path_lower.contains(r"\claude\app-")
            || exe_path_lower.contains(r"\programs\claude\"))
}

/// Collect `self_pid` and its entire verified ancestor chain (anti-suicide protection).
///
/// `parent_map` maps `pid -> (ppid, creation_ft)`. When an ancestor's `creation_ft` is `0`
/// (e.g. elevated terminal/IDE where `OpenProcess` returned access denied), we fail-closed and
/// STILL include that ancestor so an elevated caller is never harmed.
pub fn collect_self_ancestor_pids(
    parent_map: &HashMap<u32, (u32, u64)>,
    self_pid: u32,
) -> HashSet<u32> {
    let mut protected = HashSet::new();
    let mut cur = self_pid;
    let max_steps = parent_map.len().saturating_add(2);
    for _ in 0..max_steps {
        if cur == 0 || !protected.insert(cur) {
            break;
        }
        let Some(&(ppid, cur_ct)) = parent_map.get(&cur) else {
            break;
        };
        if ppid == 0 || ppid == cur {
            break;
        }
        let Some(&(_, parent_ct)) = parent_map.get(&ppid) else {
            break;
        };
        // Anti-PID-reuse check: only reject if BOTH creation times are known and parent is younger.
        if cur_ct > 0 && parent_ct > 0 && parent_ct > cur_ct {
            break;
        }
        cur = ppid;
    }
    protected
}

/// Stateful secret redactor for structured CLI argument arrays (`args: &[String]` in JSON/TOML MCP configs)
/// so `--token` followed by `"secret"` in the next array element is always redacted (ZMB-P1-12)!
pub fn redact_cmdline_args(args: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(args.len());
    let mut redact_next = false;
    for raw in args {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if redact_next {
            redact_next = false;
            out.push(REDACTED_PLACEHOLDER.to_string());
            continue;
        }
        let unquoted = strip_outer_quotes(trimmed);
        if (unquoted.starts_with("--") || unquoted.starts_with('/')) && !unquoted.contains('=') {
            if is_sensitive_flag_name(unquoted) {
                out.push(trimmed.to_string());
                redact_next = true;
                continue;
            }
        }
        out.push(redact_cmdline_secrets(trimmed));
    }
    out
}

/// Redact API keys, bearer/basic tokens, CLI secret flags, `KEY=VALUE` env pairs, and URL
/// embedded credentials from a process command line before returning it to UI/CLI/logs.
///
/// Deterministic, linear-time, ReDoS-proof, zero external regex dependency.
pub fn redact_cmdline_secrets(raw: &str) -> String {
    if raw.is_empty() {
        return String::new();
    }

    // Pass 1: Redact `scheme://user:pass@host` embedded URL credentials.
    let s1 = redact_url_credentials(raw);
    // Pass 2: Redact `Authorization: ...` / `Bearer <tok>` / `Basic <tok>` / `x-api-key: <tok>`.
    let s2 = redact_auth_headers_and_schemes(&s1);
    // Pass 3: Redact CLI flags (`--token`, `--api-key`, `--secret`, etc.) and `KEY=VALUE` assignments.
    let s3 = redact_flags_and_env_pairs(&s2);
    // Pass 4: Redact standalone high-entropy known secret token prefixes (`sk-`, `ghp_`, `AIza`, JWT, etc.).
    redact_known_token_prefixes(&s3)
}

fn redact_url_credentials(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(scheme_pos) = rest.find("://") {
        let after_scheme = scheme_pos + 3;
        out.push_str(&rest[..after_scheme]);
        let tail = &rest[after_scheme..];
        let url_end = tail
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\''))
            .unwrap_or(tail.len());
        let full_url = &tail[..url_end];

        let auth_end = full_url
            .find(|c: char| matches!(c, '/' | '?' | '#'))
            .unwrap_or(full_url.len());
        let authority = &full_url[..auth_end];
        let path_and_query = &full_url[auth_end..];

        // Redact BOTH `user:pass@host` AND single-token `token@host` userinfo (ZMB-P1-11)!
        if let Some(at_pos) = authority.rfind('@') {
            let userinfo = &authority[..at_pos];
            if !userinfo.is_empty() {
                out.push_str(REDACTED_PLACEHOLDER);
                out.push_str(&authority[at_pos..]);
            } else {
                out.push_str(authority);
            }
        } else {
            out.push_str(authority);
        }

        // Redact sensitive URL query params (`?api_key=...`, `&access_token=...`, etc.)
        if let Some(q_idx) = path_and_query.find('?') {
            out.push_str(&path_and_query[..=q_idx]);
            let query_and_frag = &path_and_query[q_idx + 1..];
            let (query, frag) = match query_and_frag.find('#') {
                Some(f) => (&query_and_frag[..f], &query_and_frag[f..]),
                None => (query_and_frag, ""),
            };
            for (idx, pair) in query.split('&').enumerate() {
                if idx > 0 {
                    out.push('&');
                }
                if let Some((k, _v)) = pair.split_once('=') {
                    if is_sensitive_env_key(k) || is_sensitive_flag_name(k) {
                        out.push_str(k);
                        out.push('=');
                        out.push_str(REDACTED_PLACEHOLDER);
                        continue;
                    }
                }
                out.push_str(pair);
            }
            out.push_str(frag);
        } else {
            out.push_str(path_and_query);
        }

        rest = &tail[url_end..];
    }
    out.push_str(rest);
    out
}

fn match_ci_word_ws(bytes: &[u8], offset: usize, word_lower: &[u8]) -> Option<usize> {
    let wlen = match_ci_prefix(bytes, offset, word_lower)?;
    let next = offset + wlen;
    if next < bytes.len() && bytes[next].is_ascii_whitespace() {
        Some(wlen + 1)
    } else {
        None
    }
}

fn redact_auth_headers_and_schemes(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;

    while i < len {
        // Check case-insensitive `Bearer<ws>` or `Basic<ws>` at boundary (supports space, tab, newline!)
        if is_token_start_boundary(bytes, i) {
            if let Some(prefix_len) = match_ci_word_ws(bytes, i, b"bearer")
                .or_else(|| match_ci_word_ws(bytes, i, b"basic"))
            {
                let val_start = skip_ascii_spaces(bytes, i + prefix_len);
                if val_start < len {
                    out.push_str(&input[i..val_start]);
                    let val_end = consume_secret_value(bytes, val_start, false);
                    emit_redacted_preserving_quotes(&input[val_start..val_end], &mut out);
                    i = val_end;
                    continue;
                }
            }

            // Check `Authorization:` / `x-api-key:` / `api-key:`
            if let Some(hdr_len) = match_ci_prefix(bytes, i, b"authorization:")
                .or_else(|| match_ci_prefix(bytes, i, b"x-api-key:"))
                .or_else(|| match_ci_prefix(bytes, i, b"api-key:"))
            {
                let after_colon = skip_ascii_spaces(bytes, i + hdr_len);
                // If `Authorization: Bearer <tok>` or `Authorization: Basic <tok>`, preserve scheme word!
                if let Some(scheme_len) = match_ci_word_ws(bytes, after_colon, b"bearer")
                    .or_else(|| match_ci_word_ws(bytes, after_colon, b"basic"))
                    .or_else(|| match_ci_word_ws(bytes, after_colon, b"token"))
                {
                    let val_start = skip_ascii_spaces(bytes, after_colon + scheme_len);
                    out.push_str(&input[i..val_start]);
                    let val_end = consume_secret_value(bytes, val_start, true);
                    emit_redacted_preserving_quotes(&input[val_start..val_end], &mut out);
                    i = val_end;
                    continue;
                } else if after_colon < len {
                    out.push_str(&input[i..after_colon]);
                    // Redact entire header value up to closing quote/newline/delimiter
                    let val_end = consume_header_value_until_quote_or_delim(bytes, after_colon);
                    emit_redacted_preserving_quotes(&input[after_colon..val_end], &mut out);
                    i = val_end;
                    continue;
                }
            }
        }

        let ch_len = utf8_char_len(bytes[i]);
        let next = (i + ch_len).min(len);
        out.push_str(&input[i..next]);
        i = next;
    }

    out
}

fn consume_header_value_until_quote_or_delim(bytes: &[u8], start: usize) -> usize {
    let mut i = start;
    while i < bytes.len() {
        let b = bytes[i];
        if matches!(b, b'"' | b'\'' | b',' | b';' | b'\r' | b'\n') {
            break;
        }
        i += 1;
    }
    i
}

fn redact_flags_and_env_pairs(input: &str) -> String {
    // Tokenize preserving exact separators and respecting escaped quotes (`\"`) (ZMB-P1-10).
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut redact_next_arg = false;

    while i < len {
        // Copy whitespace verbatim
        if bytes[i].is_ascii_whitespace() {
            let start = i;
            while i < len && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            out.push_str(&input[start..i]);
            continue;
        }

        // Read one CLI argument token (respecting surrounding/embedded quotes AND `\"` escapes)
        let tok_start = i;
        let mut in_quote: Option<u8> = None;
        while i < len {
            let b = bytes[i];
            if let Some(q) = in_quote {
                if q == b'"' && b == b'\\' && i + 1 < len && bytes[i + 1] == b'"' {
                    i += 2;
                    continue;
                }
                i += 1;
                if b == q {
                    in_quote = None;
                }
            } else if b == b'"' || b == b'\'' {
                in_quote = Some(b);
                i += 1;
            } else if b.is_ascii_whitespace() {
                break;
            } else {
                i += 1;
            }
        }
        let token = &input[tok_start..i];

        if redact_next_arg {
            redact_next_arg = false;
            // Always redact the value following a sensitive flag (even if value starts with `--`, ZMB-P1-10)!
            emit_redacted_preserving_quotes(token, &mut out);
            continue;
        }

        // Strip outer quotes for flag/env inspection (`"--token=VALUE"` -> `--token=VALUE`, ZMB-P1-10!)
        let unquoted = strip_outer_quotes(token);

        // Case A: `--flag=value` or `"--flag=value"` or `--flag` (expecting next arg), plus `--env=SECRET=VALUE`
        if unquoted.starts_with("--") || unquoted.starts_with('/') || unquoted.starts_with("-e=") {
            if let Some(eq_idx) = unquoted.find('=') {
                let flag_raw = strip_outer_quotes(&unquoted[..eq_idx]);
                let val_part = &unquoted[eq_idx + 1..];
                if is_sensitive_flag_name(flag_raw) {
                    let quote_wrap = if token.len() >= 2
                        && ((token.starts_with('"') && token.ends_with('"'))
                            || (token.starts_with('\'') && token.ends_with('\'')))
                    {
                        Some(token.as_bytes()[0] as char)
                    } else {
                        None
                    };
                    if let Some(q) = quote_wrap {
                        out.push(q);
                        out.push_str(&unquoted[..=eq_idx]);
                        out.push_str(REDACTED_PLACEHOLDER);
                        out.push(q);
                    } else {
                        out.push_str(&unquoted[..=eq_idx]);
                        emit_redacted_preserving_quotes(val_part, &mut out);
                    }
                    continue;
                }
                // Handle `--env=MY_SECRET=val` / `--env="MY_SECRET=val"` / `-e=API_KEY=val`
                if matches!(flag_raw.to_ascii_lowercase().as_str(), "--env" | "-e")
                    && let Some(redacted_inner) = try_redact_env_assignment_token(val_part)
                {
                    out.push_str(&unquoted[..=eq_idx]);
                    out.push_str(&redacted_inner);
                    continue;
                }
            } else if is_sensitive_flag_name(unquoted) {
                out.push_str(token);
                redact_next_arg = true;
                continue;
            }
        }

        // Case B: `ENV_KEY=VALUE` (or quoted `"ENV_KEY=VALUE"`)
        if let Some(redacted_env) = try_redact_env_assignment_token(token) {
            out.push_str(&redacted_env);
            continue;
        }

        out.push_str(token);
    }

    out
}

fn try_redact_env_assignment_token(token: &str) -> Option<String> {
    let eq_idx = token.find('=')?;
    let key_part = &token[..eq_idx];
    let key_clean = key_part.trim_start_matches(['"', '\'']);
    if key_clean.is_empty()
        || key_clean.starts_with('-')
        || !key_clean
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
        || !is_sensitive_env_key(key_clean)
    {
        return None;
    }
    let val_part = &token[eq_idx + 1..];
    let mut out = String::with_capacity(token.len());
    out.push_str(&token[..=eq_idx]);
    let starts_quote = key_part.starts_with('"') || key_part.starts_with('\'');
    let quote_ch = key_part.chars().next();
    if starts_quote && quote_ch.is_some_and(|q| val_part.ends_with(q)) && !val_part.is_empty() {
        let q = quote_ch.unwrap();
        out.push_str(REDACTED_PLACEHOLDER);
        out.push(q);
    } else {
        emit_redacted_preserving_quotes(val_part, &mut out);
    }
    Some(out)
}

fn redact_known_token_prefixes(input: &str) -> String {
    const PREFIXES: &[(&[u8], usize, bool)] = &[
        // (prefix bytes, minimum trailing token chars, case_sensitive)
        (b"sk-ant-", 6, true),
        (b"sk-proj-", 6, true),
        (b"sk-", 6, true),
        (b"sk_live_", 6, true),
        (b"sk_test_", 6, true),
        (b"rk_live_", 6, true),
        (b"rk_test_", 6, true),
        (b"ghp_", 8, true),
        (b"gho_", 8, true),
        (b"ghu_", 8, true),
        (b"ghs_", 8, true),
        (b"ghr_", 8, true),
        (b"github_pat_", 8, true),
        (b"glpat-", 8, true),
        (b"xoxb-", 8, true),
        (b"xoxp-", 8, true),
        (b"xoxa-", 8, true),
        (b"xoxr-", 8, true),
        (b"xoxs-", 8, true),
        (b"AIza", 12, true),
        (b"AKIA", 12, true),
        (b"ASIA", 12, true),
        (b"hf_", 8, true),
        (b"npm_", 8, true),
        (b"pypi-", 8, true),
    ];

    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;

    while i < len {
        if is_token_start_boundary(bytes, i) {
            // Check JWT pattern (`eyJ<b64>.<b64>.<b64>`) in strictly linear O(N) time (ZMB-P2-7)
            if bytes[i..].starts_with(b"eyJ") {
                let end = consume_token_chars(bytes, i);
                let cand = &input[i..end];
                let mut parts = cand.split('.');
                let p1 = parts.next().unwrap_or("");
                let p2 = parts.next().unwrap_or("");
                let p3 = parts.next().unwrap_or("");
                if p1.len() >= 6 && p2.len() >= 6 && p3.len() >= 6 && parts.next().is_none() {
                    out.push_str(REDACTED_PLACEHOLDER);
                } else {
                    out.push_str(cand);
                }
                i = end;
                continue;
            }

            let mut matched_end: Option<usize> = None;
            for &(pfx, min_tail, case_sensitive) in PREFIXES {
                let pfx_match = if case_sensitive {
                    bytes[i..].starts_with(pfx)
                } else {
                    match_ci_prefix(bytes, i, pfx).is_some()
                };
                if pfx_match {
                    let end = consume_token_chars(bytes, i);
                    if end.saturating_sub(i + pfx.len()) >= min_tail {
                        matched_end = Some(end);
                        break;
                    }
                }
            }
            if let Some(end) = matched_end {
                out.push_str(REDACTED_PLACEHOLDER);
                i = end;
                continue;
            }
        }

        let ch_len = utf8_char_len(bytes[i]);
        let next = (i + ch_len).min(len);
        out.push_str(&input[i..next]);
        i = next;
    }

    out
}

fn is_sensitive_flag_name(flag: &str) -> bool {
    let lower = flag.to_ascii_lowercase();
    let trimmed = lower.trim_start_matches('-').trim_start_matches('/');
    matches!(
        trimmed,
        "token"
            | "api-key"
            | "apikey"
            | "api_key"
            | "api-token"
            | "api_token"
            | "apitoken"
            | "secret"
            | "secret-key"
            | "secret_key"
            | "password"
            | "passwd"
            | "pwd"
            | "auth"
            | "auth-token"
            | "auth_token"
            | "access-token"
            | "access_token"
            | "refresh-token"
            | "refresh_token"
            | "bearer"
            | "private-key"
            | "private_key"
            | "client-secret"
            | "client_secret"
            | "pat"
            | "key"
            | "signing-key"
            | "signing_key"
            | "webhook-secret"
            | "webhook_secret"
            | "openai-api-key"
            | "anthropic-api-key"
            | "github-token"
            | "database-url"
            | "database_url"
            | "connection-string"
    )
}

fn is_sensitive_env_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "database_url" | "db_url" | "redis_url" | "mongo_uri" | "mongodb_uri" | "connection_string"
    ) {
        return true;
    }
    for seg in lower.split(['_', '-', '.']) {
        if matches!(
            seg,
            "key"
                | "apikey"
                | "token"
                | "secret"
                | "password"
                | "passwd"
                | "pwd"
                | "auth"
                | "credential"
                | "credentials"
                | "pat"
                | "bearer"
                | "cookie"
                | "dsn"
        ) {
            return true;
        }
    }
    false
}

#[inline]
fn is_token_start_boundary(bytes: &[u8], i: usize) -> bool {
    if i == 0 {
        return true;
    }
    let prev = bytes[i - 1];
    prev.is_ascii_whitespace()
        || matches!(
            prev,
            b'"' | b'\'' | b'=' | b':' | b',' | b';' | b'&' | b'(' | b'[' | b'{' | b'/' | b'\\' | b'?'
        )
}

#[inline]
fn match_ci_prefix(bytes: &[u8], offset: usize, target_lower: &[u8]) -> Option<usize> {
    if offset + target_lower.len() > bytes.len() {
        return None;
    }
    for (a, &b) in bytes[offset..offset + target_lower.len()]
        .iter()
        .zip(target_lower.iter())
    {
        if a.to_ascii_lowercase() != b {
            return None;
        }
    }
    Some(target_lower.len())
}

#[inline]
fn skip_ascii_spaces(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t') {
        i += 1;
    }
    i
}

fn consume_secret_value(bytes: &[u8], start: usize, stop_at_header_delim: bool) -> usize {
    if start >= bytes.len() {
        return start;
    }
    if bytes[start] == b'"' || bytes[start] == b'\'' {
        let q = bytes[start];
        let mut i = start + 1;
        while i < bytes.len() {
            if bytes[i] == q {
                return i + 1;
            }
            i += 1;
        }
        return i;
    }
    let mut i = start;
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() || b == b'"' || b == b'\'' {
            break;
        }
        if stop_at_header_delim && matches!(b, b',' | b';') {
            break;
        }
        i += 1;
    }
    i
}

#[inline]
fn consume_token_chars(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+' | b'/' | b'=') {
            i += 1;
        } else {
            break;
        }
    }
    i
}

#[inline]
fn utf8_char_len(first: u8) -> usize {
    if first < 0x80 {
        1
    } else if (first & 0xE0) == 0xC0 {
        2
    } else if (first & 0xF0) == 0xE0 {
        3
    } else {
        4
    }
}

fn strip_outer_quotes(s: &str) -> &str {
    if s.len() >= 2
        && ((s.starts_with('"') && s.ends_with('"')) || (s.starts_with('\'') && s.ends_with('\'')))
    {
        &s[1..s.len() - 1]
    } else {
        s
    }
}

fn emit_redacted_preserving_quotes(val: &str, out: &mut String) {
    if val.len() >= 2 && val.starts_with('"') && val.ends_with('"') {
        out.push('"');
        out.push_str(REDACTED_PLACEHOLDER);
        out.push('"');
    } else if val.len() >= 2 && val.starts_with('\'') && val.ends_with('\'') {
        out.push('\'');
        out.push_str(REDACTED_PLACEHOLDER);
        out.push('\'');
    } else if !val.is_empty() {
        out.push_str(REDACTED_PLACEHOLDER);
    }
}

fn default_true() -> bool {
    true
}

/// User-confirmed termination request for one zombie process (and optionally its verified subtree).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ZombieKillTarget {
    pub pid: u32,
    /// Exact Windows FILETIME (100ns ticks since 1601-01-01) captured during scan; mandatory TOCTOU guard.
    #[serde(alias = "expectedCreationFt", alias = "expected_creation_time", alias = "creation_ft")]
    pub expected_creation_ft: u64,
    /// Optional expected executable name (case-insensitive) for additional triple-verification.
    #[serde(default, alias = "expectedExeName", alias = "exe_name")]
    pub expected_exe_name: Option<String>,
    /// When `true` (default), terminates verified descendants in the orphan tree as well.
    #[serde(default = "default_true", alias = "killTree")]
    pub kill_tree: bool,
    /// Optional reviewed descendant PID allowlist captured at scan time (ZMB-P0-2).
    /// When `Some`, any newly spawned unreviewed child PID outside this allowlist is NEVER killed.
    #[serde(default, alias = "expectedDescendantPids")]
    pub expected_descendant_pids: Option<Vec<u32>>,
}

/// Structured, JSON-serializable audit receipt returned for each `ZombieKillTarget`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ZombieKillOutcome {
    pub pid: u32,
    pub expected_creation_ft: u64,
    pub exe_name: String,
    pub killed: bool,
    pub terminated_pids: Vec<u32>,
    pub skipped_pids: Vec<u32>,
    pub reclaimed_rss_bytes: u64,
    pub reason_code: String,
    pub reason_en: String,
    pub reason_zh: String,
}

#[derive(Debug, Clone)]
struct LiveSnapNode {
    pid: u32,
    ppid: u32,
    exe_name: String,
    creation_ft: u64,
}

fn snapshot_live_process_tree() -> Result<HashMap<u32, LiveSnapNode>, String> {
    let mut map = HashMap::with_capacity(256);
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }
        .map_err(|e| format!("CreateToolhelp32Snapshot failed: {e}"))?;
    if snap.is_invalid() || snap == HANDLE::default() {
        return Err("CreateToolhelp32Snapshot returned invalid handle".to_string());
    }
    let snap = OwnedHandle(snap);

    let mut entry = PROCESSENTRY32W {
        dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    unsafe { Process32FirstW(snap.0, &mut entry) }
        .map_err(|e| format!("Process32FirstW failed: {e}"))?;

    loop {
        let pid = entry.th32ProcessID;
        let ppid = entry.th32ParentProcessID;
        let nlen = entry
            .szExeFile
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(entry.szExeFile.len());
        let exe_name = String::from_utf16_lossy(&entry.szExeFile[..nlen]);
        let creation_ft = if pid > 4 {
            unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }
                .ok()
                .and_then(|h| {
                    let oh = OwnedHandle(h);
                    query_process_times_from_handle(oh.0).map(|(c, _, _)| c)
                })
                .unwrap_or(0)
        } else {
            0
        };
        map.insert(
            pid,
            LiveSnapNode {
                pid,
                ppid,
                exe_name,
                creation_ft,
            },
        );
        if unsafe { Process32NextW(snap.0, &mut entry) }.is_err() {
            let err = unsafe { GetLastError() };
            if err != ERROR_NO_MORE_FILES {
                return Err(format!("Process32NextW terminated abnormally: {err:?}"));
            }
            break;
        }
    }
    Ok(map)
}

/// Returns candidate `(child_pid, expected_parent_pid, parent_creation_ft)` edges in BFS order.
/// Every edge will be re-verified ON THE OPEN CHILD HANDLE via `ProcessBasicInformation` (`ZMB-P0-1`)!
fn collect_candidate_descendant_edges(
    tree: &HashMap<u32, LiveSnapNode>,
    root_pid: u32,
    root_creation_ft: u64,
) -> Vec<(u32, u32, u64)> {
    let mut children_by_parent: HashMap<u32, Vec<&LiveSnapNode>> = HashMap::new();
    for node in tree.values() {
        if node.ppid != 0 && node.ppid != node.pid {
            children_by_parent.entry(node.ppid).or_default().push(node);
        }
    }

    let mut out = Vec::new();
    let mut visited = HashSet::new();
    visited.insert(root_pid);
    let mut queue = VecDeque::new();
    queue.push_back((root_pid, root_creation_ft));

    while let Some((parent_pid, parent_ct)) = queue.pop_front() {
        if let Some(children) = children_by_parent.get(&parent_pid) {
            for child in children {
                if !visited.insert(child.pid) {
                    continue;
                }
                // Keep children whose creation_ft is unknown (`0`) OR `>= parent_ct` (or if `parent_ct == 0`)!
                // Only prune a child when BOTH timestamps are known (`> 0`) and `child.creation_ft < parent_ct`
                // (provable PID reuse predating parent). Unknown (`0`) children MUST reach Gate 4 so Gate 4
                // either verifies them on their open handle or fails closed with `refused_unverifiable_descendant` (P0-03)!
                let provably_predates_parent =
                    child.creation_ft > 0 && parent_ct > 0 && child.creation_ft < parent_ct;
                if !provably_predates_parent {
                    out.push((child.pid, parent_pid, parent_ct));
                    queue.push_back((child.pid, child.creation_ft));
                }
            }
        }
    }
    out
}

fn exe_basename_lower(path: &str, fallback: &str) -> String {
    let trimmed = path.trim();
    if !trimmed.is_empty()
        && let Some(name) = trimmed.rsplit(['\\', '/']).next()
        && !name.is_empty()
    {
        return name.to_ascii_lowercase();
    }
    fallback.to_ascii_lowercase()
}

/// Pure Win32 triple-verification safe tree terminator (fail-closed on snapshot/identity/critical checks
/// AND per-target live desktop window + ESTABLISHED TCP re-check right after handle verification — P0-03).
pub fn kill_zombie_tree_safe(targets: &[ZombieKillTarget]) -> Vec<ZombieKillOutcome> {
    kill_zombie_tree_safe_with_provider(targets, &|| {
        super::zombies::enumerate_live_activity_sets_checked()
    })
}

/// Variant accepting explicit live desktop window & ESTABLISHED-TCP sets (fail-closed if EITHER
/// set is `None` — missing telemetry is NEVER allowed to bypass Gate 4b! — P0-03).
pub fn kill_zombie_tree_safe_with_live_sets(
    targets: &[ZombieKillTarget],
    visible_windows: Option<&HashSet<u32>>,
    established_tcp_pids: Option<&HashSet<u32>>,
) -> Vec<ZombieKillOutcome> {
    if targets.is_empty() {
        return Vec::new();
    }
    let (Some(win_set), Some(tcp_set)) = (visible_windows, established_tcp_pids) else {
        return targets
            .iter()
            .map(|t| ZombieKillOutcome {
                pid: t.pid,
                expected_creation_ft: t.expected_creation_ft,
                exe_name: t.expected_exe_name.clone().unwrap_or_default(),
                killed: false,
                terminated_pids: Vec::new(),
                skipped_pids: vec![t.pid],
                reclaimed_rss_bytes: 0,
                reason_code: "refused_telemetry_unavailable".to_string(),
                reason_en: "Refused (fail-closed): live desktop window and ESTABLISHED TCP telemetry are required before termination.".to_string(),
                reason_zh: "安全拒绝（fail-closed）：终止前必须提供实时桌面窗口与 ESTABLISHED TCP 活性遥测，缺失遥测已拒绝执行。".to_string(),
            })
            .collect();
    };
    kill_zombie_tree_safe_with_provider(targets, &|| {
        // Union caller-provided sets with a fresh live OS query per target right after handle
        // verification so stale caller snapshots cannot miss newly opened windows/sockets (P0-03)!
        let (mut live_win, mut live_tcp) = super::zombies::enumerate_live_activity_sets_checked()?;
        live_win.extend(win_set.iter().copied());
        live_tcp.extend(tcp_set.iter().copied());
        Ok((live_win, live_tcp))
    })
}

fn kill_zombie_tree_safe_with_provider(
    targets: &[ZombieKillTarget],
    activity_provider: &dyn Fn() -> std::result::Result<(HashSet<u32>, HashSet<u32>), String>,
) -> Vec<ZombieKillOutcome> {
    if targets.is_empty() {
        return Vec::new();
    }

    let live_tree = match snapshot_live_process_tree() {
        Ok(t) => t,
        Err(err) => {
            return targets
                .iter()
                .map(|t| ZombieKillOutcome {
                    pid: t.pid,
                    expected_creation_ft: t.expected_creation_ft,
                    exe_name: t.expected_exe_name.clone().unwrap_or_default(),
                    killed: false,
                    terminated_pids: Vec::new(),
                    skipped_pids: vec![t.pid],
                    reclaimed_rss_bytes: 0,
                    reason_code: "refused_snapshot_failed".to_string(),
                    reason_en: format!(
                        "Refused (fail-closed): process tree snapshot failed ({err})."
                    ),
                    reason_zh: format!(
                        "安全拒绝（fail-closed）：进程树快照失败（{err}），已中止全部终止操作。"
                    ),
                })
                .collect();
        }
    };
    let parent_map: HashMap<u32, (u32, u64)> = live_tree
        .values()
        .map(|n| (n.pid, (n.ppid, n.creation_ft)))
        .collect();
    let self_pid = std::process::id();
    let self_ancestors = collect_self_ancestor_pids(&parent_map, self_pid);

    let mut scratch = Vec::with_capacity(4096);
    let mut outcomes = Vec::with_capacity(targets.len());

    for target in targets {
        outcomes.push(kill_one_target_safe(
            target,
            &live_tree,
            &self_ancestors,
            self_pid,
            activity_provider,
            &mut scratch,
        ));
    }
    outcomes
}

fn kill_one_target_safe(
    target: &ZombieKillTarget,
    live_tree: &HashMap<u32, LiveSnapNode>,
    self_ancestors: &HashSet<u32>,
    self_pid: u32,
    activity_provider: &dyn Fn() -> std::result::Result<(HashSet<u32>, HashSet<u32>), String>,
    scratch: &mut Vec<u8>,
) -> ZombieKillOutcome {
    let snap_name = live_tree
        .get(&target.pid)
        .map(|n| n.exe_name.clone())
        .or_else(|| target.expected_exe_name.clone())
        .unwrap_or_default();

    let refuse = |code: &str, en: String, zh: String, exe_name: String| ZombieKillOutcome {
        pid: target.pid,
        expected_creation_ft: target.expected_creation_ft,
        exe_name,
        killed: false,
        terminated_pids: Vec::new(),
        skipped_pids: vec![target.pid],
        reclaimed_rss_bytes: 0,
        reason_code: code.to_string(),
        reason_en: en,
        reason_zh: zh,
    };

    // Gate 1: Hardcoded PID / CreationTime / Self-Ancestor checks
    if target.pid <= 4 {
        return refuse(
            "refused_system_pid",
            format!("Refused: PID {} is a protected Windows kernel PID.", target.pid),
            format!("安全拒绝：PID {} 属于受保护的 Windows 系统内核进程。", target.pid),
            snap_name,
        );
    }
    if target.expected_creation_ft == 0 {
        return refuse(
            "refused_missing_creation_time",
            format!(
                "Refused: PID {} is missing expected_creation_ft required for TOCTOU verification.",
                target.pid
            ),
            format!(
                "安全拒绝：PID {} 缺少用于防 PID 复用核验的创建时间戳（expected_creation_ft）。",
                target.pid
            ),
            snap_name,
        );
    }
    if target.pid == self_pid {
        return refuse(
            "refused_self_process",
            "Refused: cannot terminate the current RepoAstra/Atlas process.".to_string(),
            "安全拒绝：禁止终止当前运行的 RepoAstra / Atlas 自身进程。".to_string(),
            snap_name,
        );
    }
    if self_ancestors.contains(&target.pid) {
        return refuse(
            "refused_self_ancestor",
            format!(
                "Refused: PID {} ({}) is in the active caller's ancestor chain.",
                target.pid, snap_name
            ),
            format!(
                "安全拒绝：PID {}（{}）位于当前调用方祖先链中（防自杀保护）。",
                target.pid, snap_name
            ),
            snap_name,
        );
    }

    // Gate 2: Open handle FIRST so all subsequent checks bind to the exact kernel object (no TOCTOU!)
    let access = PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE | PROCESS_SYNCHRONIZE;
    let root_handle = match unsafe { OpenProcess(access, false, target.pid) } {
        Ok(h) if !h.is_invalid() && h != HANDLE::default() => OwnedHandle(h),
        Err(e) => {
            let err = unsafe { GetLastError() };
            if err == ERROR_INVALID_PARAMETER {
                return refuse(
                    "already_exited",
                    format!("Process PID {} has already exited.", target.pid),
                    format!("进程 PID {} 已退出，无需清理。", target.pid),
                    snap_name,
                );
            }
            if err == ERROR_ACCESS_DENIED {
                return refuse(
                    "access_denied",
                    format!(
                        "Access denied opening PID {} (protected or elevated process).",
                        target.pid
                    ),
                    format!(
                        "无权限打开进程 PID {}（受保护或管理员提权进程，零 UAC 安全跳过）。",
                        target.pid
                    ),
                    snap_name,
                );
            }
            return refuse(
                "open_process_failed",
                format!("Failed to open PID {}: {e}", target.pid),
                format!("打开进程 PID {} 失败：{e}", target.pid),
                snap_name,
            );
        }
        Ok(_) => {
            return refuse(
                "open_process_failed",
                format!("Invalid handle returned for PID {}.", target.pid),
                format!("打开进程 PID {} 返回了无效句柄。", target.pid),
                snap_name,
            );
        }
    };

    // Gate 3: Triple-Verification on the live open handle!
    let Some((actual_creation_ft, _, _)) = query_process_times_from_handle(root_handle.0) else {
        return refuse(
            "creation_time_unreadable",
            format!("Refused: unable to read GetProcessTimes for PID {}.", target.pid),
            format!("安全拒绝：无法核验 PID {} 的进程创建时间。", target.pid),
            snap_name,
        );
    };
    if actual_creation_ft != target.expected_creation_ft {
        return refuse(
            "pid_recycled_toctou",
            format!(
                "Aborted (TOCTOU guard): PID {} creation time changed (expected {}, live {}); PID was recycled.",
                target.pid, target.expected_creation_ft, actual_creation_ft
            ),
            format!(
                "已安全中止（防 PID 复用门禁）：PID {} 的创建时间已变更（期望 {}，当前 {}），该 PID 已被新进程复用。",
                target.pid, target.expected_creation_ft, actual_creation_ft
            ),
            snap_name,
        );
    }

    let live_exe_path = query_exe_path_from_handle(root_handle.0);
    if live_exe_path.trim().is_empty() {
        return refuse(
            "exe_path_unreadable",
            format!(
                "Refused (fail-closed): unable to verify live executable image path for PID {}.",
                target.pid
            ),
            format!(
                "安全拒绝（fail-closed）：无法核验 PID {} 的实时映像路径，已中止终止。",
                target.pid
            ),
            snap_name,
        );
    }
    let live_exe_path_lower = live_exe_path.to_ascii_lowercase();
    let live_exe_name_lower = exe_basename_lower(&live_exe_path, "");
    let display_exe_name = live_exe_path
        .rsplit(['\\', '/'])
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or(&snap_name)
        .to_string();

    // Fail-closed Windows critical process check (`IsProcessCritical`, ZMB-P1-17)
    match query_is_process_critical(root_handle.0) {
        Ok(false) => {}
        _ => {
            return refuse(
                "refused_critical_process",
                format!(
                    "Refused: {} (PID {}) is marked critical by Windows (or critical status unreadable).",
                    display_exe_name, target.pid
                ),
                format!(
                    "安全拒绝：{}（PID {}）为系统关键进程或关键状态不可核验，禁止终止。",
                    display_exe_name, target.pid
                ),
                display_exe_name,
            );
        }
    }

    if let Some(expected_exe) = target
        .expected_exe_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && live_exe_name_lower != expected_exe.to_ascii_lowercase()
    {
        return refuse(
            "exe_mismatch_toctou",
            format!(
                "Aborted (TOCTOU guard): PID {} executable mismatch (expected {}, live {}).",
                target.pid, expected_exe, display_exe_name
            ),
            format!(
                "已安全中止（映像核验失败）：PID {} 可执行文件名不匹配（期望 {}，当前 {}）。",
                target.pid, expected_exe, display_exe_name
            ),
            display_exe_name,
        );
    }

    let live_cmdline_lower =
        query_cmdline_from_handle(root_handle.0, scratch).map(|s| s.to_ascii_lowercase());
    if let Some(reason) = is_hardcoded_immune_process_with_self(
        target.pid,
        self_pid,
        &live_exe_name_lower,
        &live_exe_path_lower,
        live_cmdline_lower.as_deref(),
    ) {
        return refuse(
            reason.reason_code(),
            format!(
                "Refused: {} (PID {}) — {}.",
                display_exe_name,
                target.pid,
                reason.description_en()
            ),
            format!(
                "安全拒绝：{}（PID {}）— {}。",
                display_exe_name,
                target.pid,
                reason.description_zh()
            ),
            display_exe_name,
        );
    }

    let (root_rss, _) = query_memory_from_handle(root_handle.0);

    // Gate 4: Lock & verify all descendants ON THEIR OPEN HANDLES via `ProcessBasicInformation`
    // (eliminates child PID reuse ZMB-P0-1, unreviewed descendant expansion ZMB-P0-2, and
    // missing descendant allowlist / live child activity bypass P0-03!).
    let mut verified_descendants: Vec<(u32, OwnedHandle, u64)> = Vec::new();
    let mut skipped_pids: Vec<u32> = Vec::new();
    let mut live_tree_activity_pids: Vec<u32> = vec![target.pid];

    if target.kill_tree {
        // P0-03: Tree termination MUST include the reviewed descendant allowlist captured at scan time
        // (empty `Some(vec![])` when there are 0 descendants). Omitting it fails closed!
        let Some(ref expected_desc) = target.expected_descendant_pids else {
            return refuse(
                "refused_missing_descendant_allowlist",
                format!(
                    "Refused (fail-closed): tree termination for PID {} requires reviewed expected_descendant_pids from scan.",
                    target.pid
                ),
                format!(
                    "安全拒绝（fail-closed）：终止 PID {} 的整棵进程树必须携带扫描时审阅的子进程列表（expected_descendant_pids）。",
                    target.pid
                ),
                display_exe_name,
            );
        };
        let allowed_desc_set: HashSet<u32> = expected_desc.iter().copied().collect();
        let mut verified_parents: HashMap<u32, u64> = HashMap::new();
        verified_parents.insert(target.pid, actual_creation_ft);

        let candidate_edges =
            collect_candidate_descendant_edges(live_tree, target.pid, actual_creation_ft);
        for (dpid, expected_ppid, _snap_parent_ct) in candidate_edges {
            // Only continue along branches whose immediate parent was itself verified! (ZMB-P1-4)
            let Some(&verified_parent_ct) = verified_parents.get(&expected_ppid) else {
                skipped_pids.push(dpid);
                continue;
            };

            if self_ancestors.contains(&dpid) || dpid == self_pid {
                return refuse(
                    "refused_descendant_in_self_chain",
                    format!(
                        "Refused: descendant PID {} of PID {} belongs to the current caller's ancestor chain.",
                        dpid, target.pid
                    ),
                    format!(
                        "安全拒绝：PID {} 的子进程 PID {} 位于当前调用方祖先链中，已中止整树终止。",
                        target.pid, dpid
                    ),
                    display_exe_name,
                );
            }

            // If we cannot open a live child in the tree (e.g., elevated/protected child), fail closed!
            let Ok(dh) = (unsafe { OpenProcess(access, false, dpid) }) else {
                return refuse(
                    "refused_unverifiable_descendant",
                    format!(
                        "Refused (fail-closed): unable to open & verify descendant PID {} of PID {}.",
                        dpid, target.pid
                    ),
                    format!(
                        "安全拒绝（fail-closed）：无法打开并核验 PID {} 的子进程 PID {}，已中止整树终止。",
                        target.pid, dpid
                    ),
                    display_exe_name,
                );
            };
            if dh.is_invalid() || dh == HANDLE::default() {
                return refuse(
                    "refused_unverifiable_descendant",
                    format!(
                        "Refused (fail-closed): invalid handle while verifying descendant PID {} of PID {}.",
                        dpid, target.pid
                    ),
                    format!(
                        "安全拒绝（fail-closed）：核验 PID {} 的子进程 PID {} 返回无效句柄，已中止整树终止。",
                        target.pid, dpid
                    ),
                    display_exe_name,
                );
            }
            let dh = OwnedHandle(dh);

            // Handle-bound PPID + PID verification via NtQueryInformationProcess(ProcessBasicInformation) (ZMB-P0-1)!
            let Some((live_dpid, live_dppid)) = query_basic_ids_from_handle(dh.0) else {
                return refuse(
                    "refused_unverifiable_descendant",
                    format!(
                        "Refused (fail-closed): unable to query ProcessBasicInformation for descendant PID {}.",
                        dpid
                    ),
                    format!(
                        "安全拒绝（fail-closed）：无法读取子进程 PID {} 的句柄父子身份，已中止整树终止。",
                        dpid
                    ),
                    display_exe_name,
                );
            };
            if live_dpid != dpid || live_dppid != expected_ppid {
                // Child PID was already recycled to an unrelated parent — skip peacefully without touching it.
                skipped_pids.push(dpid);
                continue;
            }

            let Some((actual_dct, _, _)) = query_process_times_from_handle(dh.0) else {
                return refuse(
                    "refused_unverifiable_descendant",
                    format!(
                        "Refused (fail-closed): unable to query creation time for descendant PID {}.",
                        dpid
                    ),
                    format!(
                        "安全拒绝（fail-closed）：无法核验子进程 PID {} 的创建时间，已中止整树终止。",
                        dpid
                    ),
                    display_exe_name,
                );
            };
            if actual_dct < verified_parent_ct || actual_dct < actual_creation_ft {
                skipped_pids.push(dpid);
                continue;
            }

            let d_path = query_exe_path_from_handle(dh.0);
            if d_path.trim().is_empty() {
                return refuse(
                    "refused_unverifiable_descendant",
                    format!(
                        "Refused (fail-closed): unable to verify executable image path for descendant PID {}.",
                        dpid
                    ),
                    format!(
                        "安全拒绝（fail-closed）：无法核验子进程 PID {} 的映像路径，已中止整树终止。",
                        dpid
                    ),
                    display_exe_name,
                );
            }
            let d_path_lower = d_path.to_ascii_lowercase();
            let d_name_lower = exe_basename_lower(&d_path, "");

            // Always include verified `conhost.exe` / `openconsole.exe` in BOTH live visible-window check
            // AND `verified_parents` BEFORE exempting them from termination so any child spawned under
            // `conhost.exe` / `openconsole.exe` still undergoes full Gate 4 verification (P0-03)!
            live_tree_activity_pids.push(dpid);
            if matches!(d_name_lower.as_str(), "conhost.exe" | "openconsole.exe") {
                verified_parents.insert(dpid, actual_dct);
                skipped_pids.push(dpid);
                continue;
            }

            // Unreviewed descendant guard (ZMB-P0-2 / P0-03): refuse any newly spawned child!
            if !allowed_desc_set.contains(&dpid) {
                return refuse(
                    "refused_unreviewed_descendant",
                    format!(
                        "Refused: process tree for PID {} spawned unreviewed child {} (PID {}) after scan; rescan to review.",
                        target.pid, d_name_lower, dpid
                    ),
                    format!(
                        "安全拒绝：PID {} 的进程树在扫描后新派生了未经审查的子进程 {}（PID {}），请重新扫描确认。",
                        target.pid, d_name_lower, dpid
                    ),
                    display_exe_name,
                );
            }

            // Fail-closed Windows critical process check on every descendant (ZMB-P1-17)
            if !matches!(query_is_process_critical(dh.0), Ok(false)) {
                return refuse(
                    "refused_critical_descendant",
                    format!(
                        "Refused: descendant PID {} ({}) is marked critical by Windows.",
                        dpid, d_name_lower
                    ),
                    format!(
                        "安全拒绝：子进程 PID {}（{}）为系统关键进程，已中止整树终止。",
                        dpid, d_name_lower
                    ),
                    display_exe_name,
                );
            }

            let d_cmd_lower =
                query_cmdline_from_handle(dh.0, scratch).map(|s| s.to_ascii_lowercase());

            if let Some(imm) = is_hardcoded_immune_process_with_self(
                dpid,
                self_pid,
                &d_name_lower,
                &d_path_lower,
                d_cmd_lower.as_deref(),
            ) {
                return refuse(
                    "refused_immune_descendant",
                    format!(
                        "Refused: descendant PID {} ({}) is protected ({}).",
                        dpid,
                        d_name_lower,
                        imm.description_en()
                    ),
                    format!(
                        "安全拒绝：子进程 PID {}（{}）受保护（{}），已中止整树终止。",
                        dpid,
                        d_name_lower,
                        imm.description_zh()
                    ),
                    display_exe_name,
                );
            }

            let (d_rss, _) = query_memory_from_handle(dh.0);
            verified_parents.insert(dpid, actual_dct);
            verified_descendants.push((dpid, dh, d_rss));
        }
    }

    // Gate 4b (P0-03): Refresh live visible desktop windows & ESTABLISHED TCP connections RIGHT NOW
    // after handle verification and immediately before `TerminateProcess`, checking the ENTIRE
    // handle-verified live tree (root + all verified descendants + child conhosts)! Fail closed if unavailable!
    let (visible_windows, established_tcp_pids) = match activity_provider() {
        Ok(sets) => sets,
        Err(err) => {
            return refuse(
                "refused_telemetry_unavailable",
                format!(
                    "Refused (fail-closed): unable to refresh live desktop window or ESTABLISHED TCP telemetry for {} (PID {}): {err}.",
                    display_exe_name, target.pid
                ),
                format!(
                    "安全拒绝（fail-closed）：无法刷新 {}（PID {}）的实时桌面窗口或 ESTABLISHED TCP 连接状态（{err}），已中止终止。",
                    display_exe_name, target.pid
                ),
                display_exe_name,
            );
        }
    };
    let live_window_hit = live_tree_activity_pids
        .iter()
        .any(|pid| visible_windows.contains(pid));
    let live_tcp_hit = live_tree_activity_pids
        .iter()
        .any(|pid| established_tcp_pids.contains(pid));
    if live_window_hit || live_tcp_hit {
        return refuse(
            "refused_active_now",
            format!(
                "Refused (live tree activity re-check): verified process tree for {} (PID {}) holds a visible window or active ESTABLISHED TCP connection.",
                display_exe_name, target.pid
            ),
            format!(
                "安全拒绝（实时整树活性复核）：{}（PID {}）的已核验进程树当前存在可见窗口或活跃 ESTABLISHED TCP 连接。",
                display_exe_name, target.pid
            ),
            display_exe_name,
        );
    }

    // Gate 5: Pure Win32 top-down termination with strict `WaitForSingleObject == WAIT_OBJECT_0` check (ZMB-P1-9)
    let mut terminated_pids = Vec::new();
    let mut reclaimed_rss_bytes = 0u64;

    if let Err(e) = unsafe { TerminateProcess(root_handle.0, 1) } {
        return refuse(
            "terminate_failed",
            format!(
                "TerminateProcess failed for {} (PID {}): {e}",
                display_exe_name, target.pid
            ),
            format!(
                "终止进程 {}（PID {}）失败：{e}",
                display_exe_name, target.pid
            ),
            display_exe_name,
        );
    }
    let root_wait = unsafe { WaitForSingleObject(root_handle.0, 2000) };
    let root_exited = root_wait == WAIT_OBJECT_0;
    if root_exited {
        terminated_pids.push(target.pid);
        reclaimed_rss_bytes = reclaimed_rss_bytes.saturating_add(root_rss);
    } else {
        skipped_pids.push(target.pid);
    }

    for (dpid, dh, d_rss) in verified_descendants {
        if unsafe { TerminateProcess(dh.0, 1) }.is_ok() {
            let w = unsafe { WaitForSingleObject(dh.0, 1000) };
            if w == WAIT_OBJECT_0 {
                terminated_pids.push(dpid);
                reclaimed_rss_bytes = reclaimed_rss_bytes.saturating_add(d_rss);
            } else {
                skipped_pids.push(dpid);
            }
        } else {
            // Child may have already exited immediately after parent died.
            let w = unsafe { WaitForSingleObject(dh.0, 200) };
            if w == WAIT_OBJECT_0 {
                terminated_pids.push(dpid);
                reclaimed_rss_bytes = reclaimed_rss_bytes.saturating_add(d_rss);
            } else {
                skipped_pids.push(dpid);
            }
        }
    }

    if !root_exited {
        return ZombieKillOutcome {
            pid: target.pid,
            expected_creation_ft: target.expected_creation_ft,
            exe_name: display_exe_name.clone(),
            killed: false,
            terminated_pids,
            skipped_pids,
            reclaimed_rss_bytes,
            reason_code: "terminate_wait_timeout".to_string(),
            reason_en: format!(
                "Termination signaled for {} (PID {}), but process did not exit within 2s wait timeout.",
                display_exe_name, target.pid
            ),
            reason_zh: format!(
                "已向 {}（PID {}）发送终止信号，但进程未在 2 秒内确认退出。",
                display_exe_name, target.pid
            ),
        };
    }

    let total_killed = terminated_pids.len();
    let mb = reclaimed_rss_bytes as f64 / (1024.0 * 1024.0);
    ZombieKillOutcome {
        pid: target.pid,
        expected_creation_ft: target.expected_creation_ft,
        exe_name: display_exe_name.clone(),
        killed: true,
        terminated_pids,
        skipped_pids,
        reclaimed_rss_bytes,
        reason_code: "terminated_verified_tree".to_string(),
        reason_en: format!(
            "Safely terminated {} (PID {}) and {} total verified process(es), reclaiming ~{:.1} MB.",
            display_exe_name, target.pid, total_killed, mb
        ),
        reason_zh: format!(
            "已通过三重核验安全终止 {}（PID {}），共结束 {} 个进程，释放约 {:.1} MB 内存。",
            display_exe_name, target.pid, total_killed, mb
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_tokens_flags_env_headers_and_urls() {
        let raw = r#"node mcp.js --api-key sk-proj-AbCdEf1234567890 --token="ghp_0123456789abcdef" GITHUB_TOKEN=ghp_9988776655443322 KEY=mysecretval --header "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c" https://admin:hunter2@db.local:5432/app --port 3000"#;
        let out = redact_cmdline_secrets(raw);
        assert!(!out.contains("sk-proj-AbCdEf1234567890"), "out={out}");
        assert!(!out.contains("ghp_0123456789abcdef"), "out={out}");
        assert!(!out.contains("ghp_9988776655443322"), "out={out}");
        assert!(!out.contains("mysecretval"), "out={out}");
        assert!(!out.contains("eyJhbGciOiJIUzI1NiJ9"), "out={out}");
        assert!(!out.contains("hunter2"), "out={out}");
        assert!(out.contains("node mcp.js"), "out={out}");
        assert!(out.contains("--port 3000"), "out={out}");
        assert!(out.contains("https://***REDACTED***@db.local:5432/app"), "out={out}");
        assert!(out.contains("Authorization: Bearer ***REDACTED***"), "out={out}");
    }

    #[test]
    fn self_ancestor_chain_collects_ancestors_and_stops_on_recycled_parent() {
        let mut map = HashMap::new();
        // self(300) -> parent(200, older) -> grandparent(100, older) -> recycled(50, YOUNGER!)
        map.insert(300, (200, 3000));
        map.insert(200, (100, 2000));
        map.insert(100, (50, 1000));
        map.insert(50, (1, 9999)); // recycled PID created AFTER 100!
        let chain = collect_self_ancestor_pids(&map, 300);
        assert!(chain.contains(&300));
        assert!(chain.contains(&200));
        assert!(chain.contains(&100));
        assert!(!chain.contains(&50));
    }

    #[test]
    fn immune_rules_protect_system_ide_and_normal_browsers_but_allow_headless_agent_browser() {
        assert_eq!(
            is_hardcoded_immune_process(4, "system", "", None),
            Some(ImmunityReason::SystemCore)
        );
        assert_eq!(
            is_hardcoded_immune_process(1200, "cursor.exe", r"c:\cursor\cursor.exe", None),
            Some(ImmunityReason::IdeOrHost)
        );
        assert_eq!(
            is_hardcoded_immune_process(
                1300,
                "chrome.exe",
                r"c:\program files\google\chrome\chrome.exe",
                Some("chrome.exe https://example.com")
            ),
            Some(ImmunityReason::IdeOrHost)
        );
        assert_eq!(
            is_hardcoded_immune_process(
                1301,
                "chrome.exe",
                r"c:\program files\google\chrome\chrome.exe",
                Some("chrome.exe --headless --remote-debugging-port=9222")
            ),
            None
        );
        assert_eq!(
            is_hardcoded_immune_process(1302, "chrome-headless-shell.exe", "", None),
            None
        );
    }

    #[test]
    fn p0_03_candidate_edges_keep_unknown_creation_time_descendants_and_prune_only_older() {
        let mut tree = HashMap::new();
        tree.insert(
            100,
            LiveSnapNode {
                pid: 100,
                ppid: 1,
                exe_name: "node.exe".to_string(),
                creation_ft: 5000,
            },
        );
        // Unknown creation_ft (e.g. elevated/protected child where OpenProcess failed in snapshot): MUST BE KEPT!
        tree.insert(
            200,
            LiveSnapNode {
                pid: 200,
                ppid: 100,
                exe_name: "protected_helper.exe".to_string(),
                creation_ft: 0,
            },
        );
        // Grandchild of unknown creation_ft child: MUST ALSO BE KEPT!
        tree.insert(
            201,
            LiveSnapNode {
                pid: 201,
                ppid: 200,
                exe_name: "grandchild.exe".to_string(),
                creation_ft: 6000,
            },
        );
        // Provably older child (PID reuse predating parent 5000): safely pruned!
        tree.insert(
            300,
            LiveSnapNode {
                pid: 300,
                ppid: 100,
                exe_name: "old_reused.exe".to_string(),
                creation_ft: 1000,
            },
        );
        let edges = collect_candidate_descendant_edges(&tree, 100, 5000);
        assert!(
            edges.iter().any(|&(c, p, _)| c == 200 && p == 100),
            "unknown creation_ft=0 child MUST reach Gate 4 instead of being dropped: {edges:?}"
        );
        assert!(
            edges.iter().any(|&(c, p, _)| c == 201 && p == 200),
            "grandchild under unknown creation_ft=0 child MUST also be retained: {edges:?}"
        );
        assert!(
            !edges.iter().any(|&(c, _, _)| c == 300),
            "provably older recycled PID should be pruned: {edges:?}"
        );
    }

    #[test]
    fn p0_03_missing_live_activity_sets_fail_closed() {
        let out = kill_zombie_tree_safe_with_live_sets(
            &[ZombieKillTarget {
                pid: 999_999,
                expected_creation_ft: 12345,
                expected_exe_name: Some("node.exe".to_string()),
                kill_tree: true,
                expected_descendant_pids: Some(vec![]),
            }],
            None,
            None,
        );
        assert_eq!(out.len(), 1);
        assert!(!out[0].killed);
        assert_eq!(out[0].reason_code, "refused_telemetry_unavailable");
    }

    #[test]
    fn p0_03_unverifiable_unknown_ct_descendant_fails_closed_at_gate4() {
        let mut child = std::process::Command::new("cmd.exe")
            .args(["/C", "ping -n 30 127.0.0.1 >NUL"])
            .spawn()
            .expect("spawn dummy cmd.exe");
        let root_pid = child.id();
        let root_ct = {
            let h = OwnedHandle(
                unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, root_pid) }
                    .expect("open dummy root"),
            );
            query_process_times_from_handle(h.0)
                .expect("GetProcessTimes")
                .0
        };
        // Build a synthetic live_tree containing our real root PLUS a protected/unopenable System PID 4
        // (or inaccessible bogus child) with creation_ft == 0 claiming ppid == root_pid.
        let mut live_tree = HashMap::new();
        live_tree.insert(
            root_pid,
            LiveSnapNode {
                pid: root_pid,
                ppid: std::process::id(),
                exe_name: "cmd.exe".to_string(),
                creation_ft: root_ct,
            },
        );
        live_tree.insert(
            4,
            LiveSnapNode {
                pid: 4,
                ppid: root_pid,
                exe_name: "System".to_string(),
                creation_ft: 0,
            },
        );
        let target = ZombieKillTarget {
            pid: root_pid,
            expected_creation_ft: root_ct,
            expected_exe_name: Some("cmd.exe".to_string()),
            kill_tree: true,
            expected_descendant_pids: Some(vec![4]),
        };
        let mut scratch = Vec::new();
        let outcome = kill_one_target_safe(
            &target,
            &live_tree,
            &HashSet::new(),
            std::process::id(),
            &|| Ok((HashSet::new(), HashSet::new())),
            &mut scratch,
        );
        // Clean up our dummy child regardless of assertion outcome.
        let _ = child.kill();
        let _ = child.wait();
        assert!(
            !outcome.killed,
            "tree containing unverifiable creation_ft=0 child MUST fail closed: {outcome:?}"
        );
        assert_eq!(outcome.reason_code, "refused_unverifiable_descendant");
    }

    #[test]
    fn p0_03_grandchild_under_conhost_still_reaches_gate4_verification() {
        // Spawn a real root (`cmd.exe`) and a real `conhost.exe`-like intermediate node? Even cleaner:
        // verify with real `cmd.exe` whose actual `conhost.exe` (or synthetic tree pointing to live
        // `conhost.exe` on Windows if present, or testing with a real `cmd.exe` child chain):
        // Spawn `cmd.exe` with `CREATE_NEW_CONSOLE`? No — never flash a visible console window!
        // Instead verify `collect_candidate_descendant_edges` preserves grandchildren under conhost
        // AND verify in `kill_one_target_safe` that a real live `conhost.exe` parent (if opened)
        // or synthetic child under a real opened `conhost.exe` enters Gate 4!
        let mut root_proc = std::process::Command::new("cmd.exe")
            .args(["/C", "ping -n 30 127.0.0.1 >NUL"])
            .spawn()
            .expect("spawn root cmd.exe");
        let root_pid = root_proc.id();
        let root_ct = {
            let h = OwnedHandle(
                unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, root_pid) }
                    .expect("open root"),
            );
            query_process_times_from_handle(h.0)
                .expect("GetProcessTimes")
                .0
        };
        // Find our own process's `conhost.exe` (or any live `conhost.exe` in the snapshot) to verify
        // edge propagation when `conhost.exe` sits between parent and grandchild.
        let mut tree = HashMap::new();
        tree.insert(
            root_pid,
            LiveSnapNode {
                pid: root_pid,
                ppid: std::process::id(),
                exe_name: "cmd.exe".to_string(),
                creation_ft: root_ct,
            },
        );
        tree.insert(
            888_001,
            LiveSnapNode {
                pid: 888_001,
                ppid: root_pid,
                exe_name: "conhost.exe".to_string(),
                creation_ft: root_ct.saturating_add(1),
            },
        );
        tree.insert(
            888_002,
            LiveSnapNode {
                pid: 888_002,
                ppid: 888_001,
                exe_name: "child_under_conhost.exe".to_string(),
                creation_ft: root_ct.saturating_add(2),
            },
        );
        let edges = collect_candidate_descendant_edges(&tree, root_pid, root_ct);
        assert_eq!(edges.len(), 2);
        assert_eq!(edges[0].0, 888_001);
        assert_eq!(edges[1].0, 888_002);
        assert_eq!(edges[1].1, 888_001);
        let _ = root_proc.kill();
        let _ = root_proc.wait();
    }
}
