//! Zero-UAC Pure Win32/NT Zombie MCP & Orphaned Agent Process Hunter (v0.2.0).
//!
//! Five-dimensional detection engine (zero WMI, zero PowerShell, zero `taskkill.exe`):
//! 1. Anti-PID-reuse process tree (`CreateToolhelp32Snapshot` + `GetProcessTimes` 100ns FILETIME).
//! 2. Zero-UAC full command line via `ntdll!NtQueryInformationProcess(ProcessCommandLineInformation=60)`
//!    + read-only cloud-gated local MCP config attribution (Cursor, Claude Code/Desktop, Windsurf,
//!      Codex, Antigravity, VS Code) + project path matching.
//! 3. `EnumWindows` visible-window hard veto + `GetExtendedTcpTable` (IPv4 & IPv6) `ESTABLISHED`
//!    connection veto & `LISTEN` port reclaim reporting.
//! 4. `GetProcessIoCounters` + `GetProcessTimes` dual-sample I/O & CPU activity + handle count + RSS.
//! 5. Strict AND-gate L0–L3 classification (zero silent auto-kill; manual user confirmation only)
//!    backed by `process_guard` hardcoded immunity, self-ancestor protection, secret redaction,
//!    and TOCTOU-proof pure Win32 tree termination.

use crate::maintenance::process_guard::{
    ImmunityReason, OwnedHandle, collect_self_ancestor_pids, filetime_to_u64,
    is_active_host_or_shell_ancestor, is_hardcoded_immune_process_with_self,
    is_headless_automation_browser, is_ide_host_process, is_unconditionally_immune_by_name,
    kill_zombie_tree_safe, query_cmdline_from_handle, query_exe_path_from_handle,
    query_memory_from_handle, query_process_times_from_handle, redact_cmdline_args,
};
pub use crate::maintenance::process_guard::{
    ZombieKillOutcome, ZombieKillTarget, redact_cmdline_secrets,
};
use crate::model::LocationState;
use crate::platform::probe_location;
use crate::state::db::now_unix_s;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};
use windows::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, HWND, LPARAM};
use windows::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, MIB_TCP_STATE_ESTAB, MIB_TCP_STATE_LISTEN, MIB_TCP6ROW_OWNER_PID,
    MIB_TCP6TABLE_OWNER_PID, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
};
use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::SystemInformation::GetSystemTimeAsFileTime;
use windows::Win32::System::Threading::{
    GetProcessHandleCount, GetProcessIoCounters, IO_COUNTERS, OpenProcess,
    PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetWindowThreadProcessId, IsWindowVisible,
};
use windows::core::BOOL;

/// 100-nanosecond ticks per second in Windows FILETIME.
pub const FILETIME_TICKS_PER_SEC: u64 = 10_000_000;
/// Minimum process age (5 minutes) required before L1 ConfirmedZombie classification.
pub const L1_MIN_UPTIME_SECS: u64 = 300;
/// Minimum process age (30 minutes) for project-attributed generic runtime L2 review.
pub const L2_GENERIC_PROJECT_MIN_UPTIME_SECS: u64 = 1800;
/// Minimum age gap (30 seconds) between newer and older MCP instances for Reload Window duplicate.
pub const RELOAD_DUPLICATE_MIN_GAP_SECS: u64 = 30;
/// Maximum CPU % over the dual-sample window considered idle.
pub const IDLE_MAX_CPU_PCT: f32 = 0.2;
/// Short cold-scan dual-sample interval (only triggered if uncached candidates exist).
const COLD_DUAL_SAMPLE_WAIT_MS: u64 = 80;
/// Maximum age of a cached previous sample that can be reused with 0ms sleep.
const WARM_SAMPLE_MAX_AGE_MS: u64 = 60_000;
/// Minimum elapsed gap for a warm sample to produce a meaningful delta.
const WARM_SAMPLE_MIN_AGE_MS: u64 = 50;
/// Maximum config file size read when extracting local MCP definitions (4 MiB).
const MAX_MCP_CONFIG_BYTES: u64 = 4 * 1024 * 1024;
/// Maximum project directories probed for `.mcp.json` / `.cursor/mcp.json` / `.vscode/mcp.json`.
const MAX_PROJECT_CONFIG_DIRS: usize = 200;

/// Strict L0–L3 zombie classification tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ZombieTier {
    /// L0: Hardcoded immune / self-ancestor chain / protected host (never killable).
    #[serde(rename = "L0_immune")]
    Immune,
    /// L1: Confirmed zombie meeting ALL strict AND-gate conditions (safe for manual-confirmed cleanup).
    #[serde(rename = "L1_confirmed")]
    ConfirmedZombie,
    /// L2: Suspected orphan / Reload Window duplicate / ambiguous broken wrapper (unchecked by default).
    #[serde(rename = "L2_review")]
    NeedsReview,
    /// L3: Active, warming up, vetoed, or incomplete telemetry (display-only, cannot one-click kill).
    #[serde(rename = "L3_observe")]
    ObserveOnly,
}

impl ZombieTier {
    fn sort_rank(self) -> u8 {
        match self {
            Self::ConfirmedZombie => 0,
            Self::NeedsReview => 1,
            Self::ObserveOnly => 2,
            Self::Immune => 3,
        }
    }
}

/// Result of anti-PID-reuse parent link verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParentLinkState {
    /// Parent PID exists in snapshot and `parent.creation_ft <= child.creation_ft`.
    LiveParent,
    /// Parent PID is no longer present in the live process table.
    ParentMissing,
    /// Parent PID exists in snapshot, but `parent.creation_ft > child.creation_ft` (PID recycled!).
    ParentPidRecycled,
    /// Parent PID exists, but its `creation_ft` was unreadable (elevated/protected host — fail-closed).
    ParentAccessDenied,
}

impl ParentLinkState {
    pub fn is_broken(self) -> bool {
        matches!(self, Self::ParentMissing | Self::ParentPidRecycled)
    }
}

/// Confidence tier of MCP/Agent command-line / executable / config attribution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FingerprintTier {
    None,
    /// Generic dev runtime (`node.exe`, `python.exe`, `bun.exe`, `deno.exe`).
    TierC,
    /// Ambiguous package wrapper (`npx`, `uvx`, `bunx`, `pnpm dlx`, `tsx`) or generic headless browser.
    TierB,
    /// Explicit MCP / headless Agent binary / local MCP config match / agent headless browser.
    TierA,
}

/// Read-only local MCP server declaration parsed from user/project IDE configs (NEVER stores env secrets).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpServerConfigEntry {
    pub host_client: String,
    pub server_name: String,
    pub command: String,
    pub args: Vec<String>,
    pub match_tokens: Vec<String>,
    pub project_path: Option<String>,
}

/// Per-PID TCP socket summary aggregated across IPv4 + IPv6 (`TCP_TABLE_OWNER_PID_ALL`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TcpProcessStats {
    pub established_count: u32,
    pub listening_ports: Vec<u16>,
}

/// Raw process record collected from Win32/NT APIs (also directly constructible in unit tests).
#[derive(Debug, Clone)]
pub struct RawProcessInfo {
    pub pid: u32,
    pub ppid: u32,
    pub creation_ft: u64,
    pub exe_name: String,
    pub exe_path: String,
    pub cmdline: Option<String>,
    pub rss_bytes: u64,
    pub private_bytes: u64,
    pub handle_count: u32,
    pub io_counters_available: bool,
    pub io_ops: u64,
    pub io_bytes: u64,
    pub cpu_100ns: u64,
    pub dual_sampled: bool,
    pub delta_io_ops: u64,
    pub delta_io_bytes: u64,
    pub delta_cpu_pct: f32,
}

/// Structured, secret-redacted zombie/orphan process item returned to GUI/CLI/Agent callers.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ZombieProcessItem {
    pub pid: u32,
    pub ppid: u32,
    pub creation_ft: u64,
    pub exe_name: String,
    pub exe_path: String,
    /// Always passed through `redact_cmdline_secrets` before leaving `atlas-core`.
    pub cmdline_redacted: String,
    pub tier: ZombieTier,
    pub fingerprint_tier: FingerprintTier,
    pub parent_state: ParentLinkState,
    pub ancestor_chain: Vec<String>,
    pub has_live_host_ancestor: bool,
    pub is_reload_duplicate: bool,
    pub host_client: Option<String>,
    pub mcp_server_name: Option<String>,
    pub matched_project_path: Option<String>,
    pub rss_bytes: u64,
    pub private_bytes: u64,
    pub tree_rss_bytes: u64,
    pub handle_count: u32,
    pub uptime_seconds: u64,
    pub dual_sampled: bool,
    pub delta_io_ops: u64,
    pub delta_io_bytes: u64,
    pub delta_cpu_pct: f32,
    pub has_visible_window: bool,
    pub has_established_tcp: bool,
    pub established_tcp_count: u32,
    pub listening_ports: Vec<u16>,
    pub descendant_pids: Vec<u32>,
    pub descendant_names: Vec<String>,
    /// True ONLY for `ZombieTier::ConfirmedZombie` (L1). Still requires explicit user confirmation!
    pub default_selected: bool,
    /// True for L1 and L2; false for L3 (`ObserveOnly`) and L0 (`Immune`).
    pub killable: bool,
    pub evidence_tags: Vec<String>,
    pub reason_code: String,
    pub reason_en: String,
    pub reason_zh: String,
}

/// Full snapshot returned by `scan_zombie_processes`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ZombieScanSnapshot {
    pub scanned_at_s: i64,
    pub scan_duration_ms: u64,
    pub total_processes_scanned: usize,
    pub immune_processes_skipped: usize,
    pub mcp_configs_loaded: usize,
    pub confirmed_count: usize,
    pub review_count: usize,
    pub observe_count: usize,
    pub confirmed_reclaimable_rss_bytes: u64,
    pub review_reclaimable_rss_bytes: u64,
    pub reclaimable_ports: Vec<u16>,
    pub items: Vec<ZombieProcessItem>,
}

/// Anti-PID-reuse true parent axiom:
/// `parent` is a genuine live parent of `child` iff their PIDs differ and `parent` was created
/// at or before `child` (100ns FILETIME precision).
#[inline]
pub fn is_true_live_parent(
    child_pid: u32,
    child_creation_ft: u64,
    parent_pid: u32,
    parent_creation_ft: u64,
) -> bool {
    parent_pid != 0
        && parent_pid != child_pid
        && parent_creation_ft > 0
        && child_creation_ft > 0
        && parent_creation_ft <= child_creation_ft
}

#[derive(Debug, Clone, Copy)]
struct IoCpuSample {
    sampled_at: Instant,
    io_ops: u64,
    io_bytes: u64,
    cpu_100ns: u64,
}

fn prev_samples_cache() -> &'static Mutex<HashMap<(u32, u64), IoCpuSample>> {
    static CACHE: OnceLock<Mutex<HashMap<(u32, u64), IoCpuSample>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::with_capacity(256)))
}

/// Public API: Run a full Zero-UAC five-dimensional Windows scan for zombie MCP servers and
/// orphaned headless Agent processes. Strictly read-only — never kills any process.
pub fn scan_zombie_processes(known_project_paths: &[PathBuf]) -> ZombieScanSnapshot {
    let start = Instant::now();
    let now_ft = current_system_filetime();
    let scanned_at_s = now_unix_s();
    let self_pid = std::process::id();

    let (mut raw_procs, snap_ok) = enumerate_processes_win32_checked();
    let (visible_window_pids, win_ok) = enumerate_visible_window_pids_checked();
    let (tcp_map, tcp_ok) = enumerate_tcp_stats_v4_v6_checked();
    let mcp_configs = load_local_mcp_configs(known_project_paths);

    apply_dual_sample_io_and_cpu(
        &mut raw_procs,
        self_pid,
        &visible_window_pids,
        &tcp_map,
        &mcp_configs,
        known_project_paths,
    );

    // Fail-closed telemetry guard (ZMB-P1-1 / ZMB-P1-5): if snapshot, EnumWindows, or IPv4/IPv6
    // TCP table query failed, mark processes as incomplete telemetry so ZERO items enter L1!
    if !snap_ok || !win_ok || !tcp_ok {
        for p in &mut raw_procs {
            p.io_counters_available = false;
            p.dual_sampled = false;
        }
    }

    let mut snapshot = classify_process_snapshot(
        &raw_procs,
        now_ft,
        self_pid,
        &visible_window_pids,
        &tcp_map,
        &mcp_configs,
        known_project_paths,
        scanned_at_s,
        0,
    );
    // Measure total scan duration AFTER classification finishes (ZMB-P2-9).
    snapshot.scan_duration_ms = start.elapsed().as_millis() as u64;
    snapshot
}

/// Public API: Safely terminate user-confirmed zombie process trees using `process_guard`
/// triple-verification + live active-window / ESTABLISHED-TCP re-check (ZMB-P0-3).
pub fn kill_zombie_processes(targets: &[ZombieKillTarget]) -> Vec<ZombieKillOutcome> {
    if targets.is_empty() {
        return Vec::new();
    }
    let (visible_windows, win_ok) = enumerate_visible_window_pids_checked();
    let (tcp_map, tcp_ok) = enumerate_tcp_stats_v4_v6_checked();

    let mut outcomes = Vec::with_capacity(targets.len());
    for target in targets {
        if !win_ok || !tcp_ok {
            outcomes.push(ZombieKillOutcome {
                pid: target.pid,
                expected_creation_ft: target.expected_creation_ft,
                exe_name: target.expected_exe_name.clone().unwrap_or_default(),
                killed: false,
                terminated_pids: Vec::new(),
                skipped_pids: vec![target.pid],
                reclaimed_rss_bytes: 0,
                reason_code: "refused_telemetry_unavailable".to_string(),
                reason_en: "Refused (fail-closed): unable to verify live desktop windows or TCP connections before termination.".to_string(),
                reason_zh: "安全拒绝（fail-closed）：终止前无法核验实时桌面窗口或 TCP 连接状态。".to_string(),
            });
            continue;
        }
        let mut active_window_hit = visible_windows.contains(&target.pid);
        let mut active_tcp_hit = tcp_map
            .get(&target.pid)
            .is_some_and(|s| s.established_count > 0);
        if let Some(ref desc) = target.expected_descendant_pids {
            for &dpid in desc {
                if visible_windows.contains(&dpid) {
                    active_window_hit = true;
                }
                if tcp_map.get(&dpid).is_some_and(|s| s.established_count > 0) {
                    active_tcp_hit = true;
                }
            }
        }
        if active_window_hit || active_tcp_hit {
            outcomes.push(ZombieKillOutcome {
                pid: target.pid,
                expected_creation_ft: target.expected_creation_ft,
                exe_name: target.expected_exe_name.clone().unwrap_or_default(),
                killed: false,
                terminated_pids: Vec::new(),
                skipped_pids: vec![target.pid],
                reclaimed_rss_bytes: 0,
                reason_code: "refused_active_now".to_string(),
                reason_en: "Refused (live activity re-check): target process tree now holds a visible window or active ESTABLISHED TCP connection.".to_string(),
                reason_zh: "安全拒绝（实时活性复核）：目标进程树当前已拥有可见窗口或活跃 ESTABLISHED TCP 连接。".to_string(),
            });
            continue;
        }
        outcomes.extend(kill_zombie_tree_safe(std::slice::from_ref(target)));
    }
    outcomes
}

fn current_system_filetime() -> u64 {
    let ft = unsafe { GetSystemTimeAsFileTime() };
    filetime_to_u64(ft)
}

fn enumerate_processes_win32_checked() -> (Vec<RawProcessInfo>, bool) {
    let mut out = Vec::with_capacity(320);
    let Ok(snap) = (unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }) else {
        return (out, false);
    };
    let snap = OwnedHandle(snap);

    let mut entry = PROCESSENTRY32W {
        dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    if unsafe { Process32FirstW(snap.0, &mut entry) }.is_err() {
        return (out, false);
    }

    let mut cmd_scratch = Vec::with_capacity(4096);

    loop {
        let pid = entry.th32ProcessID;
        let ppid = entry.th32ParentProcessID;
        let nlen = entry
            .szExeFile
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(entry.szExeFile.len());
        let exe_name = String::from_utf16_lossy(&entry.szExeFile[..nlen]);

        let mut creation_ft = 0u64;
        let mut cpu_100ns = 0u64;
        let mut exe_path = String::new();
        let mut cmdline = None;
        let mut rss_bytes = 0u64;
        let mut private_bytes = 0u64;
        let mut handle_count = 0u32;
        let mut io_counters_available = false;
        let mut io_ops = 0u64;
        let mut io_bytes = 0u64;

        // Open each process ONCE with PROCESS_QUERY_LIMITED_INFORMATION (Zero-UAC).
        // Fast-path: for ~200+ unconditionally immune OS/host processes (e.g. svchost.exe,
        // RuntimeBroker.exe, Cursor.exe), read ONLY `GetProcessTimes` (needed for exact
        // anti-PID-reuse parent verification) and skip heavy image/memory/IO/cmdline queries!
        if pid > 4 {
            let exe_lower = exe_name.to_ascii_lowercase();
            let skip_heavy = is_unconditionally_immune_by_name(pid, &exe_lower);
            if let Ok(h) = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) } {
                let h = OwnedHandle(h);
                if let Some((ct, kt, ut)) = query_process_times_from_handle(h.0) {
                    creation_ft = ct;
                    cpu_100ns = kt.saturating_add(ut);
                }
                if !skip_heavy {
                    exe_path = query_exe_path_from_handle(h.0);
                    let (rss, priv_b) = query_memory_from_handle(h.0);
                    rss_bytes = rss;
                    private_bytes = priv_b;

                    let mut hc = 0u32;
                    if unsafe { GetProcessHandleCount(h.0, &mut hc) }.is_ok() {
                        handle_count = hc;
                    }

                    let mut ioc = IO_COUNTERS::default();
                    if unsafe { GetProcessIoCounters(h.0, &mut ioc) }.is_ok() {
                        io_counters_available = true;
                        io_ops = ioc
                            .ReadOperationCount
                            .saturating_add(ioc.WriteOperationCount)
                            .saturating_add(ioc.OtherOperationCount);
                        io_bytes = ioc
                            .ReadTransferCount
                            .saturating_add(ioc.WriteTransferCount)
                            .saturating_add(ioc.OtherTransferCount);
                    }

                    cmdline = query_cmdline_from_handle(h.0, &mut cmd_scratch);
                }
            }
        }

        out.push(RawProcessInfo {
            pid,
            ppid,
            creation_ft,
            exe_name,
            exe_path,
            cmdline,
            rss_bytes,
            private_bytes,
            handle_count,
            io_counters_available,
            io_ops,
            io_bytes,
            cpu_100ns,
            dual_sampled: false,
            delta_io_ops: 0,
            delta_io_bytes: 0,
            delta_cpu_pct: 0.0,
        });

        if unsafe { Process32NextW(snap.0, &mut entry) }.is_err() {
            let err = unsafe { windows::Win32::Foundation::GetLastError() };
            let ok = err == windows::Win32::Foundation::ERROR_NO_MORE_FILES;
            return (out, ok);
        }
    }
}

unsafe extern "system" fn enum_visible_windows_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
    if unsafe { IsWindowVisible(hwnd) }.as_bool() {
        let mut pid = 0u32;
        let _ = unsafe { GetWindowThreadProcessId(hwnd, Some(&mut pid)) };
        if pid > 0 {
            let set = unsafe { &mut *(lparam.0 as *mut HashSet<u32>) };
            set.insert(pid);
        }
    }
    BOOL(1)
}

fn enumerate_visible_window_pids_checked() -> (HashSet<u32>, bool) {
    let mut pids = HashSet::with_capacity(64);
    let ptr = (&mut pids as *mut HashSet<u32>) as isize;
    let ok = unsafe { EnumWindows(Some(enum_visible_windows_cb), LPARAM(ptr)) }.is_ok();
    (pids, ok)
}

fn enumerate_tcp_stats_v4_v6_checked() -> (HashMap<u32, TcpProcessStats>, bool) {
    let mut map: HashMap<u32, TcpProcessStats> = HashMap::with_capacity(64);
    let v4_ok = collect_tcp_v4(&mut map);
    let v6_ok = collect_tcp_v6(&mut map);
    for stats in map.values_mut() {
        stats.listening_ports.sort_unstable();
        stats.listening_ports.dedup();
    }
    (map, v4_ok && v6_ok)
}

const MAX_TCP_TABLE_BUF_BYTES: usize = 16 * 1024 * 1024;

fn fetch_extended_tcp_table_buf(af: u32) -> Result<Option<Vec<u8>>, ()> {
    let mut size = 0u32;
    let init_err =
        unsafe { GetExtendedTcpTable(None, &mut size, false, af, TCP_TABLE_OWNER_PID_ALL, 0) };
    if init_err == 0 && size == 0 {
        return Ok(None);
    }
    if init_err != ERROR_INSUFFICIENT_BUFFER.0 && init_err != 0 {
        // IPv6 disabled on host can return ERROR_NOT_SUPPORTED (50) — treat only 0/50 as empty.
        if init_err == 50 {
            return Ok(None);
        }
        return Err(());
    }
    let init_cap = (size as usize).checked_add(2048).ok_or(())?;
    if init_cap > MAX_TCP_TABLE_BUF_BYTES {
        return Err(());
    }
    let mut buf = vec![0u8; init_cap];
    for _ in 0..4 {
        let mut actual = u32::try_from(buf.len()).map_err(|_| ())?;
        let err = unsafe {
            GetExtendedTcpTable(
                Some(buf.as_mut_ptr().cast()),
                &mut actual,
                false,
                af,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        if err == 0 {
            buf.truncate((actual as usize).min(buf.len()));
            return Ok(Some(buf));
        }
        if err == ERROR_INSUFFICIENT_BUFFER.0 {
            let next_len = (actual as usize)
                .max(buf.len().saturating_mul(2))
                .saturating_add(1024);
            if next_len > MAX_TCP_TABLE_BUF_BYTES {
                return Err(());
            }
            buf.resize(next_len, 0);
            continue;
        }
        return Err(());
    }
    Err(())
}

fn collect_tcp_v4(map: &mut HashMap<u32, TcpProcessStats>) -> bool {
    let buf = match fetch_extended_tcp_table_buf(AF_INET.0 as u32) {
        Ok(Some(b)) => b,
        Ok(None) => return true,
        Err(()) => return false,
    };
    if buf.len() < std::mem::size_of::<u32>() {
        return false;
    }
    let count = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let first_row_off = std::mem::offset_of!(MIB_TCPTABLE_OWNER_PID, table);
    let row_size = std::mem::size_of::<MIB_TCPROW_OWNER_PID>();
    let max_rows = buf.len().saturating_sub(first_row_off) / row_size;
    let safe_count = count.min(max_rows);

    let estab = MIB_TCP_STATE_ESTAB.0 as u32;
    let listen = MIB_TCP_STATE_LISTEN.0 as u32;
    for i in 0..safe_count {
        let Some(off) = i.checked_mul(row_size).and_then(|v| v.checked_add(first_row_off)) else {
            break;
        };
        if off + row_size > buf.len() {
            break;
        }
        let row = unsafe { std::ptr::read_unaligned(buf.as_ptr().add(off).cast::<MIB_TCPROW_OWNER_PID>()) };
        let pid = row.dwOwningPid;
        if pid == 0 {
            continue;
        }
        if row.dwState == estab {
            map.entry(pid).or_default().established_count += 1;
        } else if row.dwState == listen {
            let port = u16::from_be((row.dwLocalPort & 0xFFFF) as u16);
            if port > 0 {
                map.entry(pid).or_default().listening_ports.push(port);
            }
        }
    }
    true
}

fn collect_tcp_v6(map: &mut HashMap<u32, TcpProcessStats>) -> bool {
    let buf = match fetch_extended_tcp_table_buf(AF_INET6.0 as u32) {
        Ok(Some(b)) => b,
        Ok(None) => return true,
        Err(()) => return false,
    };
    if buf.len() < std::mem::size_of::<u32>() {
        return false;
    }
    let count = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let first_row_off = std::mem::offset_of!(MIB_TCP6TABLE_OWNER_PID, table);
    let row_size = std::mem::size_of::<MIB_TCP6ROW_OWNER_PID>();
    let max_rows = buf.len().saturating_sub(first_row_off) / row_size;
    let safe_count = count.min(max_rows);

    let estab = MIB_TCP_STATE_ESTAB.0 as u32;
    let listen = MIB_TCP_STATE_LISTEN.0 as u32;
    for i in 0..safe_count {
        let Some(off) = i.checked_mul(row_size).and_then(|v| v.checked_add(first_row_off)) else {
            break;
        };
        if off + row_size > buf.len() {
            break;
        }
        let row = unsafe { std::ptr::read_unaligned(buf.as_ptr().add(off).cast::<MIB_TCP6ROW_OWNER_PID>()) };
        let pid = row.dwOwningPid;
        if pid == 0 {
            continue;
        }
        if row.dwState == estab {
            map.entry(pid).or_default().established_count += 1;
        } else if row.dwState == listen {
            let port = u16::from_be((row.dwLocalPort & 0xFFFF) as u16);
            if port > 0 {
                map.entry(pid).or_default().listening_ports.push(port);
            }
        }
    }
    true
}

/// Apply warm-cached or short targeted dual-sample I/O + CPU deltas to candidate processes.
///
/// - Clean machines (no broken-parent candidates and no same-IDE Tier-A duplicate candidates)
///   and repeated warm scans complete with **0ms sleep** (`<15ms` total scan latency).
/// - When cold uncached broken-chain or duplicate candidates exist, sleeps once for
///   `COLD_DUAL_SAMPLE_WAIT_MS` and re-samples ONLY those candidate PIDs via `GetProcessIoCounters`
///   + `GetProcessTimes`.
fn apply_dual_sample_io_and_cpu(
    procs: &mut [RawProcessInfo],
    self_pid: u32,
    visible_window_pids: &HashSet<u32>,
    tcp_map: &HashMap<u32, TcpProcessStats>,
    mcp_configs: &[McpServerConfigEntry],
    known_project_paths: &[PathBuf],
) {
    let now = Instant::now();
    let by_pid: HashMap<u32, usize> = procs
        .iter()
        .enumerate()
        .map(|(i, p)| (p.pid, i))
        .collect();
    let parent_map: HashMap<u32, (u32, u64)> = procs
        .iter()
        .map(|p| (p.pid, (p.ppid, p.creation_ft)))
        .collect();
    let self_ancestors = collect_self_ancestor_pids(&parent_map, self_pid);

    // Pre-identify broken-chain candidates and potential Reload Window duplicates so clean
    // machines incur ZERO sleep!
    let mut is_eligible_cold_candidate = vec![false; procs.len()];
    let mut ide_tier_a_groups: HashMap<(u32, String), Vec<usize>> = HashMap::new();

    for (idx, p) in procs.iter().enumerate() {
        if !p.io_counters_available
            || p.creation_ft == 0
            || self_ancestors.contains(&p.pid)
            || visible_window_pids.contains(&p.pid)
            || tcp_map.get(&p.pid).is_some_and(|t| t.established_count > 0)
        {
            continue;
        }
        let exe_lower = p.exe_name.to_ascii_lowercase();
        let path_lower = p.exe_path.to_ascii_lowercase();
        let cmd_lower = p.cmdline.as_deref().map(str::to_ascii_lowercase);
        if is_hardcoded_immune_process_with_self(
            p.pid,
            self_pid,
            &exe_lower,
            &path_lower,
            cmd_lower.as_deref(),
        )
        .is_some()
        {
            continue;
        }
        let (_, has_live_host, chain_broken, ide_host_key) = trace_ancestor_chain(p, &by_pid, procs);
        let (fp, attr) = classify_fingerprint(
            &exe_lower,
            &path_lower,
            cmd_lower.as_deref().unwrap_or(""),
            mcp_configs,
            known_project_paths,
        );

        if chain_broken
            && !has_live_host
            && (fp != FingerprintTier::None
                || is_non_interactive_wrapper_shell(&exe_lower, cmd_lower.as_deref()))
        {
            is_eligible_cold_candidate[idx] = true;
        } else if fp == FingerprintTier::TierA
            && let Some((ide_pid, _)) = ide_host_key
        {
            let sig = attr
                .mcp_server_name
                .as_deref()
                .map(|s| format!("mcp:{exe_lower}:{}", s.to_ascii_lowercase()))
                .unwrap_or_else(|| {
                    format!(
                        "cmd:{exe_lower}:{}",
                        normalize_cmdline_for_dup_key(cmd_lower.as_deref().unwrap_or(""))
                    )
                });
            ide_tier_a_groups.entry((ide_pid, sig)).or_default().push(idx);
        }
    }
    for indices in ide_tier_a_groups.values() {
        if indices.len() >= 2 {
            for &idx in indices {
                is_eligible_cold_candidate[idx] = true;
            }
        }
    }

    let mut need_cold_resample: Vec<usize> = Vec::new();
    let live_keys: HashSet<(u32, u64)> = procs
        .iter()
        .filter(|p| p.creation_ft > 0)
        .map(|p| (p.pid, p.creation_ft))
        .collect();

    {
        let mut cache = prev_samples_cache()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        cache.retain(|k, _| live_keys.contains(k));

        for (idx, p) in procs.iter_mut().enumerate() {
            if !p.io_counters_available || p.creation_ft == 0 {
                continue;
            }
            let key = (p.pid, p.creation_ft);
            if let Some(prev) = cache.get(&key) {
                // Reject out-of-order / counter-regressing concurrent samples (ZMB-P1-8)!
                let monotonic = now >= prev.sampled_at
                    && p.io_ops >= prev.io_ops
                    && p.io_bytes >= prev.io_bytes
                    && p.cpu_100ns >= prev.cpu_100ns;
                if monotonic {
                    let dt_ms = now.saturating_duration_since(prev.sampled_at).as_millis() as u64;
                    if (WARM_SAMPLE_MIN_AGE_MS..=WARM_SAMPLE_MAX_AGE_MS).contains(&dt_ms) {
                        apply_delta(p, prev.io_ops, prev.io_bytes, prev.cpu_100ns, dt_ms);
                        cache.insert(
                            key,
                            IoCpuSample {
                                sampled_at: now,
                                io_ops: p.io_ops,
                                io_bytes: p.io_bytes,
                                cpu_100ns: p.cpu_100ns,
                            },
                        );
                        continue;
                    }
                } else {
                    if is_eligible_cold_candidate[idx] {
                        need_cold_resample.push(idx);
                    }
                    continue;
                }
            }

            cache.insert(
                key,
                IoCpuSample {
                    sampled_at: now,
                    io_ops: p.io_ops,
                    io_bytes: p.io_bytes,
                    cpu_100ns: p.cpu_100ns,
                },
            );

            if is_eligible_cold_candidate[idx] {
                need_cold_resample.push(idx);
            }
        }
    }

    if need_cold_resample.is_empty() {
        return;
    }

    let sleep_start = Instant::now();
    std::thread::sleep(Duration::from_millis(COLD_DUAL_SAMPLE_WAIT_MS));
    let elapsed_ms = sleep_start.elapsed().as_millis().max(1) as u64;
    let now2 = Instant::now();

    let mut cache = prev_samples_cache()
        .lock()
        .unwrap_or_else(|e| e.into_inner());

    for idx in need_cold_resample {
        let p = &mut procs[idx];
        let Ok(h) = (unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, p.pid) })
        else {
            continue;
        };
        let h = OwnedHandle(h);
        let Some((ct, kt, ut)) = query_process_times_from_handle(h.0) else {
            continue;
        };
        if ct != p.creation_ft {
            continue;
        }
        let mut ioc = IO_COUNTERS::default();
        if unsafe { GetProcessIoCounters(h.0, &mut ioc) }.is_err() {
            continue;
        }
        let prev_io_ops = p.io_ops;
        let prev_io_bytes = p.io_bytes;
        let prev_cpu = p.cpu_100ns;

        p.io_ops = ioc
            .ReadOperationCount
            .saturating_add(ioc.WriteOperationCount)
            .saturating_add(ioc.OtherOperationCount);
        p.io_bytes = ioc
            .ReadTransferCount
            .saturating_add(ioc.WriteTransferCount)
            .saturating_add(ioc.OtherTransferCount);
        p.cpu_100ns = kt.saturating_add(ut);
        apply_delta(p, prev_io_ops, prev_io_bytes, prev_cpu, elapsed_ms);

        cache.insert(
            (p.pid, p.creation_ft),
            IoCpuSample {
                sampled_at: now2,
                io_ops: p.io_ops,
                io_bytes: p.io_bytes,
                cpu_100ns: p.cpu_100ns,
            },
        );
    }
}

fn apply_delta(
    p: &mut RawProcessInfo,
    prev_io_ops: u64,
    prev_io_bytes: u64,
    prev_cpu_100ns: u64,
    dt_ms: u64,
) {
    p.dual_sampled = true;
    p.delta_io_ops = p.io_ops.saturating_sub(prev_io_ops);
    p.delta_io_bytes = p.io_bytes.saturating_sub(prev_io_bytes);
    let dcpu = p.cpu_100ns.saturating_sub(prev_cpu_100ns);
    let dt_100ns = dt_ms.max(1).saturating_mul(10_000);
    let pct = (dcpu as f64 / dt_100ns as f64) * 100.0;
    p.delta_cpu_pct = ((pct.clamp(0.0, 1000.0) * 10.0).round() / 10.0) as f32;
}

/// Read-only, cloud-placeholder-gated discovery of local MCP configs across
/// Cursor, Claude Code, Claude Desktop, Windsurf, Codex, Antigravity, VS Code, and project roots.
/// NEVER reads or retains `env` values or credentials.
pub fn load_local_mcp_configs(known_project_paths: &[PathBuf]) -> Vec<McpServerConfigEntry> {
    let mut entries = Vec::new();
    let home = std::env::var("USERPROFILE")
        .or_else(|_| std::env::var("HOME"))
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from);
    let appdata = std::env::var("APPDATA")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .or_else(|| home.as_ref().map(|h| h.join("AppData").join("Roaming")));

    if let Some(ref h) = home {
        load_json_mcp_file(&h.join(".cursor").join("mcp.json"), "cursor", None, &mut entries);
        load_json_mcp_file(&h.join(".claude.json"), "claude_code", None, &mut entries);
        load_json_mcp_file(
            &h.join(".claude").join("settings.json"),
            "claude_code",
            None,
            &mut entries,
        );
        load_json_mcp_file(
            &h.join(".codeium").join("windsurf").join("mcp_config.json"),
            "windsurf",
            None,
            &mut entries,
        );
        load_json_mcp_file(
            &h.join(".gemini").join("antigravity").join("mcp_config.json"),
            "antigravity",
            None,
            &mut entries,
        );
        load_json_mcp_file(
            &h.join(".gemini").join("settings.json"),
            "antigravity",
            None,
            &mut entries,
        );
        load_codex_toml_mcp_file(&h.join(".codex").join("config.toml"), &mut entries);
    }

    if let Some(ref ad) = appdata {
        load_json_mcp_file(
            &ad.join("Claude").join("claude_desktop_config.json"),
            "claude_desktop",
            None,
            &mut entries,
        );
        load_json_mcp_file(
            &ad.join("Code").join("User").join("mcp.json"),
            "vscode",
            None,
            &mut entries,
        );
    }

    for proj in known_project_paths.iter().take(MAX_PROJECT_CONFIG_DIRS) {
        load_json_mcp_file(&proj.join(".mcp.json"), "claude_code", Some(proj), &mut entries);
        load_json_mcp_file(
            &proj.join(".cursor").join("mcp.json"),
            "cursor",
            Some(proj),
            &mut entries,
        );
        load_json_mcp_file(
            &proj.join(".vscode").join("mcp.json"),
            "vscode",
            Some(proj),
            &mut entries,
        );
    }

    entries
}

fn read_small_safe_text_file(path: &Path) -> Option<String> {
    let probe = probe_location(path, false);
    if probe.is_cloud_placeholder
        || probe.is_reparse_point
        || probe.is_dir
        || probe.state != LocationState::Present
    {
        return None;
    }
    let meta = std::fs::metadata(path).ok()?;
    if meta.len() == 0 || meta.len() > MAX_MCP_CONFIG_BYTES {
        return None;
    }
    let bytes = std::fs::read(path).ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

fn load_json_mcp_file(
    path: &Path,
    host_client: &str,
    default_project: Option<&Path>,
    out: &mut Vec<McpServerConfigEntry>,
) {
    let Some(content) = read_small_safe_text_file(path) else {
        return;
    };
    out.extend(parse_mcp_json_str(&content, host_client, default_project));
}

fn load_codex_toml_mcp_file(path: &Path, out: &mut Vec<McpServerConfigEntry>) {
    let Some(content) = read_small_safe_text_file(path) else {
        return;
    };
    out.extend(parse_codex_toml_mcp_str(&content));
}

/// Pure parser for JSON MCP configs (`mcpServers`, `servers`, and `.claude.json` `projects.<dir>.mcpServers`).
/// Strictly ignores `env` / `headers` so secrets are never retained in memory.
pub fn parse_mcp_json_str(
    content: &str,
    host_client: &str,
    default_project: Option<&Path>,
) -> Vec<McpServerConfigEntry> {
    let Ok(root) = serde_json::from_str::<serde_json::Value>(content) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let default_proj_str = default_project.map(|p| p.to_string_lossy().into_owned());

    for key in ["mcpServers", "servers"] {
        if let Some(obj) = root.get(key).and_then(|v| v.as_object()) {
            extract_mcp_map_entries(obj, host_client, default_proj_str.as_deref(), &mut out);
        }
    }

    // `.claude.json` stores per-project `mcpServers` under `projects["C:\\..."].mcpServers`
    // Bound total projects & parsed servers to prevent memory amplification (ZMB-P0-8).
    const MAX_MCP_PROJECTS: usize = 256;
    if let Some(projects) = root.get("projects").and_then(|v| v.as_object()) {
        for (proj_path, proj_val) in projects.iter().take(MAX_MCP_PROJECTS) {
            if out.len() >= 512 {
                break;
            }
            if proj_path.len() > 2048 {
                continue;
            }
            if let Some(obj) = proj_val.get("mcpServers").and_then(|v| v.as_object()) {
                extract_mcp_map_entries(obj, host_client, Some(proj_path.as_str()), &mut out);
            }
        }
    }

    out
}

fn extract_mcp_map_entries(
    obj: &serde_json::Map<String, serde_json::Value>,
    host_client: &str,
    project_path: Option<&str>,
    out: &mut Vec<McpServerConfigEntry>,
) {
    const MAX_SERVERS_TOTAL: usize = 512;
    const MAX_ARGS_PER_SERVER: usize = 64;
    const MAX_STR_LEN: usize = 2048;

    for (server_name, cfg) in obj {
        if out.len() >= MAX_SERVERS_TOTAL {
            break;
        }
        if server_name.len() > 256 {
            continue;
        }
        let Some(cfg_obj) = cfg.as_object() else {
            continue;
        };
        let command = cfg_obj
            .get("command")
            .and_then(|v| v.as_str())
            .map(|s| redact_cmdline_secrets(s.trim()))
            .filter(|s| s.len() <= MAX_STR_LEN)
            .unwrap_or_default();
        let raw_args: Vec<String> = cfg_obj
            .get("args")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .take(MAX_ARGS_PER_SERVER)
                    .filter_map(|v| v.as_str())
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty() && s.len() <= MAX_STR_LEN)
                    .collect()
            })
            .unwrap_or_default();
        // Stateful cross-element redaction so `["--token", "SECRET"]` never leaks into args/match_tokens (ZMB-P1-12)!
        let args = redact_cmdline_args(&raw_args);

        if command.is_empty() && args.is_empty() {
            continue;
        }
        let match_tokens = build_mcp_match_tokens(&command, &args);
        if match_tokens.is_empty() {
            continue;
        }
        out.push(McpServerConfigEntry {
            host_client: host_client.to_string(),
            server_name: server_name.clone(),
            command,
            args,
            match_tokens,
            project_path: project_path
                .filter(|p| p.len() <= MAX_STR_LEN)
                .map(ToOwned::to_owned),
        });
    }
}

/// Pure lightweight TOML extractor for Codex `~/.codex/config.toml` `[mcp_servers.<name>]` sections.
/// Extracts ONLY `command` and `args` (strictly skips `[mcp_servers.<name>.env]` and any secrets).
pub fn parse_codex_toml_mcp_str(content: &str) -> Vec<McpServerConfigEntry> {
    let mut out = Vec::new();
    let mut current_server: Option<String> = None;
    let mut current_cmd = String::new();
    let mut current_args: Vec<String> = Vec::new();
    let mut in_multiline_args = false;
    let mut multiline_buf = String::new();

    let flush = |srv: &mut Option<String>,
                 cmd: &mut String,
                 args: &mut Vec<String>,
                 out: &mut Vec<McpServerConfigEntry>| {
        if let Some(name) = srv.take()
            && (!cmd.is_empty() || !args.is_empty())
        {
            let match_tokens = build_mcp_match_tokens(cmd, args);
            if !match_tokens.is_empty() {
                out.push(McpServerConfigEntry {
                    host_client: "codex".to_string(),
                    server_name: name,
                    command: std::mem::take(cmd),
                    args: std::mem::take(args),
                    match_tokens,
                    project_path: None,
                });
            }
        }
        cmd.clear();
        args.clear();
    };

    for raw_line in content.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }

        if in_multiline_args {
            multiline_buf.push(' ');
            multiline_buf.push_str(line);
            if line.contains(']') {
                in_multiline_args = false;
                current_args = parse_toml_string_array(&multiline_buf);
                multiline_buf.clear();
            }
            continue;
        }

        if line.starts_with('[') && line.ends_with(']') && !line.starts_with("[[") {
            flush(&mut current_server, &mut current_cmd, &mut current_args, &mut out);
            let hdr = line[1..line.len() - 1].trim();
            if let Some(rest) = hdr.strip_prefix("mcp_servers.") {
                // Ignore nested `.env` tables (`[mcp_servers.foo.env]`)!
                let cleaned = rest.trim();
                let is_subtable = if cleaned.starts_with('"') || cleaned.starts_with('\'') {
                    let q = cleaned.chars().next().unwrap();
                    cleaned[1..].find(q).is_some_and(|end| end + 2 < cleaned.len())
                } else {
                    cleaned.contains('.')
                };
                if !is_subtable {
                    let name = cleaned.trim_matches(|c| c == '"' || c == '\'').trim();
                    if !name.is_empty() {
                        current_server = Some(name.to_string());
                    }
                }
            }
            continue;
        }

        if current_server.is_none() {
            continue;
        }

        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim();
            let val = v.trim();
            if key == "command" {
                current_cmd = parse_toml_string_scalar(val);
            } else if key == "args" {
                if val.starts_with('[') && !val.contains(']') {
                    in_multiline_args = true;
                    multiline_buf.clear();
                    multiline_buf.push_str(val);
                } else {
                    current_args = parse_toml_string_array(val);
                }
            }
        }
    }

    flush(&mut current_server, &mut current_cmd, &mut current_args, &mut out);
    out
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_double => escaped = true,
            '"' if !in_single => in_double = !in_double,
            '\'' if !in_double => in_single = !in_single,
            '#' if !in_double && !in_single => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn parse_toml_string_scalar(val: &str) -> String {
    let t = val.trim();
    if t.len() >= 2 && t.starts_with('"') && t.ends_with('"') {
        t[1..t.len() - 1].replace("\\\\", "\\").replace("\\\"", "\"")
    } else if t.len() >= 2 && t.starts_with('\'') && t.ends_with('\'') {
        t[1..t.len() - 1].to_string()
    } else {
        t.to_string()
    }
}

fn parse_toml_string_array(val: &str) -> Vec<String> {
    let mut raw_items = Vec::new();
    let inner = val
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']');
    let mut chars = inner.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '"' || ch == '\'' {
            let quote = ch;
            let mut s = String::new();
            let mut esc = false;
            for c in chars.by_ref() {
                if esc {
                    s.push(c);
                    esc = false;
                } else if c == '\\' && quote == '"' {
                    esc = true;
                } else if c == quote {
                    break;
                } else {
                    s.push(c);
                }
            }
            let t = s.trim().to_string();
            if !t.is_empty() {
                raw_items.push(t);
            }
        }
    }
    redact_cmdline_args(&raw_items)
}

fn is_generic_runner_token(tok_lower: &str) -> bool {
    matches!(
        tok_lower,
        "cmd"
            | "cmd.exe"
            | "/c"
            | "/k"
            | "powershell"
            | "powershell.exe"
            | "pwsh"
            | "pwsh.exe"
            | "node"
            | "node.exe"
            | "npx"
            | "npx.cmd"
            | "npx.exe"
            | "npm"
            | "npm.cmd"
            | "pnpm"
            | "pnpm.cmd"
            | "dlx"
            | "bun"
            | "bun.exe"
            | "bunx"
            | "deno"
            | "deno.exe"
            | "python"
            | "python.exe"
            | "python3"
            | "pythonw.exe"
            | "uv"
            | "uv.exe"
            | "uvx"
            | "uvx.exe"
            | "tool"
            | "run"
            | "exec"
            | "tsx"
            | "java"
            | "java.exe"
            | "docker"
            | "docker.exe"
            | "-y"
            | "--yes"
            | "-q"
            | "-m"
            | "-c"
            | "-e"
            | "--stdio"
            | "stdio"
            | "start"
            | "serve"
            | "server"
            | "index.js"
            | "main.py"
            | "***redacted***"
    )
}

fn is_weak_non_distinctive_arg(lower: &str) -> bool {
    if lower.bytes().all(|b| b.is_ascii_digit() || b == b'.' || b == b':') {
        return true;
    }
    matches!(
        lower,
        "localhost"
            | "127.0.0.1"
            | "0.0.0.0"
            | "true"
            | "false"
            | "debug"
            | "info"
            | "warn"
            | "error"
            | "json"
            | "http"
            | "https"
            | "sse"
            | "dev"
            | "prod"
            | "test"
            | "build"
            | "watch"
            | "dist"
            | "src"
            | "app"
            | "api"
            | "web"
            | "docs"
            | "mcp"
            | "agent"
            | "client"
    )
}

fn build_mcp_match_tokens(command: &str, args: &[String]) -> Vec<String> {
    let mut tokens = Vec::new();
    let cmd_norm = command.trim().replace('/', "\\").to_ascii_lowercase();
    let cmd_base = cmd_norm.rsplit('\\').next().unwrap_or(&cmd_norm);
    if !cmd_base.is_empty()
        && !is_generic_runner_token(cmd_base)
        && !is_weak_non_distinctive_arg(cmd_base)
        && cmd_base.len() >= 4
    {
        tokens.push(cmd_base.to_string());
    }

    let mut skip_flag_value = false;
    for arg in args {
        let a = arg.trim().trim_matches(|c| c == '"' || c == '\'');
        if a.is_empty() || a.contains("***REDACTED***") {
            skip_flag_value = false;
            continue;
        }
        if a.starts_with('-') {
            let lower_flag = a.to_ascii_lowercase();
            skip_flag_value = !lower_flag.contains('=')
                && matches!(
                    lower_flag.as_str(),
                    "-p" | "--port"
                        | "-h"
                        | "--host"
                        | "--bind"
                        | "--log-level"
                        | "--transport"
                        | "--timeout"
                        | "--env"
                        | "-e"
                        | "--cwd"
                        | "--dir"
                        | "--mode"
                );
            continue;
        }
        if skip_flag_value {
            skip_flag_value = false;
            continue;
        }
        let lower = a.replace('/', "\\").to_ascii_lowercase();
        if is_generic_runner_token(&lower) || is_weak_non_distinctive_arg(&lower) || lower.len() < 4 {
            continue;
        }
        let stripped = strip_npm_version_suffix(&lower);
        let distinctive = stripped.starts_with('@')
            || stripped.contains('\\')
            || stripped.contains('/')
            || stripped.ends_with(".js")
            || stripped.ends_with(".mjs")
            || stripped.ends_with(".cjs")
            || stripped.ends_with(".ts")
            || stripped.ends_with(".py")
            || stripped.ends_with(".exe")
            || ((stripped.contains('-') || stripped.contains('_')) && stripped.len() >= 5);
        if distinctive
            && stripped.len() >= 4
            && !is_generic_runner_token(stripped)
            && !is_weak_non_distinctive_arg(stripped)
        {
            tokens.push(stripped.to_string());
            let fwd = stripped.replace('\\', "/");
            if fwd != stripped {
                tokens.push(fwd);
            }
        }
    }

    tokens.sort();
    tokens.dedup();
    tokens
}

fn strip_npm_version_suffix(pkg: &str) -> &str {
    // Handle `@scope/pkg@1.2.3` (keep `@scope/pkg`) and `pkg@latest` (keep `pkg`).
    let search_from = usize::from(pkg.starts_with('@'));
    if let Some(rel_at) = pkg[search_from..].find('@') {
        &pkg[..search_from + rel_at]
    } else {
        pkg
    }
}

#[derive(Debug, Clone, Default)]
struct AttributionMatch {
    host_client: Option<String>,
    mcp_server_name: Option<String>,
    matched_project_path: Option<String>,
    matched_registry: bool,
}

fn match_known_project_in_cmdline(
    cmdline_lower: &str,
    known_project_paths: &[PathBuf],
) -> Option<String> {
    if cmdline_lower.is_empty() || known_project_paths.is_empty() {
        return None;
    }
    let cmd_bs = cmdline_lower.replace('/', "\\");
    let mut best: Option<(usize, String)> = None;
    for proj in known_project_paths {
        let display = proj.to_string_lossy().into_owned();
        let norm = display
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_ascii_lowercase();
        if norm.len() < 4 {
            continue;
        }
        if contains_path_with_boundary(&cmd_bs, &norm) {
            let score = norm.len();
            if best.as_ref().is_none_or(|(b, _)| score > *b) {
                best = Some((score, display));
            }
        }
    }
    best.map(|(_, p)| p)
}

fn contains_path_with_boundary(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return false;
    }
    let mut search = haystack;
    while let Some(pos) = search.find(needle) {
        let left_ok = pos == 0 || !search.as_bytes()[pos - 1].is_ascii_alphanumeric();
        let after_idx = pos + needle.len();
        let after_ok = if after_idx >= search.len() {
            true
        } else {
            matches!(
                search.as_bytes()[after_idx],
                b'\\' | b'/' | b' ' | b'\t' | b'"' | b'\'' | b';' | b',' | b')'
            )
        };
        if left_ok && after_ok {
            return true;
        }
        let step = search[pos..]
            .chars()
            .next()
            .map(char::len_utf8)
            .unwrap_or(1);
        search = &search[pos + step..];
    }
    false
}

/// Check word-bounded `mcp` occurrence (matches `mcp-server`, `@foo/mcp`, `python -m mcp`,
/// `--mcp`, `mcp.js`, while refusing substrings like `icmp`, `strcmp`, `temp`).
fn contains_word_bounded_mcp(s_lower: &str) -> bool {
    let bytes = s_lower.as_bytes();
    let mut i = 0usize;
    while i + 3 <= bytes.len() {
        if &bytes[i..i + 3] == b"mcp" {
            let left_ok = i == 0
                || !bytes[i - 1].is_ascii_alphanumeric();
            let right_ok = i + 3 == bytes.len()
                || !bytes[i + 3].is_ascii_alphanumeric();
            if left_ok && right_ok {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn contains_word_bounded_token(s_lower: &str, token: &str) -> bool {
    let needle = token.as_bytes();
    let hay = s_lower.as_bytes();
    if needle.is_empty() || needle.len() > hay.len() {
        return false;
    }
    let mut i = 0usize;
    while i + needle.len() <= hay.len() {
        if &hay[i..i + needle.len()] == needle {
            let left_ok = i == 0 || !hay[i - 1].is_ascii_alphanumeric();
            let right_ok =
                i + needle.len() == hay.len() || !hay[i + needle.len()].is_ascii_alphanumeric();
            if left_ok && right_ok {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn classify_fingerprint(
    exe_lower: &str,
    exe_path_lower: &str,
    cmdline_lower: &str,
    mcp_configs: &[McpServerConfigEntry],
    known_project_paths: &[PathBuf],
) -> (FingerprintTier, AttributionMatch) {
    let mut attr = AttributionMatch {
        matched_project_path: match_known_project_in_cmdline(cmdline_lower, known_project_paths),
        ..Default::default()
    };

    // 1. Check local MCP config registry first (highest fidelity attribution!)
    let cmd_bs = cmdline_lower.replace('/', "\\");
    let cmd_fs = cmdline_lower.replace('\\', "/");
    let mut best_cfg: Option<(usize, &McpServerConfigEntry)> = None;
    for cfg in mcp_configs {
        for tok in &cfg.match_tokens {
            let matched = exe_lower == tok.as_str()
                || (!cmdline_lower.is_empty()
                    && (cmd_bs.contains(tok.as_str()) || cmd_fs.contains(tok.as_str())));
            if matched {
                let score = tok.len() + usize::from(cfg.project_path.is_some()) * 8;
                if best_cfg.as_ref().is_none_or(|(s, _)| score > *s) {
                    best_cfg = Some((score, cfg));
                }
            }
        }
    }
    if let Some((_, cfg)) = best_cfg {
        attr.host_client = Some(cfg.host_client.clone());
        attr.mcp_server_name = Some(cfg.server_name.clone());
        attr.matched_registry = true;
        if attr.matched_project_path.is_none() {
            attr.matched_project_path = cfg.project_path.clone();
        }
        return (FingerprintTier::TierA, attr);
    }

    // 2. Explicit Tier-A headless MCP / Agent executables
    let is_claude_desktop = exe_lower == "claude.exe"
        && (exe_path_lower.is_empty()
            || exe_path_lower.contains(r"\anthropicclaude\")
            || exe_path_lower.contains(r"\claude\app-")
            || exe_path_lower.contains(r"\programs\claude\")
            || exe_path_lower.contains(r"\windowsapps\claude"));

    if matches!(
        exe_lower,
        "language_server_windows_x64.exe"
            | "language_server_windows_x86.exe"
            | "chrome-headless-shell.exe"
            | "codex.exe"
            | "opencode.exe"
            | "mcp-server.exe"
    ) || (exe_lower == "claude.exe" && !is_claude_desktop)
        || exe_lower.contains("mcp-server")
        || exe_lower.contains("mcp_server")
        || exe_lower.ends_with("-mcp.exe")
        || exe_lower.ends_with("_mcp.exe")
    {
        if exe_lower.starts_with("language_server_windows") {
            if exe_path_lower.contains("antigravity") || cmdline_lower.contains("antigravity") {
                attr.host_client = Some("antigravity".to_string());
            } else if exe_path_lower.contains("windsurf") || exe_path_lower.contains("codeium") {
                attr.host_client = Some("windsurf".to_string());
            }
        } else if exe_lower == "claude.exe" {
            attr.host_client = Some("claude_code".to_string());
        } else if exe_lower == "codex.exe" {
            attr.host_client = Some("codex".to_string());
        }
        return (FingerprintTier::TierA, attr);
    }

    // 3. Headless automation browser (Playwright / Puppeteer / MCP / Agent remote debugging)
    if is_headless_automation_browser(exe_lower, Some(cmdline_lower)) {
        return (FingerprintTier::TierA, attr);
    }

    // 4. Explicit Tier-A MCP / Agent command-line fingerprints
    const TIER_A_MARKERS: &[&str] = &[
        "@modelcontextprotocol/",
        "modelcontextprotocol",
        "mcp-server",
        "mcp_server",
        "fastmcp",
        "mcp-remote",
        "mcp-proxy",
        "@playwright/mcp",
        "playwright-mcp",
        "chrome-devtools-mcp",
        "context7-mcp",
        "sequential-thinking",
        "serena-mcp",
        "language_server_windows_x64",
        "language_server_windows_x86",
        "@anthropic-ai/claude-code",
        "claude-code",
        "@openai/codex",
        "codex-cli",
        "cursor-agent",
        "windsurf-agent",
        "@opencode/",
        "opencode-ai",
    ];
    if !cmd_fs.is_empty()
        && (TIER_A_MARKERS.iter().any(|m| cmd_fs.contains(m))
            || contains_word_bounded_mcp(&cmd_fs))
    {
        if attr.host_client.is_none() {
            if cmdline_lower.contains("claude") {
                attr.host_client = Some("claude_code".to_string());
            } else if cmdline_lower.contains("codex") {
                attr.host_client = Some("codex".to_string());
            } else if cmdline_lower.contains("cursor") {
                attr.host_client = Some("cursor".to_string());
            } else if cmdline_lower.contains("windsurf") {
                attr.host_client = Some("windsurf".to_string());
            } else if cmdline_lower.contains("antigravity") {
                attr.host_client = Some("antigravity".to_string());
            }
        }
        return (FingerprintTier::TierA, attr);
    }

    // 5. Tier-B: Ambiguous package wrappers (`npx`, `uvx`, `bunx`, `pnpm dlx`, `tsx`, headless browser)
    let is_wrapper_exe = matches!(
        exe_lower,
        "npx.exe" | "npx.cmd" | "uvx.exe" | "bunx.exe" | "tsx.exe"
    );
    let is_wrapper_cmd = !cmdline_lower.is_empty()
        && (contains_word_bounded_token(cmdline_lower, "npx")
            || contains_word_bounded_token(cmdline_lower, "uvx")
            || contains_word_bounded_token(cmdline_lower, "bunx")
            || cmdline_lower.contains("pnpm dlx")
            || cmdline_lower.contains("npm exec")
            || cmdline_lower.contains("uv tool run")
            || contains_word_bounded_token(cmdline_lower, "tsx"));

    if is_wrapper_exe || is_wrapper_cmd {
        return (FingerprintTier::TierB, attr);
    }

    // 6. Tier-C: Generic developer runtimes
    if matches!(
        exe_lower,
        "node.exe"
            | "python.exe"
            | "pythonw.exe"
            | "bun.exe"
            | "deno.exe"
            | "java.exe"
            | "ruby.exe"
    ) {
        return (FingerprintTier::TierC, attr);
    }

    (FingerprintTier::None, attr)
}

fn is_non_interactive_wrapper_shell(exe_lower: &str, cmdline_lower: Option<&str>) -> bool {
    if matches!(exe_lower, "npx.exe" | "uvx.exe") {
        return true;
    }
    let Some(cmd) = cmdline_lower else {
        return false;
    };
    let tokens: Vec<&str> = cmd
        .split_whitespace()
        .map(|t| t.trim_matches(|c| c == '"' || c == '\''))
        .collect();
    match exe_lower {
        "cmd.exe" => tokens.iter().any(|t| *t == "/c") && !tokens.iter().any(|t| *t == "/k"),
        "powershell.exe" | "pwsh.exe" => tokens
            .iter()
            .any(|t| matches!(*t, "-c" | "-command" | "-encodedcommand" | "-enc")),
        "bash.exe" | "sh.exe" => tokens.iter().any(|t| *t == "-c"),
        _ => false,
    }
}

#[derive(Debug, Clone)]
struct AnalyzedProc {
    idx: usize,
    pid: u32,
    exe_lower: String,
    immunity: Option<ImmunityReason>,
    parent_state: ParentLinkState,
    ancestor_chain: Vec<String>,
    has_live_host_ancestor: bool,
    chain_broken: bool,
    ide_host_key: Option<(u32, String)>,
    fingerprint_tier: FingerprintTier,
    attribution: AttributionMatch,
    uptime_seconds: u64,
    is_reload_duplicate: bool,
    cmdline_redacted: String,
}

/// Pure, deterministic five-dimensional classifier (zero Win32 calls — ideal for hermetic unit tests!).
#[allow(clippy::too_many_arguments)]
pub fn classify_process_snapshot(
    raw_procs: &[RawProcessInfo],
    now_ft: u64,
    self_pid: u32,
    visible_window_pids: &HashSet<u32>,
    tcp_map: &HashMap<u32, TcpProcessStats>,
    mcp_configs: &[McpServerConfigEntry],
    known_project_paths: &[PathBuf],
    scanned_at_s: i64,
    scan_duration_ms: u64,
) -> ZombieScanSnapshot {
    let total_processes_scanned = raw_procs.len();
    let by_pid: HashMap<u32, usize> = raw_procs
        .iter()
        .enumerate()
        .map(|(i, p)| (p.pid, i))
        .collect();
    let parent_map: HashMap<u32, (u32, u64)> = raw_procs
        .iter()
        .map(|p| (p.pid, (p.ppid, p.creation_ft)))
        .collect();
    let self_ancestors = collect_self_ancestor_pids(&parent_map, self_pid);

    // Build verified true-children adjacency list (anti-PID-reuse downward).
    let mut true_children: HashMap<u32, Vec<u32>> = HashMap::new();
    for p in raw_procs {
        if let Some(&p_idx) = by_pid.get(&p.ppid) {
            let parent = &raw_procs[p_idx];
            if is_true_live_parent(p.pid, p.creation_ft, parent.pid, parent.creation_ft) {
                true_children.entry(parent.pid).or_default().push(p.pid);
            }
        }
    }

    // Pass 1: Analyze each process individually.
    let mut analyzed: HashMap<u32, AnalyzedProc> = HashMap::with_capacity(raw_procs.len());
    let mut immune_processes_skipped = 0usize;

    for (idx, p) in raw_procs.iter().enumerate() {
        let exe_lower = p.exe_name.to_ascii_lowercase();
        let path_lower = p.exe_path.to_ascii_lowercase();
        let cmd_lower = p.cmdline.as_deref().map(str::to_ascii_lowercase);
        let cmdline_redacted = p
            .cmdline
            .as_deref()
            .map(redact_cmdline_secrets)
            .unwrap_or_default();

        let immunity = if p.pid == self_pid {
            Some(ImmunityReason::SelfProcess)
        } else if self_ancestors.contains(&p.pid) {
            Some(ImmunityReason::SelfAncestorChain)
        } else {
            is_hardcoded_immune_process_with_self(
                p.pid,
                self_pid,
                &exe_lower,
                &path_lower,
                cmd_lower.as_deref(),
            )
        };
        if immunity.is_some() {
            immune_processes_skipped += 1;
        }

        let parent_state = compute_parent_state(p, &by_pid, raw_procs);
        let (ancestor_chain, has_live_host_ancestor, chain_broken, ide_host_key) =
            trace_ancestor_chain(p, &by_pid, raw_procs);

        let (fingerprint_tier, attribution) = classify_fingerprint(
            &exe_lower,
            &path_lower,
            cmd_lower.as_deref().unwrap_or(""),
            mcp_configs,
            known_project_paths,
        );

        let uptime_seconds = if p.creation_ft > 0 && now_ft > p.creation_ft {
            (now_ft - p.creation_ft) / FILETIME_TICKS_PER_SEC
        } else {
            0
        };

        analyzed.insert(
            p.pid,
            AnalyzedProc {
                idx,
                pid: p.pid,
                exe_lower,
                immunity,
                parent_state,
                ancestor_chain,
                has_live_host_ancestor,
                chain_broken,
                ide_host_key,
                fingerprint_tier,
                attribution,
                uptime_seconds,
                is_reload_duplicate: false,
                cmdline_redacted,
            },
        );
    }

    // Pass 2: Detect Reload Window stale duplicates among live-IDE-attached Tier-A MCP instances.
    detect_reload_window_duplicates(
        raw_procs,
        &by_pid,
        visible_window_pids,
        tcp_map,
        &mut analyzed,
    );

    // Pass 3: Identify candidate PIDs and consolidate broken subtrees under their highest orphan root.
    let mut candidate_pids: HashSet<u32> = HashSet::new();
    for a in analyzed.values() {
        if a.immunity.is_some() {
            continue;
        }
        let is_candidate = match a.fingerprint_tier {
            FingerprintTier::TierA => true,
            FingerprintTier::TierB => a.chain_broken && !a.has_live_host_ancestor,
            FingerprintTier::TierC => a.chain_broken && !a.has_live_host_ancestor,
            FingerprintTier::None => false,
        };
        if is_candidate {
            candidate_pids.insert(a.pid);
        }
    }

    // For each candidate, find its effective root PID (ZMB-P0-6 hardened):
    let mut root_pids: HashSet<u32> = HashSet::new();
    for &cpid in &candidate_pids {
        let mut best_root = cpid;
        let mut cur = cpid;
        let mut visited = HashSet::new();
        visited.insert(cur);
        while visited.len() <= raw_procs.len() {
            let cur_raw = &raw_procs[by_pid[&cur]];
            let Some(&parent_idx) = by_pid.get(&cur_raw.ppid) else {
                break;
            };
            let parent_raw = &raw_procs[parent_idx];
            if !is_true_live_parent(
                cur_raw.pid,
                cur_raw.creation_ft,
                parent_raw.pid,
                parent_raw.creation_ft,
            ) {
                break;
            }
            if !visited.insert(parent_raw.pid) {
                break;
            }
            let parent_a = &analyzed[&parent_raw.pid];
            if parent_a.immunity.is_some() {
                break;
            }
            let all_children_are_candidates = true_children
                .get(&parent_raw.pid)
                .is_some_and(|children| {
                    children.iter().all(|&kid| {
                        let ka = &analyzed[&kid];
                        matches!(ka.exe_lower.as_str(), "conhost.exe" | "openconsole.exe")
                            || candidate_pids.contains(&kid)
                    })
                });
            let parent_cmd_lower = parent_raw.cmdline.as_deref().map(str::to_ascii_lowercase);
            let is_dedicated_wrapper = parent_a.chain_broken
                && !parent_a.has_live_host_ancestor
                && all_children_are_candidates
                && is_non_interactive_wrapper_shell(&parent_a.exe_lower, parent_cmd_lower.as_deref())
                && analyzed[&cpid].fingerprint_tier == FingerprintTier::TierA;

            let should_promote_root =
                (candidate_pids.contains(&parent_raw.pid) && all_children_are_candidates)
                    || is_dedicated_wrapper;
            if !should_promote_root {
                break;
            }
            best_root = parent_raw.pid;
            cur = parent_raw.pid;
        }
        root_pids.insert(best_root);
    }

    // Build final ZombieProcessItem per consolidated root.
    let mut items = Vec::new();
    for root_pid in root_pids {
        let root_a = &analyzed[&root_pid];
        let root_raw = &raw_procs[root_a.idx];

        // Collect all verified live descendants of `root_pid`
        let raw_desc_pids = collect_subtree_descendants(root_pid, &true_children);

        // Aggregate signals across the entire subtree (vetoes propagate UPWARD!).
        let mut best_fp = root_a.fingerprint_tier;
        let mut best_attr = root_a.attribution.clone();
        let mut any_reload_dup = root_a.is_reload_duplicate;
        let mut tree_has_immune = root_a.immunity.is_some();
        let mut has_visible_window = visible_window_pids.contains(&root_pid);
        let mut established_tcp_count = tcp_map
            .get(&root_pid)
            .map(|t| t.established_count)
            .unwrap_or(0);
        let mut listening_ports: Vec<u16> = tcp_map
            .get(&root_pid)
            .map(|t| t.listening_ports.clone())
            .unwrap_or_default();
        let mut tree_rss_bytes = root_raw.rss_bytes;
        let mut tree_active_io = root_raw.dual_sampled
            && (root_raw.delta_io_ops > 0
                || root_raw.delta_io_bytes > 0
                || root_raw.delta_cpu_pct >= IDLE_MAX_CPU_PCT);
        let mut tree_delta_io_ops = root_raw.delta_io_ops;
        let mut tree_delta_io_bytes = root_raw.delta_io_bytes;
        let mut tree_delta_cpu_pct = root_raw.delta_cpu_pct;
        let mut desc_pids = Vec::new();
        let mut desc_names = Vec::new();
        let mut effective_cmdline_redacted = root_a.cmdline_redacted.clone();
        let mut telemetry_complete = root_raw.io_counters_available && root_raw.dual_sampled;
        let mut min_tree_uptime_seconds = root_a.uptime_seconds;

        for &dpid in &raw_desc_pids {
            let da = &analyzed[&dpid];
            let draw = &raw_procs[da.idx];
            let is_conhost = matches!(da.exe_lower.as_str(), "conhost.exe" | "openconsole.exe");

            // Always honor visible console windows owned by `conhost.exe` / `openconsole.exe`!
            if visible_window_pids.contains(&dpid) {
                has_visible_window = true;
            }
            if is_conhost {
                continue;
            }

            desc_pids.push(dpid);
            desc_names.push(draw.exe_name.clone());
            tree_rss_bytes = tree_rss_bytes.saturating_add(draw.rss_bytes);
            if da.uptime_seconds < min_tree_uptime_seconds {
                min_tree_uptime_seconds = da.uptime_seconds;
            }

            if da.immunity.is_some() {
                tree_has_immune = true;
            }
            if let Some(t) = tcp_map.get(&dpid) {
                established_tcp_count = established_tcp_count.saturating_add(t.established_count);
                listening_ports.extend_from_slice(&t.listening_ports);
            }
            if draw.dual_sampled && draw.io_counters_available {
                tree_delta_io_ops = tree_delta_io_ops.saturating_add(draw.delta_io_ops);
                tree_delta_io_bytes = tree_delta_io_bytes.saturating_add(draw.delta_io_bytes);
                if draw.delta_cpu_pct > tree_delta_cpu_pct {
                    tree_delta_cpu_pct = draw.delta_cpu_pct;
                }
                if draw.delta_io_ops > 0
                    || draw.delta_io_bytes > 0
                    || draw.delta_cpu_pct >= IDLE_MAX_CPU_PCT
                {
                    tree_active_io = true;
                }
            } else {
                telemetry_complete = false;
            }
            if da.fingerprint_tier > best_fp {
                best_fp = da.fingerprint_tier;
                if effective_cmdline_redacted.is_empty() && !da.cmdline_redacted.is_empty() {
                    effective_cmdline_redacted = da.cmdline_redacted.clone();
                }
            }
            if !best_attr.matched_registry && da.attribution.matched_registry {
                best_attr = da.attribution.clone();
            } else {
                if best_attr.host_client.is_none() {
                    best_attr.host_client = da.attribution.host_client.clone();
                }
                if best_attr.mcp_server_name.is_none() {
                    best_attr.mcp_server_name = da.attribution.mcp_server_name.clone();
                }
                if best_attr.matched_project_path.is_none() {
                    best_attr.matched_project_path = da.attribution.matched_project_path.clone();
                }
            }
            if da.is_reload_duplicate {
                any_reload_dup = true;
            }
        }

        if tree_has_immune {
            continue;
        }

        listening_ports.sort_unstable();
        listening_ports.dedup();
        let has_established_tcp = established_tcp_count > 0;

        let is_serve_daemon_mode = effective_cmdline_redacted
            .split_whitespace()
            .any(|t| {
                let low = t.trim_matches(|c| c == '"' || c == '\'').to_ascii_lowercase();
                matches!(low.as_str(), "serve" | "server" | "--serve" | "daemon")
            });

        let (tier, reason_code, reason_en, reason_zh, evidence_tags) = evaluate_tier_and_reasons(
            root_a,
            min_tree_uptime_seconds,
            best_fp,
            &best_attr,
            any_reload_dup,
            has_visible_window,
            has_established_tcp,
            established_tcp_count,
            &listening_ports,
            is_serve_daemon_mode,
            telemetry_complete,
            tree_active_io,
            tree_delta_io_ops,
            tree_delta_cpu_pct,
        );

        if tier == ZombieTier::Immune {
            continue;
        }

        let default_selected = tier == ZombieTier::ConfirmedZombie;
        let killable = matches!(tier, ZombieTier::ConfirmedZombie | ZombieTier::NeedsReview);

        items.push(ZombieProcessItem {
            pid: root_raw.pid,
            ppid: root_raw.ppid,
            creation_ft: root_raw.creation_ft,
            exe_name: root_raw.exe_name.clone(),
            exe_path: root_raw.exe_path.clone(),
            cmdline_redacted: effective_cmdline_redacted,
            tier,
            fingerprint_tier: best_fp,
            parent_state: root_a.parent_state,
            ancestor_chain: root_a.ancestor_chain.clone(),
            has_live_host_ancestor: root_a.has_live_host_ancestor,
            is_reload_duplicate: any_reload_dup,
            host_client: best_attr.host_client,
            mcp_server_name: best_attr.mcp_server_name,
            matched_project_path: best_attr.matched_project_path,
            rss_bytes: root_raw.rss_bytes,
            private_bytes: root_raw.private_bytes,
            tree_rss_bytes,
            handle_count: root_raw.handle_count,
            uptime_seconds: root_a.uptime_seconds,
            dual_sampled: telemetry_complete,
            delta_io_ops: tree_delta_io_ops,
            delta_io_bytes: tree_delta_io_bytes,
            delta_cpu_pct: tree_delta_cpu_pct,
            has_visible_window,
            has_established_tcp,
            established_tcp_count,
            listening_ports,
            descendant_pids: desc_pids,
            descendant_names: desc_names,
            default_selected,
            killable,
            evidence_tags,
            reason_code,
            reason_en,
            reason_zh,
        });
    }

    items.sort_by(|a, b| {
        a.tier
            .sort_rank()
            .cmp(&b.tier.sort_rank())
            .then_with(|| b.tree_rss_bytes.cmp(&a.tree_rss_bytes))
            .then_with(|| a.pid.cmp(&b.pid))
    });

    let mut confirmed_count = 0usize;
    let mut review_count = 0usize;
    let mut observe_count = 0usize;
    let mut confirmed_reclaimable_rss_bytes = 0u64;
    let mut review_reclaimable_rss_bytes = 0u64;
    let mut reclaimable_ports = Vec::new();

    for it in &items {
        match it.tier {
            ZombieTier::ConfirmedZombie => {
                confirmed_count += 1;
                confirmed_reclaimable_rss_bytes =
                    confirmed_reclaimable_rss_bytes.saturating_add(it.tree_rss_bytes);
                reclaimable_ports.extend_from_slice(&it.listening_ports);
            }
            ZombieTier::NeedsReview => {
                review_count += 1;
                review_reclaimable_rss_bytes =
                    review_reclaimable_rss_bytes.saturating_add(it.tree_rss_bytes);
            }
            ZombieTier::ObserveOnly => {
                observe_count += 1;
            }
            ZombieTier::Immune => {}
        }
    }
    reclaimable_ports.sort_unstable();
    reclaimable_ports.dedup();

    ZombieScanSnapshot {
        scanned_at_s,
        scan_duration_ms,
        total_processes_scanned,
        immune_processes_skipped,
        mcp_configs_loaded: mcp_configs.len(),
        confirmed_count,
        review_count,
        observe_count,
        confirmed_reclaimable_rss_bytes,
        review_reclaimable_rss_bytes,
        reclaimable_ports,
        items,
    }
}

fn compute_parent_state(
    p: &RawProcessInfo,
    by_pid: &HashMap<u32, usize>,
    raw_procs: &[RawProcessInfo],
) -> ParentLinkState {
    if p.ppid == 0 || p.ppid == p.pid {
        return ParentLinkState::ParentMissing;
    }
    let Some(&parent_idx) = by_pid.get(&p.ppid) else {
        return ParentLinkState::ParentMissing;
    };
    let parent = &raw_procs[parent_idx];
    if parent.creation_ft == 0 {
        // Elevated/protected parent exists in toolhelp snapshot -> fail closed (NOT broken!).
        return ParentLinkState::ParentAccessDenied;
    }
    if p.creation_ft > 0 && parent.creation_ft > p.creation_ft {
        return ParentLinkState::ParentPidRecycled;
    }
    ParentLinkState::LiveParent
}

fn trace_ancestor_chain(
    proc: &RawProcessInfo,
    by_pid: &HashMap<u32, usize>,
    raw_procs: &[RawProcessInfo],
) -> (Vec<String>, bool, bool, Option<(u32, String)>) {
    let mut chain = Vec::new();
    let mut has_live_host = false;
    let mut ide_host_key: Option<(u32, String)> = None;
    let mut visited = HashSet::new();
    visited.insert(proc.pid);

    let mut cur = proc;
    let mut terminal_broken = false;

    for _ in 0..32 {
        let st = compute_parent_state(cur, by_pid, raw_procs);
        match st {
            ParentLinkState::ParentMissing => {
                if cur.ppid > 0 && cur.ppid != cur.pid {
                    chain.push(format!("pid={} (exited)", cur.ppid));
                }
                terminal_broken = true;
                break;
            }
            ParentLinkState::ParentPidRecycled => {
                let recycled_name = by_pid
                    .get(&cur.ppid)
                    .map(|&i| raw_procs[i].exe_name.as_str())
                    .unwrap_or("unknown");
                chain.push(format!(
                    "pid={} (recycled by {})",
                    cur.ppid, recycled_name
                ));
                terminal_broken = true;
                break;
            }
            ParentLinkState::ParentAccessDenied => {
                let pname = by_pid
                    .get(&cur.ppid)
                    .map(|&i| raw_procs[i].exe_name.clone())
                    .unwrap_or_else(|| format!("pid={}", cur.ppid));
                chain.push(format!("{} ({}, protected)", pname, cur.ppid));
                // Fail-closed: an alive elevated/protected parent means NOT broken!
                has_live_host = true;
                terminal_broken = false;
                break;
            }
            ParentLinkState::LiveParent => {
                let parent = &raw_procs[by_pid[&cur.ppid]];
                if !visited.insert(parent.pid) {
                    break;
                }
                let p_exe_lower = parent.exe_name.to_ascii_lowercase();
                let p_path_lower = parent.exe_path.to_ascii_lowercase();
                chain.push(format!("{} ({})", parent.exe_name, parent.pid));

                if ide_host_key.is_none() && is_ide_host_process(&p_exe_lower, &p_path_lower) {
                    ide_host_key = Some((parent.pid, p_exe_lower.clone()));
                }
                if is_active_host_or_shell_ancestor(&p_exe_lower, &p_path_lower) {
                    has_live_host = true;
                }
                cur = parent;
            }
        }
    }

    let chain_broken = terminal_broken && !has_live_host;
    (chain, has_live_host, chain_broken, ide_host_key)
}

fn detect_reload_window_duplicates(
    raw_procs: &[RawProcessInfo],
    by_pid: &HashMap<u32, usize>,
    visible_window_pids: &HashSet<u32>,
    tcp_map: &HashMap<u32, TcpProcessStats>,
    analyzed: &mut HashMap<u32, AnalyzedProc>,
) {
    // Group live-IDE-attached Tier-A processes by (ide_host_pid, server_signature)
    let mut groups: HashMap<(u32, String), Vec<(u32, u64)>> = HashMap::new();
    for a in analyzed.values() {
        if a.immunity.is_some()
            || a.fingerprint_tier != FingerprintTier::TierA
            || a.chain_broken
        {
            continue;
        }
        let Some((ide_pid, _)) = a.ide_host_key else {
            continue;
        };
        let sig = if let Some(ref srv) = a.attribution.mcp_server_name {
            format!("mcp:{}:{}", a.exe_lower, srv.to_ascii_lowercase())
        } else {
            let norm_cmd = normalize_cmdline_for_dup_key(&a.cmdline_redacted);
            if norm_cmd.is_empty() {
                continue;
            }
            format!("cmd:{}:{}", a.exe_lower, norm_cmd)
        };
        let ct = raw_procs[a.idx].creation_ft;
        if ct > 0 {
            groups.entry((ide_pid, sig)).or_default().push((a.pid, ct));
        }
    }

    for members in groups.values() {
        if members.len() < 2 {
            continue;
        }
        // Exclude parent-child pairs inside the same group (only compare independent siblings!)
        let member_set: HashSet<u32> = members.iter().map(|(pid, _)| *pid).collect();
        let top_members: Vec<(u32, u64)> = members
            .iter()
            .copied()
            .filter(|&(pid, _)| !has_ancestor_in_set(pid, &member_set, by_pid, raw_procs))
            .collect();
        if top_members.len() < 2 {
            continue;
        }

        let max_ct = top_members.iter().map(|(_, ct)| *ct).max().unwrap_or(0);
        let min_gap_ticks = RELOAD_DUPLICATE_MIN_GAP_SECS * FILETIME_TICKS_PER_SEC;

        for (pid, ct) in top_members {
            if max_ct.saturating_sub(ct) < min_gap_ticks {
                continue;
            }
            if visible_window_pids.contains(&pid) {
                continue;
            }
            if tcp_map.get(&pid).is_some_and(|t| t.established_count > 0) {
                continue;
            }
            let raw = &raw_procs[by_pid[&pid]];
            let is_idle = raw.dual_sampled
                && raw.io_counters_available
                && raw.delta_io_ops == 0
                && raw.delta_io_bytes == 0
                && raw.delta_cpu_pct < IDLE_MAX_CPU_PCT;
            if let Some(a) = analyzed.get_mut(&pid)
                && a.uptime_seconds >= L1_MIN_UPTIME_SECS
                && is_idle
            {
                a.is_reload_duplicate = true;
            }
        }
    }
}

fn has_ancestor_in_set(
    pid: u32,
    set: &HashSet<u32>,
    by_pid: &HashMap<u32, usize>,
    raw_procs: &[RawProcessInfo],
) -> bool {
    let mut cur = pid;
    let mut visited = HashSet::new();
    visited.insert(cur);
    for _ in 0..32 {
        let Some(&idx) = by_pid.get(&cur) else {
            break;
        };
        let p = &raw_procs[idx];
        let Some(&pidx) = by_pid.get(&p.ppid) else {
            break;
        };
        let parent = &raw_procs[pidx];
        if !is_true_live_parent(p.pid, p.creation_ft, parent.pid, parent.creation_ft) {
            break;
        }
        if set.contains(&parent.pid) {
            return true;
        }
        if !visited.insert(parent.pid) {
            break;
        }
        cur = parent.pid;
    }
    false
}

fn normalize_cmdline_for_dup_key(cmd: &str) -> String {
    cmd.split_whitespace()
        .filter(|tok| {
            let l = tok.to_ascii_lowercase();
            !l.starts_with("--port=")
                && !l.starts_with("--remote-debugging-port=")
                && !l.starts_with("--pid=")
                && !l.starts_with("--session")
        })
        .map(|t| t.to_ascii_lowercase())
        .collect::<Vec<_>>()
        .join(" ")
}

fn collect_subtree_descendants(
    root_pid: u32,
    true_children: &HashMap<u32, Vec<u32>>,
) -> Vec<u32> {
    let mut out = Vec::new();
    let mut visited = HashSet::new();
    visited.insert(root_pid);
    let mut queue = VecDeque::new();
    queue.push_back(root_pid);

    while let Some(cur) = queue.pop_front() {
        if let Some(children) = true_children.get(&cur) {
            for &ch in children {
                if visited.insert(ch) {
                    out.push(ch);
                    queue.push_back(ch);
                }
            }
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn evaluate_tier_and_reasons(
    root_a: &AnalyzedProc,
    effective_uptime_seconds: u64,
    best_fp: FingerprintTier,
    attr: &AttributionMatch,
    is_reload_dup: bool,
    has_visible_window: bool,
    has_established_tcp: bool,
    established_tcp_count: u32,
    listening_ports: &[u16],
    is_serve_daemon_mode: bool,
    telemetry_complete: bool,
    tree_active_io: bool,
    tree_delta_io_ops: u64,
    tree_delta_cpu_pct: f32,
) -> (ZombieTier, String, String, String, Vec<String>) {
    let mut tags = Vec::new();
    match root_a.parent_state {
        ParentLinkState::ParentMissing => tags.push("parent_missing".to_string()),
        ParentLinkState::ParentPidRecycled => tags.push("parent_pid_recycled".to_string()),
        ParentLinkState::LiveParent => tags.push("parent_live".to_string()),
        ParentLinkState::ParentAccessDenied => tags.push("parent_protected".to_string()),
    }
    match best_fp {
        FingerprintTier::TierA => tags.push("tier_a_mcp_agent".to_string()),
        FingerprintTier::TierB => tags.push("tier_b_wrapper".to_string()),
        FingerprintTier::TierC => tags.push("tier_c_generic_runtime".to_string()),
        FingerprintTier::None => {}
    }
    if attr.matched_registry
        && let Some(ref srv) = attr.mcp_server_name
    {
        tags.push(format!("mcp_config:{srv}"));
    }
    if !listening_ports.is_empty() {
        let ports_str = listening_ports
            .iter()
            .map(|p| format!(":{p}"))
            .collect::<Vec<_>>()
            .join(",");
        tags.push(format!("listening_ports:{ports_str}"));
    }

    // Hard Veto 1: Visible top-level window anywhere in subtree -> ObserveOnly
    if has_visible_window {
        tags.push("veto_visible_window".to_string());
        return (
            ZombieTier::ObserveOnly,
            "observe_visible_window".to_string(),
            "Observe only: process tree owns a visible desktop window (hard veto against termination)."
                .to_string(),
            "仅观察：该进程树拥有可见桌面窗口（触发可见窗口一票否决，禁止清理）。".to_string(),
            tags,
        );
    }

    // Hard Veto 2: Active ESTABLISHED TCP connection (IPv4/IPv6) -> ObserveOnly
    if has_established_tcp {
        tags.push(format!("veto_established_tcp:{established_tcp_count}"));
        return (
            ZombieTier::ObserveOnly,
            "observe_active_tcp".to_string(),
            format!(
                "Observe only: process tree holds {established_tcp_count} active ESTABLISHED TCP connection(s)."
            ),
            format!(
                "仅观察：该进程树存在 {established_tcp_count} 条活跃 ESTABLISHED TCP 连接（触发网络连接一票否决）。"
            ),
            tags,
        );
    }

    // Branch A: Broken true parent chain with NO active IDE/terminal/shell ancestor
    if root_a.chain_broken && !root_a.has_live_host_ancestor {
        tags.push("no_live_host_ancestor".to_string());

        if !telemetry_complete {
            tags.push("incomplete_io_telemetry".to_string());
            return (
                ZombieTier::ObserveOnly,
                "observe_incomplete_telemetry".to_string(),
                "Observe only: dual-sample I/O telemetry unavailable (fail-closed protection)."
                    .to_string(),
                "仅观察：未能完成双采样 I/O 活跃度采集（信息不全按零误杀原则降级为仅观察）。"
                    .to_string(),
                tags,
            );
        }

        if tree_active_io {
            tags.push(format!("active_io:ops={tree_delta_io_ops},cpu={tree_delta_cpu_pct:.1}%"));
            return (
                ZombieTier::ObserveOnly,
                "observe_active_io".to_string(),
                format!(
                    "Observe only: broken parent chain, but process is actively performing I/O/CPU (Δio_ops={tree_delta_io_ops}, CPU={tree_delta_cpu_pct:.1}%)."
                ),
                format!(
                    "仅观察：虽父链已断，但双采样检测到活跃 I/O 或 CPU（Δio_ops={tree_delta_io_ops}，CPU={tree_delta_cpu_pct:.1}%）。"
                ),
                tags,
            );
        }

        tags.push("zero_io_dual_sample".to_string());
        tags.push("no_visible_window".to_string());
        tags.push("no_established_tcp".to_string());

        match best_fp {
            FingerprintTier::TierA => {
                if effective_uptime_seconds >= L1_MIN_UPTIME_SECS {
                    tags.push(format!("uptime_s:{}", effective_uptime_seconds));
                    let parent_desc_en = if root_a.parent_state == ParentLinkState::ParentPidRecycled
                    {
                        "original parent exited (PID recycled)"
                    } else {
                        "parent process exited"
                    };
                    let parent_desc_zh = if root_a.parent_state == ParentLinkState::ParentPidRecycled
                    {
                        "原父进程已退出且 PID 已被复用"
                    } else {
                        "父进程已退出"
                    };
                    let mins = effective_uptime_seconds / 60;

                    if !listening_ports.is_empty() || is_serve_daemon_mode {
                        let port_note_en = if listening_ports.is_empty() {
                            String::new()
                        } else {
                            format!(
                                " Holding listening port(s) {}.",
                                listening_ports
                                    .iter()
                                    .map(|p| format!(":{p}"))
                                    .collect::<Vec<_>>()
                                    .join(", ")
                            )
                        };
                        let port_note_zh = if listening_ports.is_empty() {
                            String::new()
                        } else {
                            format!(
                                "占用监听端口 {}。",
                                listening_ports
                                    .iter()
                                    .map(|p| format!(":{p}"))
                                    .collect::<Vec<_>>()
                                    .join("、")
                            )
                        };
                        tags.push("listening_or_serve_demoted_l2".to_string());
                        return (
                            ZombieTier::NeedsReview,
                            "l2_listening_or_serve_mcp".to_string(),
                            format!(
                                "Needs review (listening/serve daemon): {parent_desc_en}, running {mins}m with 0 I/O.{port_note_en} Review manually before terminating."
                            ),
                            format!(
                                "建议复核（监听/常驻服务模式）：{parent_desc_zh}、已运行 {mins} 分钟且双采样 0 I/O。{port_note_zh}请人工确认非活跃服务后再清理（默认不勾选）。"
                            ),
                            tags,
                        );
                    }

                    return (
                        ZombieTier::ConfirmedZombie,
                        "l1_confirmed_zombie_mcp".to_string(),
                        format!(
                            "Confirmed zombie MCP/Agent: {parent_desc_en}, no live IDE/terminal ancestor, no visible window, no ESTABLISHED TCP, running {mins}m with 0 I/O."
                        ),
                        format!(
                            "确认僵尸 MCP/Agent：{parent_desc_zh}、祖先链无活跃 IDE/终端、无可见窗口、无活跃 TCP 连接、已运行 {mins} 分钟且双采样 0 I/O。"
                        ),
                        tags,
                    );
                } else {
                    tags.push(format!("warmup_grace_s:{}", effective_uptime_seconds));
                    return (
                        ZombieTier::ObserveOnly,
                        "observe_warmup_grace".to_string(),
                        format!(
                            "Observe only: orphaned MCP/Agent (or descendant) is within 5-minute cold-start grace period (uptime {}s).",
                            effective_uptime_seconds
                        ),
                        format!(
                            "仅观察：孤立 MCP/Agent（或子进程）运行未满 5 分钟冷启动宽限期（当前 {} 秒），暂不纳入清理。",
                            effective_uptime_seconds
                        ),
                        tags,
                    );
                }
            }
            FingerprintTier::TierB => {
                if root_a.uptime_seconds >= L1_MIN_UPTIME_SECS {
                    let mins = root_a.uptime_seconds / 60;
                    return (
                        ZombieTier::NeedsReview,
                        "l2_broken_ambiguous_wrapper".to_string(),
                        format!(
                            "Needs review: broken-chain package wrapper (npx/uvx/tsx) without explicit MCP signature, idle {mins}m with 0 I/O."
                        ),
                        format!(
                            "建议复核：父链已断的通用包装器进程（npx/uvx/tsx），未命中显式 MCP 标识，已运行 {mins} 分钟且双采样 0 I/O（默认不勾选）。"
                        ),
                        tags,
                    );
                } else {
                    return (
                        ZombieTier::ObserveOnly,
                        "observe_warmup_grace".to_string(),
                        format!(
                            "Observe only: broken-chain wrapper is within 5-minute grace period ({}s).",
                            root_a.uptime_seconds
                        ),
                        format!(
                            "仅观察：父链已断的包装器进程尚在 5 分钟冷启动宽限期内（{} 秒）。",
                            root_a.uptime_seconds
                        ),
                        tags,
                    );
                }
            }
            FingerprintTier::TierC => {
                if attr.matched_project_path.is_some()
                    && root_a.uptime_seconds >= L2_GENERIC_PROJECT_MIN_UPTIME_SECS
                {
                    let mins = root_a.uptime_seconds / 60;
                    return (
                        ZombieTier::NeedsReview,
                        "l2_orphan_project_runtime".to_string(),
                        format!(
                            "Needs review: orphaned generic runtime referencing a known project path, idle {mins}m with 0 I/O."
                        ),
                        format!(
                            "建议复核：父链已断且关联已知项目路径的通用运行时进程，已运行 {mins} 分钟且双采样 0 I/O（默认不勾选）。"
                        ),
                        tags,
                    );
                }
                return (
                    ZombieTier::ObserveOnly,
                    "observe_generic_orphan_runtime".to_string(),
                    "Observe only: orphaned generic runtime without MCP/Agent signature (cannot batch-kill)."
                        .to_string(),
                    "仅观察：父链已断的通用运行时进程，未命中 MCP/Agent 指纹，仅展示不可一键清理。"
                        .to_string(),
                    tags,
                );
            }
            FingerprintTier::None => {
                return (
                    ZombieTier::ObserveOnly,
                    "observe_unclassified".to_string(),
                    "Observe only: unclassified process.".to_string(),
                    "仅观察：未命中 MCP/Agent 指纹的进程。".to_string(),
                    tags,
                );
            }
        }
    }

    // Branch B: Live IDE/terminal host ancestor exists
    if is_reload_dup
        && best_fp == FingerprintTier::TierA
        && telemetry_complete
        && !tree_active_io
        && root_a.uptime_seconds >= L1_MIN_UPTIME_SECS
    {
        tags.push("reload_window_duplicate".to_string());
        tags.push("zero_io_dual_sample".to_string());
        let mins = root_a.uptime_seconds / 60;
        return (
            ZombieTier::NeedsReview,
            "l2_reload_window_duplicate".to_string(),
            format!(
                "Needs review: stale duplicate MCP instance under the same live IDE host (likely Reload Window remnant), running {mins}m with 0 I/O while a newer instance exists."
            ),
            format!(
                "建议复核：同一存活 IDE 宿主下存在更新的同指纹 MCP 实例，此旧副本疑似 Reload Window 残留（已运行 {mins} 分钟且 0 I/O，默认不勾选）。"
            ),
            tags,
        );
    }

    tags.push("live_host_attached".to_string());
    (
        ZombieTier::ObserveOnly,
        "observe_live_host_attached".to_string(),
        "Observe only: MCP/Agent process is attached to an active IDE or terminal host.".to_string(),
        "仅观察：该 MCP/Agent 进程仍挂载在存活的 IDE 或终端宿主下，正常运行中。".to_string(),
        tags,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_proc(
        pid: u32,
        ppid: u32,
        creation_ft: u64,
        exe: &str,
        cmd: &str,
    ) -> RawProcessInfo {
        RawProcessInfo {
            pid,
            ppid,
            creation_ft,
            exe_name: exe.to_string(),
            exe_path: format!(r"C:\Tools\{exe}"),
            cmdline: Some(cmd.to_string()),
            rss_bytes: 120 * 1024 * 1024,
            private_bytes: 100 * 1024 * 1024,
            handle_count: 180,
            io_counters_available: true,
            io_ops: 50,
            io_bytes: 4096,
            cpu_100ns: 100_000,
            dual_sampled: true,
            delta_io_ops: 0,
            delta_io_bytes: 0,
            delta_cpu_pct: 0.0,
        }
    }

    #[test]
    fn pid_reuse_detection_marks_younger_parent_as_broken_l1() {
        let now_ft = 10_000 * FILETIME_TICKS_PER_SEC;
        let child_ct = now_ft - 600 * FILETIME_TICKS_PER_SEC; // 10 min old
        let recycled_parent_ct = now_ft - 60 * FILETIME_TICKS_PER_SEC; // created AFTER child!

        let procs = vec![
            mk_proc(9000, 100, recycled_parent_ct, "notepad.exe", "notepad.exe"),
            mk_proc(
                9001,
                9000,
                child_ct,
                "node.exe",
                "node.exe C:\\npm\\@modelcontextprotocol\\server-memory\\index.js",
            ),
        ];

        assert!(!is_true_live_parent(9001, child_ct, 9000, recycled_parent_ct));

        let snap = classify_process_snapshot(
            &procs,
            now_ft,
            1,
            &HashSet::new(),
            &HashMap::new(),
            &[],
            &[],
            1_766_665_432,
            5,
        );
        assert_eq!(snap.confirmed_count, 1);
        let item = &snap.items[0];
        assert_eq!(item.pid, 9001);
        assert_eq!(item.tier, ZombieTier::ConfirmedZombie);
        assert_eq!(item.parent_state, ParentLinkState::ParentPidRecycled);
        assert!(item.default_selected);
        assert!(item.killable);
        assert_eq!(item.reason_code, "l1_confirmed_zombie_mcp");
    }

    #[test]
    fn word_bounded_mcp_does_not_false_match_icmp_or_strcmp() {
        assert!(contains_word_bounded_mcp("npx -y @playwright/mcp"));
        assert!(contains_word_bounded_mcp("python -m mcp"));
        assert!(contains_word_bounded_mcp("node dist/mcp.js"));
        assert!(!contains_word_bounded_mcp("ping_icmp_monitor.exe"));
        assert!(!contains_word_bounded_mcp("strcmp_tool.exe"));
    }

    #[test]
    fn parses_cursor_claude_and_codex_configs_without_leaking_env() {
        let claude_json = r#"{
            "mcpServers": {
                "playwright": {
                    "command": "npx",
                    "args": ["-y", "@playwright/mcp@latest", "--api-key", "sk-secret-1234567890"],
                    "env": { "OPENAI_API_KEY": "sk-super-secret-value-never-store" }
                }
            },
            "projects": {
                "C:\\Work\\RepoAstra": {
                    "mcpServers": {
                        "repo-sqlite": {
                            "command": "uvx",
                            "args": ["mcp-server-sqlite", "--db-path", "C:\\Work\\RepoAstra\\data.db"]
                        }
                    }
                }
            }
        }"#;
        let parsed = parse_mcp_json_str(claude_json, "claude_code", None);
        assert_eq!(parsed.len(), 2);
        let pw = parsed.iter().find(|e| e.server_name == "playwright").unwrap();
        assert!(pw.match_tokens.contains(&"@playwright/mcp".to_string()));
        assert!(!format!("{pw:?}").contains("sk-super-secret"));
        assert!(!format!("{pw:?}").contains("sk-secret-1234567890"));

        let codex_toml = r#"
model = "o3"

[mcp_servers.context7]
command = "npx"
args = [
  "-y",
  "@upstash/context7-mcp@latest"
]

[mcp_servers.context7.env]
API_KEY = "sk-codex-secret-must-be-ignored"
"#;
        let codex_entries = parse_codex_toml_mcp_str(codex_toml);
        assert_eq!(codex_entries.len(), 1);
        assert_eq!(codex_entries[0].host_client, "codex");
        assert_eq!(codex_entries[0].server_name, "context7");
        assert!(
            codex_entries[0]
                .match_tokens
                .contains(&"@upstash/context7-mcp".to_string())
        );
        assert!(!format!("{codex_entries:?}").contains("sk-codex-secret"));
    }
}
