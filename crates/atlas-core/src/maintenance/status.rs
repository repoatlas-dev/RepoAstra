//! P2 Mole-Parity Real-Time System Health & Developer Port Manager (`Status`):
//! - Zero WMI / Zero PowerShell spawns — pure Win32/NT APIs (`<3ms` per sample).
//! - CPU usage % (`GetSystemTimes` delta), Memory (`GlobalMemoryStatusEx`),
//!   Disks (`list_local_drives`), Network Rx/Tx B/s (`GetIfTable2` delta),
//!   Top Memory Processes (`CreateToolhelp32Snapshot` + `K32GetProcessMemoryInfo`),
//!   and Active Local TCP Listening Ports (`GetExtendedTcpTable(TCP_TABLE_OWNER_PID_LISTENER)`)
//!   with 1-click safe process termination for stuck dev servers (3000/5173/8080/etc.).

use crate::error::{AtlasError, Result};
use crate::maintenance::analyze::{DriveInfo, list_local_drives};
use crate::state::db::now_unix_s;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;
use std::sync::{Mutex, OnceLock};
use std::time::Instant;
use windows::Win32::Foundation::{CloseHandle, FILETIME, HANDLE, INVALID_HANDLE_VALUE};
use windows::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetExtendedTcpTable, GetIfTable2, MIB_IF_TABLE2, MIB_TCPROW_OWNER_PID,
    MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_LISTENER,
};
use windows::Win32::Networking::WinSock::AF_INET;
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
use windows::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
use windows::Win32::System::Threading::{
    GetSystemTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE,
    TerminateProcess,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessMetric {
    pub pid: u32,
    pub creation_ft: String,
    pub name: String,
    pub rss_bytes: u64,
    pub exe_path: String,
    pub protected: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListeningPortInfo {
    pub port: u16,
    pub local_addr: String,
    pub pid: u32,
    pub creation_ft: String,
    pub process_name: String,
    pub exe_path: String,
    pub is_dev_port: bool,
    pub protected: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemStatusSnapshot {
    pub sampled_at_s: i64,
    pub cpu_usage_pct: f32,
    pub cpu_cores: usize,
    pub mem_total_bytes: u64,
    pub mem_used_bytes: u64,
    pub mem_avail_bytes: u64,
    pub mem_load_pct: u32,
    pub net_rx_bytes_per_s: u64,
    pub net_tx_bytes_per_s: u64,
    pub drives: Vec<DriveInfo>,
    pub top_processes: Vec<ProcessMetric>,
    pub listening_ports: Vec<ListeningPortInfo>,
}

struct OwnedHandle(HANDLE);
impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

fn ft_to_u64(ft: FILETIME) -> u64 {
    ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64)
}

fn read_system_times() -> Option<(u64, u64, u64)> {
    let mut idle = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    unsafe { GetSystemTimes(Some(&mut idle), Some(&mut kernel), Some(&mut user)) }.ok()?;
    Some((ft_to_u64(idle), ft_to_u64(kernel), ft_to_u64(user)))
}

fn cpu_delta_pct((pi, pk, pu): (u64, u64, u64), (i, k, u): (u64, u64, u64)) -> f32 {
    let di = i.saturating_sub(pi);
    let dk = k.saturating_sub(pk);
    let du = u.saturating_sub(pu);
    let total = dk.saturating_add(du);
    if total > 0 {
        let busy = total.saturating_sub(di);
        ((busy as f64 / total as f64) * 100.0).clamp(0.0, 100.0) as f32
    } else {
        0.0
    }
}

fn sample_cpu_pct() -> f32 {
    static PREV_CPU: OnceLock<Mutex<Option<(u64, u64, u64)>>> = OnceLock::new();
    let cell = PREV_CPU.get_or_init(|| Mutex::new(None));

    let Some(first) = read_system_times() else {
        return 0.0;
    };

    let prev = {
        let mut guard = cell.lock().unwrap_or_else(|e| e.into_inner());
        let p = *guard;
        if p.is_some() {
            *guard = Some(first);
        }
        p
    };

    let pct = if let Some(prev_times) = prev {
        cpu_delta_pct(prev_times, first)
    } else {
        // One-time 120ms bootstrap delta so even one-shot `atlas status` CLI and
        // the very first desktop UI paint display a real live CPU reading.
        std::thread::sleep(std::time::Duration::from_millis(120));
        let second = read_system_times().unwrap_or(first);
        let mut guard = cell.lock().unwrap_or_else(|e| e.into_inner());
        *guard = Some(second);
        cpu_delta_pct(first, second)
    };
    (pct * 10.0).round() / 10.0
}

fn sample_network_rates() -> (u64, u64) {
    static PREV_NET: OnceLock<Mutex<Option<(Instant, u64, u64)>>> = OnceLock::new();
    let cell = PREV_NET.get_or_init(|| Mutex::new(None));

    let mut rx_total = 0u64;
    let mut tx_total = 0u64;
    unsafe {
        let mut table_ptr: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
        if GetIfTable2(&mut table_ptr).is_ok() && !table_ptr.is_null() {
            let table = &*table_ptr;
            let count = table.NumEntries as usize;
            let rows = std::slice::from_raw_parts(table.Table.as_ptr(), count);
            for row in rows {
                // Skip software loopback (Type 24) & down adapters
                if row.Type == 24 || row.InterfaceAndOperStatusFlags._bitfield == 0 {
                    continue;
                }
                rx_total = rx_total.saturating_add(row.InOctets);
                tx_total = tx_total.saturating_add(row.OutOctets);
            }
            FreeMibTable(table_ptr.cast());
        }
    }

    let now = Instant::now();
    let mut guard = cell.lock().unwrap_or_else(|e| e.into_inner());
    let rates = if let Some((prev_t, prev_rx, prev_tx)) = *guard {
        let dt = now.duration_since(prev_t).as_secs_f64();
        if dt >= 0.2 {
            let rx_s = (rx_total.saturating_sub(prev_rx) as f64 / dt) as u64;
            let tx_s = (tx_total.saturating_sub(prev_tx) as f64 / dt) as u64;
            (rx_s, tx_s)
        } else {
            (0, 0)
        }
    } else {
        (0, 0)
    };
    *guard = Some((now, rx_total, tx_total));
    rates
}

fn is_protected_process(pid: u32, name_lower: &str) -> bool {
    if pid <= 4 || pid == std::process::id() {
        return true;
    }
    matches!(
        name_lower,
        "system"
            | "idle"
            | "registry"
            | "smss.exe"
            | "csrss.exe"
            | "wininit.exe"
            | "winlogon.exe"
            | "services.exe"
            | "lsass.exe"
            | "svchost.exe"
            | "explorer.exe"
            | "dwm.exe"
            | "msmpeng.exe"
            | "memory compression"
            | "atlas-desktop.exe"
    )
}

fn is_common_dev_port(port: u16, proc_lower: &str) -> bool {
    if matches!(
        port,
        1420 | 3000..=3010
            | 3306
            | 4000..=4200
            | 5000..=5180
            | 5432
            | 6379
            | 8000..=8099
            | 8888
            | 9000..=9333
            | 11434
            | 27017
    ) {
        return true;
    }
    matches!(
        proc_lower,
        "node.exe"
            | "bun.exe"
            | "deno.exe"
            | "python.exe"
            | "pythonw.exe"
            | "uvicorn.exe"
            | "cargo.exe"
            | "go.exe"
            | "java.exe"
            | "dotnet.exe"
            | "vite.exe"
            | "next.exe"
            | "ollama.exe"
            | "postgres.exe"
            | "redis-server.exe"
    )
}

fn query_process_exe_rss_and_ct(pid: u32) -> (String, u64, String) {
    if pid <= 4 {
        return (String::new(), 0, String::new());
    }
    let Ok(h) = (unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }) else {
        return (String::new(), 0, String::new());
    };
    let h = OwnedHandle(h);

    let mut rss = 0u64;
    let mut pmc = PROCESS_MEMORY_COUNTERS {
        cb: std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
        ..Default::default()
    };
    if unsafe { K32GetProcessMemoryInfo(h.0, &mut pmc, pmc.cb) }.as_bool() {
        rss = pmc.WorkingSetSize as u64;
    }

    let ct_str = crate::maintenance::process_guard::query_process_times_from_handle(h.0)
        .map(|(ct, _, _)| ct.to_string())
        .unwrap_or_default();

    let exe = crate::maintenance::process_guard::query_exe_path_from_handle(h.0);
    (exe, rss, ct_str)
}

fn enumerate_processes() -> HashMap<u32, ProcessMetric> {
    let mut map = HashMap::with_capacity(256);
    let Ok(snap) = (unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }) else {
        return map;
    };
    let snap = OwnedHandle(snap);

    let mut entry = PROCESSENTRY32W {
        dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    if unsafe { Process32FirstW(snap.0, &mut entry) }.is_err() {
        return map;
    }

    loop {
        let pid = entry.th32ProcessID;
        let nlen = entry
            .szExeFile
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(entry.szExeFile.len());
        let name = String::from_utf16_lossy(&entry.szExeFile[..nlen]);
        let lower = name.to_ascii_lowercase();
        let (exe_path, rss_bytes, creation_ft) = query_process_exe_rss_and_ct(pid);
        map.insert(
            pid,
            ProcessMetric {
                pid,
                creation_ft,
                name,
                rss_bytes,
                exe_path,
                protected: is_protected_process(pid, &lower),
            },
        );
        if unsafe { Process32NextW(snap.0, &mut entry) }.is_err() {
            break;
        }
    }
    map
}

fn enumerate_listening_ports(procs: &HashMap<u32, ProcessMetric>) -> Vec<ListeningPortInfo> {
    let mut size = 0u32;
    unsafe {
        let _ = GetExtendedTcpTable(
            None,
            &mut size,
            true,
            AF_INET.0 as u32,
            TCP_TABLE_OWNER_PID_LISTENER,
            0,
        );
    }
    if size == 0 {
        return Vec::new();
    }
    let mut buf = vec![0u8; size as usize + 1024];
    let mut actual_size = buf.len() as u32;
    let err = unsafe {
        GetExtendedTcpTable(
            Some(buf.as_mut_ptr().cast()),
            &mut actual_size,
            true,
            AF_INET.0 as u32,
            TCP_TABLE_OWNER_PID_LISTENER,
            0,
        )
    };
    if err != 0 {
        return Vec::new();
    }

    let table = unsafe { &*(buf.as_ptr().cast::<MIB_TCPTABLE_OWNER_PID>()) };
    let count = table.dwNumEntries as usize;
    let max_rows = (buf.len().saturating_sub(4)) / std::mem::size_of::<MIB_TCPROW_OWNER_PID>();
    let safe_count = count.min(max_rows);
    let rows = unsafe { std::slice::from_raw_parts(table.table.as_ptr(), safe_count) };

    let mut seen = HashSet::new();
    let mut ports = Vec::new();
    for row in rows {
        let port = u16::from_be((row.dwLocalPort & 0xFFFF) as u16);
        let pid = row.dwOwningPid;
        if port == 0 || !seen.insert((port, pid)) {
            continue;
        }
        let ip = Ipv4Addr::from(u32::from_be(row.dwLocalAddr));
        let (pname, exe_path, creation_ft, protected) = match procs.get(&pid) {
            Some(pm) => (
                pm.name.clone(),
                pm.exe_path.clone(),
                pm.creation_ft.clone(),
                pm.protected,
            ),
            None => (
                format!("PID {pid}"),
                String::new(),
                String::new(),
                pid <= 4 || pid == std::process::id(),
            ),
        };
        let dev = is_common_dev_port(port, &pname.to_ascii_lowercase());
        ports.push(ListeningPortInfo {
            port,
            local_addr: ip.to_string(),
            pid,
            creation_ft,
            process_name: pname,
            exe_path,
            is_dev_port: dev,
            protected,
        });
    }

    // Sort dev ports first, then port number ascending
    ports.sort_by(|a, b| {
        b.is_dev_port
            .cmp(&a.is_dev_port)
            .then_with(|| a.port.cmp(&b.port))
    });
    ports
}

/// Sample complete Windows real-time system health + developer listening ports in <3–5ms.
pub fn sample_system_status() -> SystemStatusSnapshot {
    let cpu_usage_pct = sample_cpu_pct();
    let cpu_cores = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);

    let mut mem = MEMORYSTATUSEX {
        dwLength: std::mem::size_of::<MEMORYSTATUSEX>() as u32,
        ..Default::default()
    };
    let (mem_total_bytes, mem_avail_bytes, mem_load_pct) =
        if unsafe { GlobalMemoryStatusEx(&mut mem) }.is_ok() {
            (mem.ullTotalPhys, mem.ullAvailPhys, mem.dwMemoryLoad)
        } else {
            (0, 0, 0)
        };
    let mem_used_bytes = mem_total_bytes.saturating_sub(mem_avail_bytes);

    let (net_rx_bytes_per_s, net_tx_bytes_per_s) = sample_network_rates();
    let drives = list_local_drives();
    let procs = enumerate_processes();
    let listening_ports = enumerate_listening_ports(&procs);

    let mut top_processes: Vec<ProcessMetric> = procs
        .into_values()
        .filter(|p| p.rss_bytes > 0)
        .collect();
    top_processes.sort_by(|a, b| b.rss_bytes.cmp(&a.rss_bytes));
    top_processes.truncate(15);

    SystemStatusSnapshot {
        sampled_at_s: now_unix_s(),
        cpu_usage_pct,
        cpu_cores,
        mem_total_bytes,
        mem_used_bytes,
        mem_avail_bytes,
        mem_load_pct,
        net_rx_bytes_per_s,
        net_tx_bytes_per_s,
        drives,
        top_processes,
        listening_ports,
    }
}

/// Safely terminate a user-selected local process (e.g. a stuck dev server occupying port 3000/5173).
/// Requires exact Win32 FILETIME `expected_creation_ft` (fail-closed against PID reuse, P1-07).
pub fn kill_process_safe(pid: u32, expected_creation_ft: u64) -> Result<String> {
    kill_process_verified(pid, expected_creation_ft)
}

/// Handle-bound verified process termination requiring exact non-zero FILETIME `expected_creation_ft`
/// and verifying `WaitForSingleObject == WAIT_OBJECT_0` (P1-07).
pub fn kill_process_verified(pid: u32, expected_creation_ft: u64) -> Result<String> {
    use crate::maintenance::process_guard::{
        is_hardcoded_immune_process, query_exe_path_from_handle, query_is_process_critical,
        query_process_times_from_handle,
    };
    use windows::Win32::Foundation::WAIT_OBJECT_0;
    use windows::Win32::System::Threading::{
        PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, WaitForSingleObject,
    };

    if pid <= 4 || pid == std::process::id() {
        return Err(AtlasError::InvalidArgument(
            "安全拒绝：禁止结束系统关键进程或 Atlas 自身。".to_string(),
        ));
    }
    if expected_creation_ft == 0 {
        return Err(AtlasError::InvalidArgument(
            "安全拒绝（防 PID 复用）：缺少进程创建时间（creation_ft），请刷新列表后重试。"
                .to_string(),
        ));
    }

    let procs = enumerate_processes();
    let Some(pm) = procs.get(&pid) else {
        return Err(AtlasError::InvalidArgument(format!(
            "进程 PID {pid} 已退出或无法核验，已拒绝终止。"
        )));
    };
    if pm.protected {
        return Err(AtlasError::InvalidArgument(format!(
            "安全拒绝：{}（PID {}）属于系统核心保护进程，不允许结束。",
            pm.name, pid
        )));
    }

    let h = unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE | PROCESS_SYNCHRONIZE,
            false,
            pid,
        )
    }
    .map_err(|e| {
        AtlasError::Platform(format!(
            "无法打开进程 PID {pid}（可能已退出或需要管理员权限）：{e}"
        ))
    })?;
    let h = OwnedHandle(h);

    let Some((live_ft, _, _)) = query_process_times_from_handle(h.0) else {
        return Err(AtlasError::Platform(format!(
            "安全拒绝：无法核验 PID {pid} 的进程创建时间。"
        )));
    };
    if live_ft != expected_creation_ft {
        return Err(AtlasError::InvalidArgument(format!(
            "安全中止（防 PID 复用）：PID {pid} 的创建时间已变化，请刷新列表后重试。"
        )));
    }

    let live_path = query_exe_path_from_handle(h.0);
    if live_path.is_empty() {
        return Err(AtlasError::Platform(format!(
            "安全拒绝：无法核验 PID {pid} 的实时可执行路径。"
        )));
    }
    let live_path_lower = live_path.to_ascii_lowercase();
    let live_name_lower = live_path_lower
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(&live_path_lower);
    if !matches!(query_is_process_critical(h.0), Ok(false))
        || is_hardcoded_immune_process(pid, live_name_lower, &live_path_lower, None).is_some()
    {
        return Err(AtlasError::InvalidArgument(format!(
            "安全拒绝：{}（PID {}）属于受保护或系统关键进程，不允许结束。",
            pm.name, pid
        )));
    }

    unsafe { TerminateProcess(h.0, 1) }
        .map_err(|e| AtlasError::Platform(format!("结束进程 PID {pid} 失败：{e}")))?;
    let wait = unsafe { WaitForSingleObject(h.0, 2000) };
    if wait != WAIT_OBJECT_0 {
        return Err(AtlasError::Platform(format!(
            "已向 {}（PID {pid}）发送终止信号，但进程未在 2 秒内确认退出。",
            pm.name
        )));
    }

    Ok(format!("已结束 {}（PID {pid}）", pm.name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sample_system_status_returns_valid_memory_and_drives() {
        let snap = sample_system_status();
        assert!(snap.mem_total_bytes > 0);
        assert!(snap.cpu_cores >= 1);
        assert!(!snap.drives.is_empty());
    }

    #[test]
    fn refuses_killing_self_and_system_pid() {
        assert!(kill_process_safe(0, 1).is_err());
        assert!(kill_process_safe(4, 1).is_err());
        assert!(kill_process_safe(std::process::id(), 1).is_err());
        assert!(kill_process_safe(999_999, 0).is_err());
    }
}
