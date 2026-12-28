//! v0.2.0 AI Heavy Storage Clinic & Safe `VACUUM INTO` Engine (100% Zero-UAC, Zero User-Row Deletion).
//!
//! Covers 5 high-impact Windows AI storage domains with strict safety red-lines:
//! 1. **Ollama Semantic DAG Audit**: resolves `OLLAMA_MODELS` (env/registry -> `%USERPROFILE%\.ollama\models`),
//!    parses `manifests/` -> `blobs/sha256-*` reference counts (**Fail-Closed**: any corrupt or unreadable
//!    manifest forces `dag_complete = false` and disables orphan blob classification), distinguishes
//!    unlocked `*-partial*` ghost pulls (Safe L1), zero-ref orphan blobs (Safe L1 only when DAG complete),
//!    and per-model exclusive vs shared layer distribution (Review).
//! 2. **Hugging Face + Xet / LM Studio / Chrome & Edge Gemini Nano / Cline & Roo Shadow Git**:
//!    - Resolves `HF_HOME` / `HF_HUB_CACHE` / `HF_XET_CACHE` / `HF_DATASETS_CACHE`, flags `*.incomplete`
//!      and `hf_xet` caches, and uses Win32 `FileIdInfo` + `FileStandardInfo` to detect Windows non-Developer-Mode
//!      symlink degradation (2x physical copy bloat).
//!    - Audits LM Studio models (explicitly protecting `backends/` CUDA/Vulkan runtimes from cleanup),
//!      Chrome/Edge `OptimizationGuideOnDeviceModel` (Gemini Nano), and Cline/Roo Code Shadow Git `tasks`
//!      bloat (Review by age).
//! 3. **Cursor / VS Code `state.vscdb` Read-Only Anatomy + 4-Gate Lossless `VACUUM INTO`**:
//!    - Reuses `sniff::sqlite_ro` for read-only sizing, `freelist_count * page_size` reclaimable dead space,
//!      Top KV prefix stats (`cursorDiskKV` / `ItemTable`), and `state.vscdb.backup` detection.
//!    - `compact_state_vscdb_safe` NEVER executes `DELETE` on any user table row and enforces 4 mandatory gates:
//!      (1) Cloud placeholder gate, (2) Win32 Restart Manager (`rstrtmgr.dll`) + exclusive handle probe
//!      verifying 0 locks (NEVER kills any editor), (3) target/temp drive free space >= `1.35 * db_size`
//!      (supports cross-drive `D:\` staging dir to break C:-full deadlock), (4) `rusqlite::backup` snapshot +
//!      `VACUUM INTO` + `PRAGMA integrity_check` + exact table row-count parity + atomic swap with rollback.
//! 4. **WSL2 & Docker Desktop VHDX Full Read-Only Discovery (NEVER wakes stopped distros)**:
//!    - Enumerates `HKCU\Software\Microsoft\Windows\CurrentVersion\Lxss` and Docker Desktop VHDX files,
//!      measures physical allocation, and generates copy-ready Windows Home (`diskpart`) & Pro (`Optimize-VHD`)
//!      safe compaction scripts (NEVER emits `--allow-unsafe`).

use crate::error::{AtlasError, Result};
use crate::maintenance::whitelist::is_wsl_unc_lexical;
use crate::model::{FileIdentity, LocationState};
use crate::platform::path::{normalize_native_path, to_win32_wide_path};
use crate::platform::{
    enumerate_dir, fast_dir_stats_with_workers, fast_list_children, move_to_recycle_bin,
    probe_location, read_file_standard_info, stat_file_for_sizing,
};
use crate::sniff::sqlite_ro::{ensure_sqlite_and_sidecars_not_cloud_offline, read_live_sqlite};
use crate::state::db::now_unix_s;
use crate::warmup_cache::norm_cache_path_key;
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::ffi::{OsString, c_void};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;

#[cfg(windows)]
use windows::Win32::Foundation::{CloseHandle, ERROR_MORE_DATA, INVALID_HANDLE_VALUE};
#[cfg(windows)]
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_SPARSE_FILE, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_SHARE_MODE, GetDiskFreeSpaceExW,
    GetVolumePathNameW, OPEN_EXISTING, REPLACEFILE_IGNORE_MERGE_ERRORS, ReplaceFileW,
};
#[cfg(windows)]
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
#[cfg(windows)]
use windows::Win32::System::LibraryLoader::{
    GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
};
#[cfg(windows)]
use windows::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, REG_DWORD, REG_EXPAND_SZ, REG_SZ,
    REG_VALUE_TYPE, RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW,
};
#[cfg(windows)]
use windows::core::{PCSTR, PCWSTR, PWSTR};

const KV_SCAN_BUDGET: Duration = Duration::from_millis(2500);
const AUX_SCAN_MAX_ENTRIES: usize = 150_000;
const DEFAULT_COMPACT_SPACE_MULTIPLIER: f64 = 1.35;

// ============================================================================
// Shared Bilingual Data Types
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BilingualWarning {
    pub code: String,
    pub text_en: String,
    pub text_zh: String,
}

impl BilingualWarning {
    pub fn new(
        code: impl Into<String>,
        text_en: impl Into<String>,
        text_zh: impl Into<String>,
    ) -> Self {
        Self {
            code: code.into(),
            text_en: text_en.into(),
            text_zh: text_zh.into(),
        }
    }
}

/// Unified bilingual card/item view across all AI heavy storage domains.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiStorageItem {
    pub id: String,
    pub kind: String,
    pub label_en: String,
    pub label_zh: String,
    pub summary_en: String,
    pub summary_zh: String,
    pub path: Option<String>,
    pub bytes: u64,
    pub reclaimable_bytes: u64,
    pub tier: String,        // "safe" | "review" | "advisory" | "readonly"
    pub action_kind: String, // "delete_safe" | "review_only" | "compact_vscdb" | "copy_script" | "readonly"
    pub default_checked: bool,
    pub stale_days: Option<i64>,
    pub warnings: Vec<BilingualWarning>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiStorageSnapshot {
    pub scanned_at_s: i64,
    pub scan_duration_ms: u64,
    pub total_bytes: u64,
    pub safe_reclaimable_bytes: u64,
    pub review_reclaimable_bytes: u64,
    pub vhdx_total_bytes: u64,
    pub items: Vec<AiStorageItem>,
    pub ollama: Option<OllamaAudit>,
    pub huggingface: Option<HuggingFaceAudit>,
    pub lmstudio: Option<LmStudioAudit>,
    pub aux_caches: Vec<AiStorageItem>,
    pub vscdb_audits: Vec<VscdbAudit>,
    pub wsl_vhdx: Vec<WslVhdxAudit>,
    pub warnings: Vec<BilingualWarning>,
}

/// Optional path overrides for deterministic testing or custom scan roots.
#[derive(Debug, Clone, Default)]
pub struct AiStorageScanConfig {
    pub ollama_root: Option<PathBuf>,
    pub huggingface_paths: Option<HuggingFacePaths>,
    pub lmstudio_model_roots: Option<Vec<PathBuf>>,
    pub lmstudio_backends_roots: Option<Vec<PathBuf>>,
    pub local_appdata: Option<PathBuf>,
    pub roaming_appdata: Option<PathBuf>,
    pub vscdb_targets: Option<Vec<(String, PathBuf)>>,
    pub include_wsl_registry: bool,
}

// ============================================================================
// Formatting helpers
// ============================================================================

fn fmt_bytes_human(bytes: u64) -> String {
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const KIB: f64 = 1024.0;
    if bytes as f64 >= GIB {
        format!("{:.2} GB", bytes as f64 / GIB)
    } else if bytes as f64 >= MIB {
        format!("{:.1} MB", bytes as f64 / MIB)
    } else if bytes as f64 >= KIB {
        format!("{:.1} KB", bytes as f64 / KIB)
    } else {
        format!("{bytes} B")
    }
}

fn env_non_empty(key: &str) -> Option<PathBuf> {
    std::env::var_os(key)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

#[cfg(windows)]
fn to_wide_nul(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(windows)]
struct OwnedRegKey(HKEY);
#[cfg(windows)]
impl Drop for OwnedRegKey {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = RegCloseKey(self.0);
            }
        }
    }
}

#[cfg(windows)]
fn read_reg_string(hkey: HKEY, value_name: &str) -> Option<String> {
    let wname = to_wide_nul(value_name);
    let mut rtype = REG_VALUE_TYPE(0);
    let mut len = 0u32;
    let first = unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR(wname.as_ptr()),
            None,
            Some(&mut rtype),
            None,
            Some(&mut len),
        )
    };
    if first.is_err() || len == 0 {
        return None;
    }
    if rtype != REG_SZ && rtype != REG_EXPAND_SZ {
        return None;
    }
    let mut buf = vec![0u8; len as usize];
    let second = unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR(wname.as_ptr()),
            None,
            Some(&mut rtype),
            Some(buf.as_mut_ptr()),
            Some(&mut len),
        )
    };
    if second.is_err() {
        return None;
    }
    let u16s: Vec<u16> = buf[..len as usize]
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let nul_pos = u16s.iter().position(|&c| c == 0).unwrap_or(u16s.len());
    let raw_s = String::from_utf16_lossy(&u16s[..nul_pos]).trim().to_string();
    if raw_s.is_empty() {
        return None;
    }
    if rtype == REG_EXPAND_SZ && raw_s.contains('%') {
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn ExpandEnvironmentStringsW(lp_src: *const u16, lp_dst: *mut u16, n_size: u32) -> u32;
        }
        let wsrc: Vec<u16> = raw_s.encode_utf16().chain(std::iter::once(0)).collect();
        let needed = unsafe { ExpandEnvironmentStringsW(wsrc.as_ptr(), std::ptr::null_mut(), 0) };
        if needed > 0 && needed <= 32_768 {
            let mut out = vec![0u16; needed as usize];
            let written = unsafe { ExpandEnvironmentStringsW(wsrc.as_ptr(), out.as_mut_ptr(), needed) };
            if written > 0 && (written as usize) <= out.len() {
                let expanded = String::from_utf16_lossy(&out[..(written as usize).saturating_sub(1)])
                    .trim()
                    .to_string();
                if !expanded.is_empty() {
                    return Some(expanded);
                }
            }
        }
    }
    Some(raw_s)
}

#[cfg(windows)]
fn read_reg_dword(hkey: HKEY, value_name: &str) -> Option<u32> {
    let wname = to_wide_nul(value_name);
    let mut rtype = REG_VALUE_TYPE(0);
    let mut val = 0u32;
    let mut len = std::mem::size_of::<u32>() as u32;
    let res = unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR(wname.as_ptr()),
            None,
            Some(&mut rtype),
            Some((&mut val as *mut u32).cast()),
            Some(&mut len),
        )
    };
    if res.is_ok() && rtype == REG_DWORD && len == 4 {
        Some(val)
    } else {
        None
    }
}

#[cfg(windows)]
fn read_windows_env_var_with_registry_fallback(name: &str) -> Option<(PathBuf, &'static str)> {
    if let Some(p) = env_non_empty(name) {
        return Some((p, "process_env"));
    }
    // Check HKCU\Environment and HKLM\...\Environment in case user edited env vars without restarting.
    for (root, subkey, source) in [
        (HKEY_CURRENT_USER, r"Environment", "hkcu_env"),
        (
            HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
            "hklm_env",
        ),
    ] {
        let wsub = to_wide_nul(subkey);
        let mut hk = HKEY::default();
        if unsafe { RegOpenKeyExW(root, PCWSTR(wsub.as_ptr()), Some(0), KEY_READ, &mut hk) }
            .is_ok()
        {
            let hk = OwnedRegKey(hk);
            if let Some(val) = read_reg_string(hk.0, name) {
                return Some((PathBuf::from(val), source));
            }
        }
    }
    None
}

#[cfg(not(windows))]
fn read_windows_env_var_with_registry_fallback(name: &str) -> Option<(PathBuf, &'static str)> {
    env_non_empty(name).map(|p| (p, "process_env"))
}

/// Non-destructive exclusive-share probe: returns `true` if another handle holds `path` open.
/// Strictly checks cloud placeholder / reparse status FIRST so we never hydrate OneDrive files.
#[cfg(windows)]
fn is_file_currently_locked(path: &Path) -> bool {
    let probe = probe_location(path, false);
    if probe.is_cloud_placeholder
        || probe.is_reparse_point
        || probe.state != LocationState::Present
        || probe.is_dir
    {
        return true;
    }
    let wide = to_win32_wide_path(path);
    let handle = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            FILE_GENERIC_READ.0,
            FILE_SHARE_MODE(0), // exclusive probe: fails with ERROR_SHARING_VIOLATION if ANY handle is open
            None,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        )
    };
    match handle {
        Ok(h) if !h.is_invalid() && h != INVALID_HANDLE_VALUE => {
            unsafe {
                let _ = CloseHandle(h);
            }
            false
        }
        _ => true,
    }
}

#[cfg(not(windows))]
fn is_file_currently_locked(_path: &Path) -> bool {
    false
}

fn append_os_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut os = OsString::from(path.as_os_str());
    os.push(suffix);
    PathBuf::from(os)
}

/// Non-destructive check whether the matching IDE for a `state.vscdb` path is running or holds a lock.
/// Strictly read-only: NEVER kills or signals any editor process.
pub fn is_vscdb_editor_running(db_path: &Path) -> bool {
    running_ide_processes_matching(db_path)
        .map(|v| !v.is_empty())
        .unwrap_or(true)
        || is_file_currently_locked(db_path)
}

/// Non-destructive check whether a `.vhdx` virtual disk currently has an exclusive host handle open
/// (indicating an active VM/WSL instance). NEVER invokes `wsl.exe` or wakes stopped distros.
pub fn is_vhdx_currently_locked(vhdx_path: &Path) -> bool {
    is_file_currently_locked(vhdx_path)
}

// ============================================================================
// 1. Ollama Semantic DAG Parser (Fail-Closed!)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OllamaBlobInfo {
    pub name: String,
    pub path: String,
    pub bytes: u64,
    pub is_locked: bool,
    pub tier: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OllamaModelInfo {
    pub name: String,
    pub manifest_path: String,
    pub total_bytes: u64,
    pub exclusive_bytes: u64,
    pub shared_bytes: u64,
    pub layer_count: usize,
    pub shared_layer_count: usize,
    pub missing_blobs: usize,
    pub tier: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OllamaAudit {
    pub id: String,
    pub kind: String,
    pub label_en: String,
    pub label_zh: String,
    pub summary_en: String,
    pub summary_zh: String,
    pub root_path: String,
    pub source_env: String,
    pub bytes: u64,
    pub reclaimable_bytes: u64,
    pub tier: String,
    pub dag_complete: bool,
    pub manifest_count: usize,
    pub corrupt_manifests: Vec<String>,
    pub partial_blobs: Vec<OllamaBlobInfo>,
    pub orphan_blobs: Vec<OllamaBlobInfo>,
    pub models: Vec<OllamaModelInfo>,
    pub partial_bytes: u64,
    pub orphan_bytes: u64,
    pub shared_layer_bytes: u64,
    pub warnings: Vec<BilingualWarning>,
}

/// Resolve Ollama models root: `OLLAMA_MODELS` (env/registry) -> `%USERPROFILE%\.ollama\models`.
/// Strictly rejects WSL UNC paths lexically BEFORE any filesystem probe (zero WSL wakeup).
pub fn discover_ollama_models_root() -> Option<(PathBuf, String)> {
    if let Some((p, src)) = read_windows_env_var_with_registry_fallback("OLLAMA_MODELS") {
        if !is_wsl_unc_lexical(&p.to_string_lossy()) && p.is_dir() {
            return Some((p, format!("OLLAMA_MODELS ({src})")));
        }
    }
    if let Some(home) = env_non_empty("USERPROFILE") {
        let def = home.join(".ollama").join("models");
        if !is_wsl_unc_lexical(&def.to_string_lossy()) && def.is_dir() {
            return Some((def, "default (~/.ollama/models)".to_string()));
        }
    }
    None
}

/// Strictly require an exact 64-character lowercase/uppercase SHA-256 hex digest (`sha256:<64hex>` or `sha256-<64hex>`).
fn normalize_oci_digest_to_blob_name(raw: &str) -> Option<String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    let hex = trimmed
        .strip_prefix("sha256:")
        .or_else(|| trimmed.strip_prefix("sha256-"))?;
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(format!("sha256-{hex}"))
}

/// Strictly match an Ollama regular blob filename: `^sha256-[0-9a-f]{64}$`.
fn is_strict_ollama_blob_name(lower: &str) -> bool {
    lower
        .strip_prefix("sha256-")
        .is_some_and(|hex| hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// Strictly match an Ollama partial download filename:
/// `^sha256-[0-9a-f]{64}-partial(-[0-9]+)?$` and return the base digest key `sha256-<64hex>`.
fn parse_strict_ollama_partial_digest(lower: &str) -> Option<&str> {
    let rest = lower.strip_prefix("sha256-")?;
    if rest.len() < 64 + "-partial".len() {
        return None;
    }
    let hex = rest.get(..64)?;
    if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let suffix = rest.get(64..)?;
    if suffix == "-partial" {
        return Some(&lower[..7 + 64]);
    }
    if let Some(shard) = suffix.strip_prefix("-partial-") {
        if !shard.is_empty() && shard.bytes().all(|b| b.is_ascii_digit()) {
            return Some(&lower[..7 + 64]);
        }
    }
    None
}

/// Strict Fail-Closed Ollama manifest digest extractor:
/// - Validates `schemaVersion == 2`
/// - Rejects wrong types for `config` / `layers` (never silently skips malformed fields!)
/// - Rejects nested OCI index `manifests[]` (fail-closed until recursive sub-manifest blob resolution is proven)
/// - Requires exact 64-hex SHA-256 digests on every referenced config & layer.
fn extract_manifest_digests(val: &serde_json::Value) -> Option<Vec<String>> {
    let obj = val.as_object()?;

    // Schema version MUST be 2 (unknown future schema -> fail closed).
    let schema_ver = obj.get("schemaVersion").and_then(|v| v.as_u64())?;
    if schema_ver != 2 {
        return None;
    }

    // Nested OCI manifest lists / image indices require recursive blob manifest parsing -> fail closed!
    if obj.contains_key("manifests") {
        return None;
    }

    let mut digests = Vec::new();

    if let Some(cfg) = obj.get("config") {
        let cfg_obj = cfg.as_object()?;
        let cfg_digest = cfg_obj.get("digest").and_then(|d| d.as_str())?;
        let norm = normalize_oci_digest_to_blob_name(cfg_digest)?;
        digests.push(norm);
    }

    if let Some(layers_val) = obj.get("layers") {
        let layers = layers_val.as_array()?;
        for layer in layers {
            let layer_obj = layer.as_object()?;
            let d = layer_obj.get("digest").and_then(|x| x.as_str())?;
            let norm = normalize_oci_digest_to_blob_name(d)?;
            digests.push(norm);
        }
    }

    if digests.is_empty() {
        return None; // Unknown schema / empty manifest -> fail closed!
    }
    // Deduplicate within a single manifest while keeping stable order.
    let mut seen = HashSet::new();
    digests.retain(|d| seen.insert(d.clone()));
    Some(digests)
}

fn format_ollama_model_name(manifests_root: &Path, manifest_file: &Path) -> String {
    let rel = manifest_file
        .strip_prefix(manifests_root)
        .unwrap_or(manifest_file);
    let comps: Vec<String> = rel
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    match comps.as_slice() {
        [registry, ns, repo, tag]
            if registry.eq_ignore_ascii_case("registry.ollama.ai")
                && ns.eq_ignore_ascii_case("library") =>
        {
            format!("{repo}:{tag}")
        }
        [registry, ns, repo, tag] if registry.eq_ignore_ascii_case("registry.ollama.ai") => {
            format!("{ns}/{repo}:{tag}")
        }
        [prefix @ .., repo, tag] if !prefix.is_empty() => {
            format!("{}/{repo}:{tag}", prefix.join("/"))
        }
        [repo, tag] => format!("{repo}:{tag}"),
        other => other.join("/"),
    }
}

/// Normalize incoming paths (e.g. mixed `/` and `\` from JS IPC or CLI) so Win32 `\\?\` APIs never fail.
fn norm_fs_path(path: &Path) -> PathBuf {
    normalize_native_path(path).os_path
}

/// Parse an Ollama models root (`manifests/` + `blobs/`) with strict Fail-Closed DAG semantics.
pub fn scan_ollama_root(
    root: &Path,
    source_env: &str,
    cancel: &CancellationToken,
) -> OllamaAudit {
    let root_owned = norm_fs_path(root);
    let root = root_owned.as_path();
    let manifests_dir = root.join("manifests");
    let manifests_v2_dir = root.join("manifests-v2");
    let blobs_dir = root.join("blobs");

    let mut dag_complete = true;
    let mut corrupt_manifests: Vec<String> = Vec::new();
    let mut warnings: Vec<BilingualWarning> = Vec::new();
    let mut parsed_manifests: Vec<(String, PathBuf, Vec<String>)> = Vec::new();
    let mut blob_refcount: HashMap<String, usize> = HashMap::new();

    // Fail-Closed check for newer Ollama `manifests-v2` layout (AIS-P0-7):
    // If `manifests-v2` exists (or its state is not definitively Missing), refuse orphan classification!
    let v2_probe = probe_location(&manifests_v2_dir, false);
    if v2_probe.state != LocationState::Missing {
        dag_complete = false;
        warnings.push(BilingualWarning::new(
            "ollama_manifests_v2_fail_closed",
            "Detected Ollama manifests-v2 storage layout; automatic orphan blob detection is disabled (Fail-Closed) to protect active v2 models.",
            "检测到 Ollama manifests-v2 存储布局，已触发 Fail-Closed 保护并禁止自动标记孤儿 blob，防止误伤活跃 v2 模型。",
        ));
    }

    // Step 1: Traverse `manifests/` recursively with cloud/reparse gates + bounded entry/size budget.
    const MAX_MANIFEST_FILES: usize = 8_192;
    const MAX_MANIFEST_BYTES: u64 = 4 * 1024 * 1024;
    let mut manifest_entries_seen = 0usize;
    let manifests_probe = probe_location(&manifests_dir, false);
    if manifests_probe.state == LocationState::Present
        && manifests_probe.is_dir
        && !manifests_probe.is_cloud_placeholder
        && !manifests_probe.is_reparse_point
    {
        let mut stack: Vec<(PathBuf, usize)> = vec![(manifests_dir.clone(), 0)];
        while let Some((dir, depth)) = stack.pop() {
            if cancel.is_cancelled() || depth > 12 || manifest_entries_seen >= MAX_MANIFEST_FILES {
                dag_complete = false;
                break;
            }
            let Some(children) = fast_list_children(&dir) else {
                dag_complete = false;
                corrupt_manifests.push(dir.to_string_lossy().into_owned());
                continue;
            };
            for ch in children {
                manifest_entries_seen += 1;
                if manifest_entries_seen > MAX_MANIFEST_FILES {
                    dag_complete = false;
                    break;
                }
                let child_path = dir.join(&ch.name);
                if ch.is_cloud_placeholder || ch.is_reparse_point {
                    dag_complete = false;
                    corrupt_manifests.push(child_path.to_string_lossy().into_owned());
                    continue;
                }
                if ch.is_dir {
                    stack.push((child_path, depth + 1));
                    continue;
                }
                if ch.logical_size > MAX_MANIFEST_BYTES {
                    dag_complete = false;
                    corrupt_manifests.push(child_path.to_string_lossy().into_owned());
                    continue;
                }
                match std::fs::read(&child_path) {
                    Ok(raw) => match serde_json::from_slice::<serde_json::Value>(&raw) {
                        Ok(val) => match extract_manifest_digests(&val) {
                            Some(digests) => {
                                for d in &digests {
                                    *blob_refcount.entry(d.clone()).or_insert(0) += 1;
                                }
                                let model_name =
                                    format_ollama_model_name(&manifests_dir, &child_path);
                                parsed_manifests.push((model_name, child_path, digests));
                            }
                            None => {
                                dag_complete = false;
                                corrupt_manifests.push(child_path.to_string_lossy().into_owned());
                            }
                        },
                        Err(_) => {
                            dag_complete = false;
                            corrupt_manifests.push(child_path.to_string_lossy().into_owned());
                        }
                    },
                    Err(_) => {
                        dag_complete = false;
                        corrupt_manifests.push(child_path.to_string_lossy().into_owned());
                    }
                }
            }
        }
    } else if blobs_dir.is_dir() {
        // Blobs exist without a readable `manifests/` tree -> Fail-Closed!
        dag_complete = false;
        warnings.push(BilingualWarning::new(
            "ollama_manifests_missing",
            "Ollama manifests directory is missing or unreadable; automatic orphan blob detection is disabled (Fail-Closed).",
            "未检测到可读的 Ollama manifests 目录，已触发 Fail-Closed 保护，禁止自动标记孤儿 blob。",
        ));
    }

    if !corrupt_manifests.is_empty() {
        warnings.push(BilingualWarning::new(
            "ollama_manifest_corrupt_fail_closed",
            format!(
                "Detected {} unreadable or malformed Ollama manifest(s); orphan blob detection is strictly disabled (Fail-Closed) to protect active model layers.",
                corrupt_manifests.len()
            ),
            format!(
                "检测到 {} 个损坏或不可读的 Ollama manifest，已触发 Fail-Closed 保护并禁止自动标记孤儿 blob，防止误伤活跃模型层。",
                corrupt_manifests.len()
            ),
        ));
    }

    // Step 2: Inspect `blobs/` entries with strict 64-hex matching + digest-grouped partial lock check.
    let mut blob_sizes: HashMap<String, (PathBuf, u64)> = HashMap::new();
    let mut raw_partials: Vec<(String, OllamaBlobInfo)> = Vec::new();
    let mut locked_partial_digests: HashSet<String> = HashSet::new();
    let mut orphan_blobs: Vec<OllamaBlobInfo> = Vec::new();
    let mut total_bytes = 0u64;
    let mut partial_bytes = 0u64;
    let mut orphan_bytes = 0u64;

    let blobs_probe = probe_location(&blobs_dir, false);
    if blobs_probe.state == LocationState::Present
        && blobs_probe.is_dir
        && !blobs_probe.is_reparse_point
        && !blobs_probe.is_cloud_placeholder
    {
        if let Some(entries) = fast_list_children(&blobs_dir) {
            for ent in entries {
                if cancel.is_cancelled() {
                    break;
                }
                if ent.is_dir || ent.is_reparse_point || ent.is_cloud_placeholder {
                    continue;
                }
                let full_path = blobs_dir.join(&ent.name);
                let bytes = if ent.allocated_size > 0 {
                    ent.allocated_size
                } else {
                    ent.logical_size
                };
                total_bytes = total_bytes.saturating_add(bytes);
                let lower = ent.name.to_ascii_lowercase();

                if let Some(digest_key) = parse_strict_ollama_partial_digest(&lower) {
                    let locked = is_file_currently_locked(&full_path);
                    if locked {
                        locked_partial_digests.insert(digest_key.to_string());
                    }
                    raw_partials.push((
                        digest_key.to_string(),
                        OllamaBlobInfo {
                            name: ent.name,
                            path: full_path.to_string_lossy().into_owned(),
                            bytes,
                            is_locked: locked,
                            tier: if locked { "advisory" } else { "safe" }.to_string(),
                        },
                    ));
                    continue;
                }

                if is_strict_ollama_blob_name(&lower) {
                    blob_sizes.insert(lower.clone(), (full_path.clone(), bytes));
                    // FAIL-CLOSED: NEVER mark orphan blobs unless `dag_complete == true`!
                    if dag_complete && !blob_refcount.contains_key(&lower) {
                        let locked = is_file_currently_locked(&full_path);
                        if !locked {
                            orphan_bytes = orphan_bytes.saturating_add(bytes);
                        }
                        orphan_blobs.push(OllamaBlobInfo {
                            name: ent.name,
                            path: full_path.to_string_lossy().into_owned(),
                            bytes,
                            is_locked: locked,
                            tier: if locked { "advisory" } else { "safe" }.to_string(),
                        });
                    }
                }
            }
        }
    }

    // Group-level partial lock protection (AIS-P0-12): if ANY shard for a digest is locked by
    // an active pull, protect ALL shards of that digest from cleanup!
    let mut partial_blobs: Vec<OllamaBlobInfo> = Vec::with_capacity(raw_partials.len());
    for (digest_key, mut info) in raw_partials {
        if locked_partial_digests.contains(&digest_key) {
            info.is_locked = true;
            info.tier = "advisory".to_string();
            warnings.push(BilingualWarning::new(
                "ollama_partial_locked",
                format!(
                    "Partial blob '{}' belongs to an actively locked download group and is excluded from cleanup.",
                    info.name
                ),
                format!(
                    "分片文件「{}」所属下载组正被活跃下载占用，已自动跳过清理。",
                    info.name
                ),
            ));
        } else {
            partial_bytes = partial_bytes.saturating_add(info.bytes);
        }
        partial_blobs.push(info);
    }

    // Step 3: Per-model exclusive vs shared layer distribution (Review / Read-Only).
    let mut models: Vec<OllamaModelInfo> = Vec::with_capacity(parsed_manifests.len());
    for (name, manifest_path, digests) in parsed_manifests {
        let mut model_total = 0u64;
        let mut exclusive = 0u64;
        let mut shared = 0u64;
        let mut shared_layers = 0usize;
        let mut missing = 0usize;

        for d in &digests {
            if let Some((_, sz)) = blob_sizes.get(d) {
                model_total = model_total.saturating_add(*sz);
                let rc = blob_refcount.get(d).copied().unwrap_or(1);
                if rc > 1 {
                    shared = shared.saturating_add(*sz);
                    shared_layers += 1;
                } else {
                    exclusive = exclusive.saturating_add(*sz);
                }
            } else {
                missing += 1;
            }
        }

        models.push(OllamaModelInfo {
            name,
            manifest_path: manifest_path.to_string_lossy().into_owned(),
            total_bytes: model_total,
            exclusive_bytes: exclusive,
            shared_bytes: shared,
            layer_count: digests.len(),
            shared_layer_count: shared_layers,
            missing_blobs: missing,
            tier: "review".to_string(),
        });
    }
    models.sort_by(|a, b| b.total_bytes.cmp(&a.total_bytes));
    partial_blobs.sort_by(|a, b| b.bytes.cmp(&a.bytes));
    orphan_blobs.sort_by(|a, b| b.bytes.cmp(&a.bytes));

    let shared_layer_bytes: u64 = blob_refcount
        .iter()
        .filter(|(_, rc)| **rc > 1)
        .filter_map(|(name, _)| blob_sizes.get(name).map(|(_, sz)| *sz))
        .sum();

    let reclaimable_bytes = partial_bytes.saturating_add(orphan_bytes);
    let tier = if reclaimable_bytes > 0 {
        "safe"
    } else {
        "review"
    };

    let summary_en = if dag_complete {
        format!(
            "{} models ({} total); {} safe reclaimable ({} partial, {} orphan blobs)",
            models.len(),
            fmt_bytes_human(total_bytes),
            fmt_bytes_human(reclaimable_bytes),
            partial_blobs.len(),
            orphan_blobs.len()
        )
    } else {
        format!(
            "{} readable models ({} total); Fail-Closed active ({} corrupt manifests, {} partial blobs only)",
            models.len(),
            fmt_bytes_human(total_bytes),
            corrupt_manifests.len(),
            partial_blobs.len()
        )
    };
    let summary_zh = if dag_complete {
        format!(
            "共 {} 个模型（总计 {}）；安全可回收 {}（{} 个断传分片、{} 个零引用孤儿层）",
            models.len(),
            fmt_bytes_human(total_bytes),
            fmt_bytes_human(reclaimable_bytes),
            partial_blobs.len(),
            orphan_blobs.len()
        )
    } else {
        format!(
            "共 {} 个可读模型（总计 {}）；Fail-Closed 生效中（{} 个损坏 manifest，已禁标孤儿层，仅检出 {} 个断传分片）",
            models.len(),
            fmt_bytes_human(total_bytes),
            corrupt_manifests.len(),
            partial_blobs.len()
        )
    };

    OllamaAudit {
        id: "ai_storage:ollama".to_string(),
        kind: "ollama".to_string(),
        label_en: "Ollama Models & Blob DAG".to_string(),
        label_zh: "Ollama 本地模型与 Blob 拓扑".to_string(),
        summary_en,
        summary_zh,
        root_path: root.to_string_lossy().into_owned(),
        source_env: source_env.to_string(),
        bytes: total_bytes,
        reclaimable_bytes,
        tier: tier.to_string(),
        dag_complete,
        manifest_count: models.len(),
        corrupt_manifests,
        partial_blobs,
        orphan_blobs,
        models,
        partial_bytes,
        orphan_bytes,
        shared_layer_bytes,
        warnings,
    }
}

// ============================================================================
// 2a. Hugging Face Hub + Xet + Windows Symlink Degradation Detector
// ============================================================================

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HuggingFacePaths {
    pub home: Option<PathBuf>,
    pub hub: Option<PathBuf>,
    pub xet: Option<PathBuf>,
    pub datasets: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HfIncompleteFile {
    pub path: String,
    pub bytes: u64,
    pub is_locked: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HfRepoSummary {
    pub repo_id: String,
    pub path: String,
    pub total_bytes: u64,
    pub incomplete_bytes: u64,
    pub duplicate_bloat_bytes: u64,
    pub symlink_files: usize,
    pub degraded_copy_files: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HuggingFaceAudit {
    pub id: String,
    pub kind: String,
    pub label_en: String,
    pub label_zh: String,
    pub summary_en: String,
    pub summary_zh: String,
    pub bytes: u64,
    pub reclaimable_bytes: u64,
    pub tier: String,
    pub hub_path: Option<String>,
    pub xet_path: Option<String>,
    pub datasets_path: Option<String>,
    pub hub_bytes: u64,
    pub xet_bytes: u64,
    pub xet_chunk_cache_bytes: u64,
    pub datasets_bytes: u64,
    pub incomplete_files: Vec<HfIncompleteFile>,
    pub incomplete_bytes: u64,
    pub symlink_degradation_detected: bool,
    pub symlink_degradation_bloat_bytes: u64,
    pub symlink_degradation_file_count: usize,
    pub repos: Vec<HfRepoSummary>,
    pub warnings: Vec<BilingualWarning>,
}

/// Resolve Hugging Face cache locations following `huggingface_hub` env precedence.
pub fn discover_huggingface_paths() -> HuggingFacePaths {
    let default_home = env_non_empty("USERPROFILE").map(|h| h.join(".cache").join("huggingface"));
    let hf_home = read_windows_env_var_with_registry_fallback("HF_HOME")
        .map(|(p, _)| p)
        .or(default_home);

    let hub = read_windows_env_var_with_registry_fallback("HF_HUB_CACHE")
        .map(|(p, _)| p)
        .or_else(|| hf_home.as_ref().map(|h| h.join("hub")));
    let xet = read_windows_env_var_with_registry_fallback("HF_XET_CACHE")
        .map(|(p, _)| p)
        .or_else(|| hf_home.as_ref().map(|h| h.join("xet")));
    let datasets = read_windows_env_var_with_registry_fallback("HF_DATASETS_CACHE")
        .map(|(p, _)| p)
        .or_else(|| hf_home.as_ref().map(|h| h.join("datasets")));

    HuggingFacePaths {
        home: hf_home,
        hub: hub.filter(|p| p.is_dir()),
        xet: xet.filter(|p| p.is_dir()),
        datasets: datasets.filter(|p| p.is_dir()),
    }
}

fn read_header_sample(path: &Path) -> Option<[u8; 64]> {
    let mut f = File::open(path).ok()?;
    let mut buf = [0u8; 64];
    let n = f.read(&mut buf).ok()?;
    if n == 0 {
        return None;
    }
    Some(buf)
}

fn format_hf_repo_id(dir_name: &str) -> String {
    let rest = dir_name
        .strip_prefix("models--")
        .or_else(|| dir_name.strip_prefix("datasets--"))
        .or_else(|| dir_name.strip_prefix("spaces--"))
        .unwrap_or(dir_name);
    rest.replace("--", "/")
}

/// Scan Hugging Face Hub + Xet + Datasets caches and detect Windows symlink degradation
/// (2x physical copy bloat) via Win32 `FileIdInfo` + `FileStandardInfo` (`NumberOfLinks`).
pub fn scan_huggingface(
    paths: &HuggingFacePaths,
    cancel: &CancellationToken,
) -> Option<HuggingFaceAudit> {
    let hub_norm = paths.hub.as_deref().map(norm_fs_path);
    let xet_norm = paths.xet.as_deref().map(norm_fs_path);
    let datasets_norm = paths.datasets.as_deref().map(norm_fs_path);
    let has_hub = hub_norm.as_ref().is_some_and(|p| p.is_dir());
    let has_xet = xet_norm.as_ref().is_some_and(|p| p.is_dir());
    let has_datasets = datasets_norm.as_ref().is_some_and(|p| p.is_dir());
    if !has_hub && !has_xet && !has_datasets {
        return None;
    }

    let mut hub_bytes = 0u64;
    let mut xet_bytes = 0u64;
    let mut xet_chunk_cache_bytes = 0u64;
    let mut datasets_bytes = 0u64;
    let mut incomplete_files: Vec<HfIncompleteFile> = Vec::new();
    let mut incomplete_bytes = 0u64;
    let mut repos: Vec<HfRepoSummary> = Vec::new();
    let mut total_bloat_bytes = 0u64;
    let mut total_bloat_files = 0usize;
    let mut warnings: Vec<BilingualWarning> = Vec::new();

    if let Some(hub_dir) = hub_norm.as_deref().filter(|p| p.is_dir()) {
        if let Some(children) = fast_list_children(hub_dir) {
            for ch in children {
                if cancel.is_cancelled() {
                    break;
                }
                if !ch.is_dir || ch.is_reparse_point || ch.is_cloud_placeholder {
                    continue;
                }
                let lower_name = ch.name.to_ascii_lowercase();
                if !(lower_name.starts_with("models--")
                    || lower_name.starts_with("datasets--")
                    || lower_name.starts_with("spaces--"))
                {
                    continue;
                }
                let repo_dir = hub_dir.join(&ch.name);
                let blobs_dir = repo_dir.join("blobs");
                let snapshots_dir = repo_dir.join("snapshots");

                let mut repo_total = 0u64;
                let mut repo_incomplete = 0u64;
                let mut repo_bloat = 0u64;
                let mut symlink_files = 0usize;
                let mut degraded_copy_files = 0usize;

                // Map blobs by Win32 FileIdentity and by file size for fast 2x physical copy detection.
                let mut blob_ids: HashSet<FileIdentity> = HashSet::new();
                let mut blobs_by_size: HashMap<u64, Vec<PathBuf>> = HashMap::new();
                let mut blob_hdr_cache: HashMap<PathBuf, Option<[u8; 64]>> = HashMap::new();

                // Verify `blobs` itself is a local non-reparse directory BEFORE enumerating (AIS-P0-13)!
                let blobs_probe = probe_location(&blobs_dir, false);
                if blobs_probe.state == LocationState::Present
                    && blobs_probe.is_dir
                    && !blobs_probe.is_reparse_point
                    && !blobs_probe.is_cloud_placeholder
                {
                    if let Ok(blob_entries) = enumerate_dir(&blobs_dir) {
                        for bent in blob_entries {
                            if cancel.is_cancelled() {
                                break;
                            }
                            if bent.is_dir || bent.is_cloud_placeholder || bent.is_reparse_point {
                                continue;
                            }
                            let bname = bent.name.to_string_lossy();
                            let bpath = blobs_dir.join(&bent.name);

                            if bname.to_ascii_lowercase().ends_with(".incomplete") {
                                let bsize = bent.file_size;
                                repo_total = repo_total.saturating_add(bsize);
                                let locked = is_file_currently_locked(&bpath);
                                if !locked {
                                    repo_incomplete = repo_incomplete.saturating_add(bsize);
                                    incomplete_bytes = incomplete_bytes.saturating_add(bsize);
                                }
                                incomplete_files.push(HfIncompleteFile {
                                    path: bpath.to_string_lossy().into_owned(),
                                    bytes: bsize,
                                    is_locked: locked,
                                });
                                continue;
                            }

                            if let Some(st) =
                                stat_file_for_sizing(&bpath, bent.attrs, bent.reparse_tag)
                            {
                                let bsize = if st.physical_bytes > 0 {
                                    st.physical_bytes
                                } else {
                                    st.end_of_file
                                };
                                repo_total = repo_total.saturating_add(bsize);
                                if let Some(fid) = st.identity {
                                    blob_ids.insert(fid);
                                }
                                if st.end_of_file > 0 {
                                    blobs_by_size
                                        .entry(st.end_of_file)
                                        .or_default()
                                        .push(bpath);
                                }
                            } else {
                                repo_total = repo_total.saturating_add(bent.file_size);
                            }
                        }
                    }
                }

                // Walk `snapshots/` to detect symlink health vs Windows 2x physical copy degradation.
                // Verify `snapshots` itself is a local non-reparse directory BEFORE enumerating (AIS-P0-13)!
                let mut seen_snapshot_ids: HashSet<FileIdentity> = HashSet::new();
                let mut seen_snapshot_fingerprints: HashSet<(String, u64, [u8; 64])> =
                    HashSet::new();

                let snapshots_probe = probe_location(&snapshots_dir, false);
                if snapshots_probe.state == LocationState::Present
                    && snapshots_probe.is_dir
                    && !snapshots_probe.is_reparse_point
                    && !snapshots_probe.is_cloud_placeholder
                {
                    let mut stack: Vec<(PathBuf, usize)> = vec![(snapshots_dir.clone(), 0)];
                    let mut snap_entries_seen = 0usize;
                    while let Some((dir, depth)) = stack.pop() {
                        if cancel.is_cancelled() || depth > 16 || snap_entries_seen >= AUX_SCAN_MAX_ENTRIES {
                            break;
                        }
                        let Ok(ents) = enumerate_dir(&dir) else {
                            continue;
                        };
                        for ent in ents {
                            snap_entries_seen += 1;
                            if snap_entries_seen > AUX_SCAN_MAX_ENTRIES {
                                break;
                            }
                            if ent.is_cloud_placeholder {
                                continue;
                            }
                            let p = dir.join(&ent.name);
                            if ent.is_symlink_or_junction || ent.is_reparse_point {
                                if !ent.is_dir {
                                    symlink_files += 1;
                                }
                                continue;
                            }
                            if ent.is_dir {
                                stack.push((p, depth + 1));
                                continue;
                            }

                            if let Some(st) =
                                stat_file_for_sizing(&p, ent.attrs, ent.reparse_tag)
                            {
                                let phys = if st.physical_bytes > 0 {
                                    st.physical_bytes
                                } else {
                                    st.end_of_file
                                };
                                // Hardlink sharing identity with a blob or earlier snapshot -> 0 extra space!
                                if let Some(fid) = st.identity {
                                    if blob_ids.contains(&fid) || !seen_snapshot_ids.insert(fid) {
                                        continue;
                                    }
                                }
                                repo_total = repo_total.saturating_add(phys);

                                // Detect Windows Developer Mode OFF degradation with cached header reads
                                // and strict non-None header requirement (AIS-P1-18).
                                if st.number_of_links <= 1 && st.end_of_file > 0 {
                                    if let Some(snap_hdr) = read_header_sample(&p) {
                                        let matches_blob = blobs_by_size
                                            .get(&st.end_of_file)
                                            .is_some_and(|cands| {
                                                cands.iter().any(|bp| {
                                                    let bhdr = *blob_hdr_cache
                                                        .entry(bp.clone())
                                                        .or_insert_with(|| read_header_sample(bp));
                                                    bhdr == Some(snap_hdr)
                                                })
                                            });

                                        let fp_key = (
                                            ent.name.to_string_lossy().to_ascii_lowercase(),
                                            st.end_of_file,
                                            snap_hdr,
                                        );
                                        let matches_other_snapshot =
                                            !seen_snapshot_fingerprints.insert(fp_key);

                                        if matches_blob || matches_other_snapshot {
                                            repo_bloat = repo_bloat.saturating_add(phys);
                                            degraded_copy_files += 1;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                hub_bytes = hub_bytes.saturating_add(repo_total);
                total_bloat_bytes = total_bloat_bytes.saturating_add(repo_bloat);
                total_bloat_files += degraded_copy_files;

                if repo_total > 0 || repo_incomplete > 0 || repo_bloat > 0 {
                    repos.push(HfRepoSummary {
                        repo_id: format_hf_repo_id(&ch.name),
                        path: repo_dir.to_string_lossy().into_owned(),
                        total_bytes: repo_total,
                        incomplete_bytes: repo_incomplete,
                        duplicate_bloat_bytes: repo_bloat,
                        symlink_files,
                        degraded_copy_files,
                    });
                }
            }
        }
    }

    if let Some(xet_dir) = xet_norm.as_deref().filter(|p| p.is_dir()) {
        let stats = fast_dir_stats_with_workers(xet_dir, Some(AUX_SCAN_MAX_ENTRIES), false, 2, cancel);
        xet_bytes = stats.allocated_bytes.max(stats.logical_bytes);

        let chunk_cache = xet_dir.join("chunk_cache");
        if chunk_cache.is_dir() {
            let cs = fast_dir_stats_with_workers(
                &chunk_cache,
                Some(AUX_SCAN_MAX_ENTRIES),
                false,
                2,
                cancel,
            );
            xet_chunk_cache_bytes = cs.allocated_bytes.max(cs.logical_bytes);
        }
        if xet_bytes > 0 {
            warnings.push(BilingualWarning::new(
                "hf_xet_cache_present",
                format!(
                    "Detected {} in hf_xet cache (often missed by `huggingface-cli delete-cache`). Clearing xet staging/shard caches does NOT delete downloaded hub weights.",
                    fmt_bytes_human(xet_bytes)
                ),
                format!(
                    "检测到 {} 的 hf_xet 缓存（官方旧清理命令常遗漏）。清理 xet 分片/暂存缓存不会删除 hub/ 中已下载的模型权重。",
                    fmt_bytes_human(xet_bytes)
                ),
            ));
        }
    }

    if let Some(ds_dir) = datasets_norm.as_deref().filter(|p| p.is_dir()) {
        let stats = fast_dir_stats_with_workers(ds_dir, Some(AUX_SCAN_MAX_ENTRIES), false, 2, cancel);
        datasets_bytes = stats.allocated_bytes.max(stats.logical_bytes);
    }

    let symlink_degradation_detected = total_bloat_bytes > 0 && total_bloat_files > 0;
    if symlink_degradation_detected {
        warnings.push(BilingualWarning::new(
            "hf_windows_symlink_degradation",
            format!(
                "Windows symlink degradation (2x physical copy bloat) detected: {} wasted across {} snapshot file(s) with distinct NTFS File IDs. Enable Windows Developer Mode (ms-settings:developers) to restore symlinks.",
                fmt_bytes_human(total_bloat_bytes),
                total_bloat_files
            ),
            format!(
                "检测到 Windows 未开开发者模式导致的 Hugging Face 软链退化（2× 物理拷贝膨胀）：{} 个快照文件持有独立 NTFS 文件 ID，额外浪费 {}。建议开启 Windows 开发者模式（ms-settings:developers）。",
                total_bloat_files,
                fmt_bytes_human(total_bloat_bytes)
            ),
        ));
    }

    repos.sort_by(|a, b| b.total_bytes.cmp(&a.total_bytes));
    let total_bytes = hub_bytes
        .saturating_add(xet_bytes)
        .saturating_add(datasets_bytes);
    let reclaimable_bytes = incomplete_bytes.saturating_add(xet_chunk_cache_bytes);
    let tier = if reclaimable_bytes > 0 {
        "safe"
    } else {
        "review"
    };

    let summary_en = if symlink_degradation_detected {
        format!(
            "{} total (Hub {}, Xet {}); {} safe reclaimable · WARNING: {} wasted by 2x symlink degradation",
            fmt_bytes_human(total_bytes),
            fmt_bytes_human(hub_bytes),
            fmt_bytes_human(xet_bytes),
            fmt_bytes_human(reclaimable_bytes),
            fmt_bytes_human(total_bloat_bytes)
        )
    } else {
        format!(
            "{} total (Hub {}, Xet {}, Datasets {}); {} safe reclaimable ({} incomplete)",
            fmt_bytes_human(total_bytes),
            fmt_bytes_human(hub_bytes),
            fmt_bytes_human(xet_bytes),
            fmt_bytes_human(datasets_bytes),
            fmt_bytes_human(reclaimable_bytes),
            incomplete_files.len()
        )
    };
    let summary_zh = if symlink_degradation_detected {
        format!(
            "总计 {}（Hub {}、Xet {}）；安全可回收 {} · 警告：Windows 软链退化产生 {} 物理双份膨胀",
            fmt_bytes_human(total_bytes),
            fmt_bytes_human(hub_bytes),
            fmt_bytes_human(xet_bytes),
            fmt_bytes_human(reclaimable_bytes),
            fmt_bytes_human(total_bloat_bytes)
        )
    } else {
        format!(
            "总计 {}（Hub {}、Xet {}、Datasets {}）；安全可回收 {}（{} 个断传文件）",
            fmt_bytes_human(total_bytes),
            fmt_bytes_human(hub_bytes),
            fmt_bytes_human(xet_bytes),
            fmt_bytes_human(datasets_bytes),
            fmt_bytes_human(reclaimable_bytes),
            incomplete_files.len()
        )
    };

    Some(HuggingFaceAudit {
        id: "ai_storage:huggingface".to_string(),
        kind: "huggingface".to_string(),
        label_en: "Hugging Face Hub & Xet Cache".to_string(),
        label_zh: "Hugging Face 模型与 Xet 缓存".to_string(),
        summary_en,
        summary_zh,
        bytes: total_bytes,
        reclaimable_bytes,
        tier: tier.to_string(),
        hub_path: hub_norm.as_ref().map(|p| p.to_string_lossy().into_owned()),
        xet_path: xet_norm.as_ref().map(|p| p.to_string_lossy().into_owned()),
        datasets_path: datasets_norm
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned()),
        hub_bytes,
        xet_bytes,
        xet_chunk_cache_bytes,
        datasets_bytes,
        incomplete_files,
        incomplete_bytes,
        symlink_degradation_detected,
        symlink_degradation_bloat_bytes: total_bloat_bytes,
        symlink_degradation_file_count: total_bloat_files,
        repos,
        warnings,
    })
}

// ============================================================================
// 2b. LM Studio Models (Explicitly Protecting `backends/` CUDA/Vulkan Engines)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LmStudioPartialFile {
    pub path: String,
    pub bytes: u64,
    pub is_locked: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LmStudioModelGroup {
    pub id: String,
    pub publisher: String,
    pub repo: String,
    pub path: String,
    pub bytes: u64,
    pub file_count: usize,
    pub quantizations: Vec<String>,
    pub multi_quant_duplicate: bool,
    pub stale_days: i64,
    pub tier: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LmStudioAudit {
    pub id: String,
    pub kind: String,
    pub label_en: String,
    pub label_zh: String,
    pub summary_en: String,
    pub summary_zh: String,
    pub bytes: u64,
    pub reclaimable_bytes: u64,
    pub tier: String,
    pub model_roots: Vec<String>,
    pub partial_files: Vec<LmStudioPartialFile>,
    pub partial_bytes: u64,
    pub model_groups: Vec<LmStudioModelGroup>,
    pub protected_backends_paths: Vec<String>,
    pub protected_backends_bytes: u64,
    pub warnings: Vec<BilingualWarning>,
}

fn discover_lmstudio_roots() -> (Vec<PathBuf>, Vec<PathBuf>) {
    let mut model_roots = Vec::new();
    let mut backends_roots = Vec::new();
    let mut seen_models = HashSet::new();
    let mut seen_backends = HashSet::new();

    let mut push_model = |p: PathBuf| {
        if !p.is_dir() {
            return;
        }
        // HARD GUARD: NEVER include any `backends` directory inside cleanable model roots!
        let norm = norm_cache_path_key(&p.to_string_lossy());
        if norm.ends_with(r"\backends") || norm.contains(r"\backends\") {
            return;
        }
        if seen_models.insert(norm) {
            model_roots.push(p);
        }
    };
    let mut push_backend = |p: PathBuf| {
        if !p.is_dir() {
            return;
        }
        let norm = norm_cache_path_key(&p.to_string_lossy());
        if seen_backends.insert(norm) {
            backends_roots.push(p);
        }
    };

    if let Some(home) = env_non_empty("USERPROFILE") {
        // Parse custom downloadsFolder / modelStoragePath from settings.json if present
        let settings_candidates = [
            home.join(".lmstudio").join("settings.json"),
            env_non_empty("APPDATA")
                .map(|a| a.join("LM Studio").join("settings.json"))
                .unwrap_or_default(),
        ];
        for cfg_path in settings_candidates {
            if cfg_path.is_file() {
                if let Ok(raw) = std::fs::read(&cfg_path) {
                    if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&raw) {
                        for key in ["downloadsFolder", "modelStoragePath", "modelsDirectory"] {
                            if let Some(s) = val.get(key).and_then(|v| v.as_str()) {
                                push_model(PathBuf::from(s));
                            }
                        }
                    }
                }
            }
        }
        push_model(home.join(".lmstudio").join("models"));
        push_model(home.join(".cache").join("lm-studio").join("models"));

        // Explicitly track protected `backends/` CUDA/Vulkan engines (NEVER cleanable!)
        push_backend(home.join(".lmstudio").join("extensions").join("backends"));
        push_backend(home.join(".lmstudio").join("backends"));
    }

    (model_roots, backends_roots)
}

fn is_path_in_lmstudio_backends(path: &Path) -> bool {
    let norm = norm_cache_path_key(&path.to_string_lossy());
    norm.ends_with(r"\backends") || norm.contains(r"\backends\")
}

fn extract_gguf_quant_tag(filename: &str) -> Option<String> {
    let upper = filename.to_ascii_uppercase();
    const KNOWN_QUANTS: &[&str] = &[
        "Q8_0", "Q6_K", "Q5_K_M", "Q5_K_S", "Q5_0", "Q4_K_M", "Q4_K_S", "Q4_0", "Q3_K_L",
        "Q3_K_M", "Q3_K_S", "Q2_K", "IQ4_XS", "IQ4_NL", "IQ3_XXS", "IQ3_XS", "IQ2_XXS", "IQ2_XS",
        "BF16", "F16", "FP16", "FP8",
    ];
    for q in KNOWN_QUANTS {
        if upper.contains(q) {
            return Some((*q).to_string());
        }
    }
    None
}

/// Audit LM Studio model roots while explicitly protecting `backends/` CUDA/Vulkan engines.
pub fn scan_lmstudio(
    model_roots: &[PathBuf],
    backends_roots: &[PathBuf],
    cancel: &CancellationToken,
) -> Option<LmStudioAudit> {
    let valid_models: Vec<PathBuf> = model_roots
        .iter()
        .map(|p| norm_fs_path(p))
        .filter(|p| p.is_dir() && !is_path_in_lmstudio_backends(p))
        .collect();
    let valid_backends: Vec<PathBuf> = backends_roots
        .iter()
        .map(|p| norm_fs_path(p))
        .filter(|p| p.is_dir())
        .collect();
    if valid_models.is_empty() && valid_backends.is_empty() {
        return None;
    }

    let now_s = now_unix_s();
    let mut partial_files = Vec::new();
    let mut partial_bytes = 0u64;
    let mut model_groups = Vec::new();
    let mut total_model_bytes = 0u64;
    let mut warnings = Vec::new();

    for root in &valid_models {
        if cancel.is_cancelled() {
            break;
        }
        // Standard LM Studio hierarchy: `<root>/<publisher>/<repo>/<files...>`
        let Some(publishers) = fast_list_children(root) else {
            continue;
        };
        for pub_ent in publishers {
            if cancel.is_cancelled() || pub_ent.is_reparse_point || pub_ent.is_cloud_placeholder {
                continue;
            }
            if pub_ent.name.eq_ignore_ascii_case("backends") {
                continue; // Hard protection: never scan backends as cleanable models
            }
            let pub_path = root.join(&pub_ent.name);
            if !pub_ent.is_dir {
                let sz = pub_ent.allocated_size.max(pub_ent.logical_size);
                total_model_bytes = total_model_bytes.saturating_add(sz);
                let low = pub_ent.name.to_ascii_lowercase();
                if low.ends_with(".part")
                    || low.ends_with(".partial")
                    || low.ends_with(".tmp")
                    || low.ends_with(".download")
                {
                    let locked = is_file_currently_locked(&pub_path);
                    if !locked {
                        partial_bytes = partial_bytes.saturating_add(sz);
                    }
                    partial_files.push(LmStudioPartialFile {
                        path: pub_path.to_string_lossy().into_owned(),
                        bytes: sz,
                        is_locked: locked,
                    });
                }
                continue;
            }

            let Some(repos) = fast_list_children(&pub_path) else {
                continue;
            };
            for repo_ent in repos {
                if cancel.is_cancelled()
                    || !repo_ent.is_dir
                    || repo_ent.is_reparse_point
                    || repo_ent.is_cloud_placeholder
                {
                    continue;
                }
                if repo_ent.name.eq_ignore_ascii_case("backends") {
                    continue;
                }
                let repo_path = pub_path.join(&repo_ent.name);
                let mut group_bytes = 0u64;
                let mut file_count = 0usize;
                let mut latest_mtime = 0i64;
                let mut quants = HashSet::new();

                let mut stack = vec![repo_path.clone()];
                while let Some(d) = stack.pop() {
                    if cancel.is_cancelled() || is_path_in_lmstudio_backends(&d) {
                        continue;
                    }
                    let Some(files) = fast_list_children(&d) else {
                        continue;
                    };
                    for fe in files {
                        if fe.is_reparse_point || fe.is_cloud_placeholder {
                            continue;
                        }
                        let fp = d.join(&fe.name);
                        if fe.is_dir {
                            if !fe.name.eq_ignore_ascii_case("backends") {
                                stack.push(fp);
                            }
                            continue;
                        }
                        let sz = fe.allocated_size.max(fe.logical_size);
                        group_bytes = group_bytes.saturating_add(sz);
                        file_count += 1;
                        latest_mtime = latest_mtime.max(fe.last_write_s);

                        let low = fe.name.to_ascii_lowercase();
                        if low.ends_with(".part")
                            || low.ends_with(".partial")
                            || low.ends_with(".tmp")
                            || low.ends_with(".download")
                        {
                            let locked = is_file_currently_locked(&fp);
                            if !locked {
                                partial_bytes = partial_bytes.saturating_add(sz);
                            }
                            partial_files.push(LmStudioPartialFile {
                                path: fp.to_string_lossy().into_owned(),
                                bytes: sz,
                                is_locked: locked,
                            });
                        } else if let Some(q) = extract_gguf_quant_tag(&fe.name) {
                            quants.insert(q);
                        }
                    }
                }

                if group_bytes > 0 {
                    total_model_bytes = total_model_bytes.saturating_add(group_bytes);
                    let mut quant_list: Vec<String> = quants.into_iter().collect();
                    quant_list.sort();
                    let multi_quant = quant_list.len() >= 2;
                    let stale_days = if latest_mtime > 0 {
                        (now_s - latest_mtime).max(0) / 86_400
                    } else {
                        0
                    };
                    model_groups.push(LmStudioModelGroup {
                        id: format!("lmstudio:{}/{}", pub_ent.name, repo_ent.name),
                        publisher: pub_ent.name.clone(),
                        repo: repo_ent.name.clone(),
                        path: repo_path.to_string_lossy().into_owned(),
                        bytes: group_bytes,
                        file_count,
                        quantizations: quant_list,
                        multi_quant_duplicate: multi_quant,
                        stale_days,
                        tier: "review".to_string(),
                    });
                }
            }
        }
    }

    // Measure protected `backends/` CUDA/Vulkan runtime size read-only (NEVER marked cleanable!).
    let mut protected_backends_bytes = 0u64;
    let mut protected_backends_paths = Vec::new();
    for bdir in &valid_backends {
        let stats =
            fast_dir_stats_with_workers(bdir, Some(AUX_SCAN_MAX_ENTRIES), false, 2, cancel);
        let sz = stats.allocated_bytes.max(stats.logical_bytes);
        protected_backends_bytes = protected_backends_bytes.saturating_add(sz);
        protected_backends_paths.push(bdir.to_string_lossy().into_owned());
    }
    if protected_backends_bytes > 0 {
        warnings.push(BilingualWarning::new(
            "lmstudio_backends_protected",
            format!(
                "LM Studio backends/ CUDA & Vulkan runtimes ({}) are strictly protected and excluded from cleanup.",
                fmt_bytes_human(protected_backends_bytes)
            ),
            format!(
                "LM Studio 的 backends/ CUDA 与 Vulkan 推理后端（{}）受硬红线保护，绝不列入可清理项。",
                fmt_bytes_human(protected_backends_bytes)
            ),
        ));
    }

    let multi_quant_count = model_groups.iter().filter(|g| g.multi_quant_duplicate).count();
    if multi_quant_count > 0 {
        warnings.push(BilingualWarning::new(
            "lmstudio_multi_quant",
            format!(
                "{multi_quant_count} LM Studio model repo(s) store multiple quantizations side-by-side; consider keeping only one."
            ),
            format!(
                "检测到 {multi_quant_count} 个 LM Studio 模型同时存放了多个量化版本，建议择一保留。"
            ),
        ));
    }

    model_groups.sort_by(|a, b| b.bytes.cmp(&a.bytes));
    let tier = if partial_bytes > 0 { "safe" } else { "review" };
    let summary_en = format!(
        "{} model group(s) ({}); {} partial downloads safe to clean; backends/ ({}) protected",
        model_groups.len(),
        fmt_bytes_human(total_model_bytes),
        fmt_bytes_human(partial_bytes),
        fmt_bytes_human(protected_backends_bytes)
    );
    let summary_zh = format!(
        "共 {} 组模型（{}）；{} 个断传残留可安全清理（{}）；backends/ 推理后端（{}）已受保护",
        model_groups.len(),
        fmt_bytes_human(total_model_bytes),
        partial_files.len(),
        fmt_bytes_human(partial_bytes),
        fmt_bytes_human(protected_backends_bytes)
    );

    Some(LmStudioAudit {
        id: "ai_storage:lmstudio".to_string(),
        kind: "lmstudio".to_string(),
        label_en: "LM Studio Local Models".to_string(),
        label_zh: "LM Studio 本地模型库".to_string(),
        summary_en,
        summary_zh,
        bytes: total_model_bytes,
        reclaimable_bytes: partial_bytes,
        tier: tier.to_string(),
        model_roots: valid_models
            .into_iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect(),
        partial_files,
        partial_bytes,
        model_groups,
        protected_backends_paths,
        protected_backends_bytes,
        warnings,
    })
}

// ============================================================================
// 2c & 2d. Chrome/Edge Gemini Nano & Cline/Roo Shadow Git Tasks
// ============================================================================

/// Detect Chrome & Edge `OptimizationGuideOnDeviceModel` (on-device Gemini Nano weights).
pub fn scan_browser_gemini_nano(
    local_appdata: Option<&Path>,
    cancel: &CancellationToken,
) -> Vec<AiStorageItem> {
    let Some(local) = local_appdata else {
        return Vec::new();
    };
    let targets = [
        (
            "ai_storage:chrome_gemini_nano",
            "chrome_gemini_nano",
            "Chrome On-Device AI Model (Gemini Nano)",
            "Chrome 端侧 AI 模型 (Gemini Nano)",
            local
                .join("Google")
                .join("Chrome")
                .join("User Data")
                .join("OptimizationGuideOnDeviceModel"),
        ),
        (
            "ai_storage:edge_gemini_nano",
            "edge_gemini_nano",
            "Edge On-Device AI Model (OptimizationGuide)",
            "Edge 端侧 AI 模型 (OptimizationGuide)",
            local
                .join("Microsoft")
                .join("Edge")
                .join("User Data")
                .join("OptimizationGuideOnDeviceModel"),
        ),
    ];

    let now_s = now_unix_s();
    let mut out = Vec::new();
    for (id, kind, label_en, label_zh, dir) in targets {
        if cancel.is_cancelled() || !dir.is_dir() {
            continue;
        }
        let stats =
            fast_dir_stats_with_workers(&dir, Some(AUX_SCAN_MAX_ENTRIES), false, 2, cancel);
        let bytes = stats.allocated_bytes.max(stats.logical_bytes);
        if bytes == 0 {
            continue;
        }
        let stale_days = if stats.latest_mtime_s > 0 {
            Some((now_s - stats.latest_mtime_s).max(0) / 86_400)
        } else {
            None
        };
        out.push(AiStorageItem {
            id: id.to_string(),
            kind: kind.to_string(),
            label_en: label_en.to_string(),
            label_zh: label_zh.to_string(),
            summary_en: format!(
                "{} stored in OptimizationGuideOnDeviceModel ({} files)",
                fmt_bytes_human(bytes),
                stats.file_count
            ),
            summary_zh: format!(
                "OptimizationGuideOnDeviceModel 占用 {}（{} 个文件）",
                fmt_bytes_human(bytes),
                stats.file_count
            ),
            path: Some(dir.to_string_lossy().into_owned()),
            bytes,
            reclaimable_bytes: 0, // Review only; browser may re-download unless disabled
            tier: "review".to_string(),
            action_kind: "review_only".to_string(),
            default_checked: false,
            stale_days,
            warnings: vec![BilingualWarning::new(
                "browser_on_device_model_redownload",
                "Browser may automatically re-download Gemini Nano unless on-device AI flags/policies are disabled.",
                "若未关闭浏览器端侧 AI 开关/策略，清理后浏览器可能会在后台自动重新下载。",
            )],
        });
    }
    out
}

/// Detect Cline (`saoudrizwan.claude-dev/tasks`) and Roo Code (`rooveterinaryinc.roo-cline/tasks`)
/// Shadow Git checkpoint bloat across VS Code / Cursor / Windsurf, classified strictly as `review` by age.
pub fn scan_cline_roo_shadow_git(
    roaming_appdata: Option<&Path>,
    cancel: &CancellationToken,
) -> Vec<AiStorageItem> {
    let Some(roaming) = roaming_appdata else {
        return Vec::new();
    };
    let ides = ["Code", "Code - Insiders", "Cursor", "Windsurf"];
    let extensions = [
        (
            "saoudrizwan.claude-dev",
            "cline_shadow_git",
            "Cline Shadow Git Tasks",
            "Cline 影子 Git 任务快照",
        ),
        (
            "rooveterinaryinc.roo-cline",
            "roo_shadow_git",
            "Roo Code Shadow Git Tasks",
            "Roo Code 影子 Git 任务快照",
        ),
    ];

    let now_s = now_unix_s();
    let mut out = Vec::new();

    for ide in ides {
        for (ext_id, kind, name_en, name_zh) in extensions {
            if cancel.is_cancelled() {
                break;
            }
            let tasks_dir = roaming
                .join(ide)
                .join("User")
                .join("globalStorage")
                .join(ext_id)
                .join("tasks");
            if !tasks_dir.is_dir() {
                continue;
            }
            let Some(children) = fast_list_children(&tasks_dir) else {
                continue;
            };
            let mut total_bytes = 0u64;
            let mut stale_30d_bytes = 0u64;
            let mut task_count = 0usize;
            let mut stale_30d_count = 0usize;
            let mut oldest_days = 0i64;

            for ch in children {
                if cancel.is_cancelled() || ch.is_reparse_point || ch.is_cloud_placeholder {
                    continue;
                }
                let tpath = tasks_dir.join(&ch.name);
                let (sz, mtime_s) = if ch.is_dir {
                    let st = fast_dir_stats_with_workers(
                        &tpath,
                        Some(AUX_SCAN_MAX_ENTRIES),
                        false,
                        2,
                        cancel,
                    );
                    (st.allocated_bytes.max(st.logical_bytes), st.latest_mtime_s)
                } else {
                    (ch.allocated_size.max(ch.logical_size), ch.last_write_s)
                };
                if sz == 0 {
                    continue;
                }
                task_count += 1;
                total_bytes = total_bytes.saturating_add(sz);
                let age_days = if mtime_s > 0 {
                    (now_s - mtime_s).max(0) / 86_400
                } else {
                    0
                };
                oldest_days = oldest_days.max(age_days);
                if age_days >= 30 {
                    stale_30d_count += 1;
                    stale_30d_bytes = stale_30d_bytes.saturating_add(sz);
                }
            }

            if total_bytes == 0 {
                continue;
            }

            let ide_slug = ide.to_ascii_lowercase().replace(' ', "_");
            let mut warnings = vec![BilingualWarning::new(
                "shadow_git_review_required",
                "Shadow Git tasks contain agent checkpoints and conversation history; review by age before pruning.",
                "影子 Git 任务目录包含 Agent 检查点与会话历史，默认标记为 review，请按天数复核后再清理。",
            )];
            if stale_30d_count > 0 {
                warnings.push(BilingualWarning::new(
                    "shadow_git_stale_30d",
                    format!(
                        "{stale_30d_count} task folder(s) are older than 30 days ({}).",
                        fmt_bytes_human(stale_30d_bytes)
                    ),
                    format!(
                        "其中 {stale_30d_count} 个任务目录已超过 30 天未更新（{}）。",
                        fmt_bytes_human(stale_30d_bytes)
                    ),
                ));
            }

            out.push(AiStorageItem {
                id: format!("ai_storage:{kind}:{ide_slug}"),
                kind: kind.to_string(),
                label_en: format!("{ide} · {name_en}"),
                label_zh: format!("{ide} · {name_zh}"),
                summary_en: format!(
                    "{} across {} task(s) (oldest {}d; {} older than 30d)",
                    fmt_bytes_human(total_bytes),
                    task_count,
                    oldest_days,
                    fmt_bytes_human(stale_30d_bytes)
                ),
                summary_zh: format!(
                    "共 {} 个任务占用 {}（最久 {} 天；超 30 天占 {}）",
                    task_count,
                    fmt_bytes_human(total_bytes),
                    oldest_days,
                    fmt_bytes_human(stale_30d_bytes)
                ),
                path: Some(tasks_dir.to_string_lossy().into_owned()),
                bytes: total_bytes,
                reclaimable_bytes: 0, // Strictly review tier — never auto-selected!
                tier: "review".to_string(),
                action_kind: "review_only".to_string(),
                default_checked: false,
                stale_days: Some(oldest_days),
                warnings,
            });
        }
    }

    out.sort_by(|a, b| b.bytes.cmp(&a.bytes));
    out
}

// ============================================================================
// 3. Cursor / VS Code `state.vscdb` Read-Only Anatomy + 4-Gate Lossless VACUUM INTO
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VscdbKvPrefixStat {
    pub table_name: String,
    pub prefix: String,
    pub row_count: u64,
    pub value_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VscdbAudit {
    pub id: String,
    pub kind: String,
    pub label_en: String,
    pub label_zh: String,
    pub summary_en: String,
    pub summary_zh: String,
    pub ide_name: String,
    pub db_path: String,
    pub bytes: u64,
    pub reclaimable_bytes: u64,
    pub tier: String,
    pub db_bytes: u64,
    pub wal_bytes: u64,
    pub shm_bytes: u64,
    pub backup_path: Option<String>,
    pub backup_bytes: u64,
    pub page_size: u64,
    pub page_count: u64,
    pub freelist_count: u64,
    pub freelist_bytes: u64,
    pub bloat_ratio: f64,
    pub top_kv_prefixes: Vec<VscdbKvPrefixStat>,
    pub kv_stats_partial: bool,
    pub warnings: Vec<BilingualWarning>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VscdbGateReport {
    pub cloud_ok: bool,
    pub lock_free_ok: bool,
    pub disk_space_ok: bool,
    pub backup_and_verify_ok: bool,
    pub blocking_processes: Vec<String>,
    pub required_free_bytes: u64,
    pub available_free_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VscdbCompactOptions {
    /// If true, attempts moving the pre-compaction rollback copy into Windows Recycle Bin
    /// (falling back to keeping `.atlas-rollback` if Recycle Bin declines). Defaults to false
    /// so `.atlas-rollback` is deterministically retained in the working directory for instant rollback.
    pub move_rollback_to_recycle_bin: bool,
    /// Minimum free space ratio required on the staging drive relative to DB size (enforced >= 1.35).
    pub required_space_multiplier: f64,
    /// Optional additional free-space headroom in bytes.
    pub min_extra_free_bytes: u64,
}

impl Default for VscdbCompactOptions {
    fn default() -> Self {
        Self {
            move_rollback_to_recycle_bin: false,
            required_space_multiplier: DEFAULT_COMPACT_SPACE_MULTIPLIER,
            min_extra_free_bytes: 0,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VscdbCompactOutcome {
    pub ok: bool,
    pub db_path: String,
    pub staging_dir: String,
    pub before_bytes: u64,
    pub after_bytes: u64,
    pub freed_bytes: u64,
    pub integrity_check_ok: bool,
    pub backup_verified: bool,
    pub verified_table_count: usize,
    pub verified_total_rows: u64,
    pub original_disposition: String, // "rollback_file" | "recycle_bin"
    pub rollback_path: Option<String>,
    pub gates: VscdbGateReport,
    pub message_en: String,
    pub message_zh: String,
}

fn discover_ide_vscdb_targets(roaming_appdata: Option<&Path>) -> Vec<(String, PathBuf)> {
    let Some(roaming) = roaming_appdata else {
        return Vec::new();
    };
    let candidates = [
        ("Cursor", roaming.join("Cursor").join("User").join("globalStorage").join("state.vscdb")),
        ("VS Code", roaming.join("Code").join("User").join("globalStorage").join("state.vscdb")),
        (
            "VS Code Insiders",
            roaming
                .join("Code - Insiders")
                .join("User")
                .join("globalStorage")
                .join("state.vscdb"),
        ),
        (
            "Windsurf",
            roaming
                .join("Windsurf")
                .join("User")
                .join("globalStorage")
                .join("state.vscdb"),
        ),
    ];
    candidates
        .into_iter()
        .filter(|(_, p)| p.is_file())
        .map(|(name, p)| (name.to_string(), p))
        .collect()
}

fn file_size_if_present(path: &Path) -> u64 {
    let p = probe_location(path, false);
    if p.state != LocationState::Present || p.is_dir || p.is_cloud_placeholder || p.is_reparse_point
    {
        return 0;
    }
    std::fs::metadata(path).map(|m| m.len()).unwrap_or(0)
}

/// Fail-closed sidecar inspection (`-wal`, `-shm`, `-journal`, and stashed rollback sidecars).
/// Returns `Ok(None)` ONLY when the path is definitively absent (`LocationState::Missing`),
/// `Ok(Some(len))` when it is a plain local regular file, and `Err(...)` for ANY probe/stat
/// error, inaccessible/offline/unresolved state, directory, reparse point, or cloud placeholder (P0-01).
fn checked_sidecar_size(path: &Path, label: &str) -> Result<Option<u64>> {
    let probe = probe_location(path, false);
    match probe.state {
        LocationState::Missing => Ok(None),
        LocationState::Present => {
            if probe.is_dir || probe.is_reparse_point || probe.is_cloud_placeholder {
                return Err(AtlasError::Platform(format!(
                    "Gate 2 blocked: unexpected {label} sidecar type (dir={}, reparse={}, cloud={}) at {}",
                    probe.is_dir,
                    probe.is_reparse_point,
                    probe.is_cloud_placeholder,
                    path.display()
                )));
            }
            let meta = std::fs::symlink_metadata(path).map_err(|e| {
                AtlasError::Platform(format!(
                    "Gate 2 blocked: unable to stat {label} sidecar at {}: {e}",
                    path.display()
                ))
            })?;
            Ok(Some(meta.len()))
        }
        other => Err(AtlasError::Platform(format!(
            "Gate 2 blocked: unable to verify {label} sidecar state ({other:?}) at {}",
            path.display()
        ))),
    }
}

fn ensure_sidecar_empty_or_absent(path: &Path, label: &str) -> Result<()> {
    match checked_sidecar_size(path, label)? {
        None | Some(0) => Ok(()),
        Some(bytes) => Err(AtlasError::Platform(format!(
            "Gate 2 blocked: non-empty {label} sidecar ({bytes} bytes) detected at {}; aborted safely.",
            path.display()
        ))),
    }
}

fn quote_sqlite_ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

/// Read-only inspection of a Cursor / VS Code `state.vscdb` database using `sniff::sqlite_ro`.
/// Reports total size, `freelist_count * page_size` dead space, Top KV prefix stats
/// (`cursorDiskKV` / `ItemTable`), and any redundant `state.vscdb.backup`.
pub fn inspect_state_vscdb_readonly(
    ide_name: &str,
    db_path: &Path,
    cancel: &CancellationToken,
) -> Result<VscdbAudit> {
    let db_owned = norm_fs_path(db_path);
    let db_path = db_owned.as_path();
    ensure_sqlite_and_sidecars_not_cloud_offline(db_path)?;

    let db_bytes = file_size_if_present(db_path);
    let wal_bytes = file_size_if_present(&append_os_suffix(db_path, "-wal"));
    let shm_bytes = file_size_if_present(&append_os_suffix(db_path, "-shm"));
    let backup_candidate = append_os_suffix(db_path, ".backup");
    let backup_bytes = file_size_if_present(&backup_candidate);
    let backup_path = if backup_bytes > 0 {
        Some(backup_candidate.to_string_lossy().into_owned())
    } else {
        None
    };

    let mut page_size = 0u64;
    let mut page_count = 0u64;
    let mut freelist_count = 0u64;
    let mut top_kv_prefixes: Vec<VscdbKvPrefixStat> = Vec::new();
    let mut kv_stats_partial = false;
    let mut warnings: Vec<BilingualWarning> = Vec::new();

    read_live_sqlite(db_path, cancel, |conn| {
        page_size = conn
            .query_row("PRAGMA page_size;", [], |r| r.get::<_, i64>(0))
            .unwrap_or(0)
            .max(0) as u64;
        page_count = conn
            .query_row("PRAGMA page_count;", [], |r| r.get::<_, i64>(0))
            .unwrap_or(0)
            .max(0) as u64;
        freelist_count = conn
            .query_row("PRAGMA freelist_count;", [], |r| r.get::<_, i64>(0))
            .unwrap_or(0)
            .max(0) as u64;

        let tables: HashSet<String> = {
            let mut stmt = conn.prepare(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT GLOB 'sqlite_*'",
            )?;
            let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
            rows.flatten().collect()
        };

        // Guard huge 50GB+ DB scans with a bounded interrupt watchdog using rusqlite's built-in InterruptHandle.
        let interrupt_handle = conn.get_interrupt_handle();
        let done_flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let timed_out_flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let done_c = std::sync::Arc::clone(&done_flag);
        let timed_out_c = std::sync::Arc::clone(&timed_out_flag);
        let cancel_c = cancel.clone();
        let watchdog = std::thread::spawn(move || {
            let deadline = Instant::now() + KV_SCAN_BUDGET;
            while !done_c.load(std::sync::atomic::Ordering::Relaxed) {
                if cancel_c.is_cancelled() || Instant::now() >= deadline {
                    timed_out_c.store(true, std::sync::atomic::Ordering::Relaxed);
                    interrupt_handle.interrupt();
                    break;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
        });

        let mut kv_queries: Vec<(&str, &str)> = Vec::new();
        if tables.contains("cursorDiskKV") {
            kv_queries.push((
                "cursorDiskKV",
                "SELECT CASE WHEN instr(key, ':') > 0 THEN substr(key, 1, instr(key, ':') - 1) ELSE key END AS prefix,
                        COUNT(*) AS cnt,
                        COALESCE(SUM(LENGTH(CAST(value AS BLOB))), 0) AS bytes
                 FROM cursorDiskKV
                 GROUP BY prefix
                 ORDER BY bytes DESC
                 LIMIT 12",
            ));
        }
        if tables.contains("ItemTable") {
            kv_queries.push((
                "ItemTable",
                "SELECT CASE
                            WHEN instr(key, ':') > 0 THEN substr(key, 1, instr(key, ':') - 1)
                            WHEN instr(key, '.') > 0 THEN substr(key, 1, instr(key, '.') - 1)
                            ELSE key
                        END AS prefix,
                        COUNT(*) AS cnt,
                        COALESCE(SUM(LENGTH(CAST(value AS BLOB))), 0) AS bytes
                 FROM ItemTable
                 GROUP BY prefix
                 ORDER BY bytes DESC
                 LIMIT 12",
            ));
        }

        for (tbl, sql) in kv_queries {
            if timed_out_flag.load(std::sync::atomic::Ordering::Relaxed) || cancel.is_cancelled() {
                kv_stats_partial = true;
                break;
            }
            match conn.prepare(sql) {
                Ok(mut stmt) => match stmt.query_map([], |r| {
                    Ok(VscdbKvPrefixStat {
                        table_name: tbl.to_string(),
                        prefix: r.get::<_, String>(0)?,
                        row_count: r.get::<_, i64>(1)?.max(0) as u64,
                        value_bytes: r.get::<_, i64>(2)?.max(0) as u64,
                    })
                }) {
                    Ok(iter) => {
                        for row in iter {
                            match row {
                                Ok(stat) => top_kv_prefixes.push(stat),
                                Err(_) => {
                                    kv_stats_partial = true;
                                    break;
                                }
                            }
                        }
                    }
                    Err(_) => {
                        kv_stats_partial = true;
                    }
                },
                Err(_) => {
                    kv_stats_partial = true;
                }
            }
        }

        done_flag.store(true, std::sync::atomic::Ordering::Relaxed);
        let _ = watchdog.join();
        Ok(())
    })?;

    top_kv_prefixes.sort_by(|a, b| b.value_bytes.cmp(&a.value_bytes));
    top_kv_prefixes.truncate(12);

    let freelist_bytes = freelist_count.saturating_mul(page_size);
    let db_plus_wal = db_bytes
        .saturating_add(wal_bytes)
        .saturating_add(shm_bytes);
    let total_bytes = db_plus_wal.saturating_add(backup_bytes);
    let compact_reclaimable = freelist_bytes.saturating_add(wal_bytes);
    let reclaimable_bytes = compact_reclaimable.saturating_add(backup_bytes);
    let bloat_ratio = if db_plus_wal > 0 {
        (compact_reclaimable as f64 / db_plus_wal as f64).min(1.0)
    } else {
        0.0
    };

    if backup_bytes > 0 {
        warnings.push(BilingualWarning::new(
            "vscdb_backup_present",
            format!(
                "Found legacy state.vscdb.backup ({}); safe to remove once the editor is closed.",
                fmt_bytes_human(backup_bytes)
            ),
            format!(
                "发现冗余的 state.vscdb.backup 备份文件（{}），关闭编辑器后可安全清理。",
                fmt_bytes_human(backup_bytes)
            ),
        ));
    }
    if kv_stats_partial {
        warnings.push(BilingualWarning::new(
            "vscdb_kv_scan_bounded",
            "KV prefix scan hit the 2.5s safety budget; freelist and page metrics remain exact.",
            "大库 KV 前缀统计达到 2.5s 安全熔断上限，空洞与页统计仍为精确值。",
        ));
    }
    warnings.push(BilingualWarning::new(
        "vscdb_zero_delete_policy",
        "Lossless VACUUM INTO only reclaims SQLite freelist/WAL slack and NEVER deletes any chat or state rows.",
        "无损 VACUUM INTO 仅回收 SQLite freelist/WAL 空洞，严禁执行任何 DELETE 删除用户数据行。",
    ));

    let ide_slug = ide_name.to_ascii_lowercase().replace(' ', "_");
    let pct = bloat_ratio * 100.0;
    let summary_en = format!(
        "DB {} ({:.1}% dead freelist/WAL = {}); backup {}",
        fmt_bytes_human(db_plus_wal),
        pct,
        fmt_bytes_human(compact_reclaimable),
        fmt_bytes_human(backup_bytes)
    );
    let summary_zh = format!(
        "状态库 {}（空洞/WAL 占 {:.1}% = {}）；多余 .backup 占 {}",
        fmt_bytes_human(db_plus_wal),
        pct,
        fmt_bytes_human(compact_reclaimable),
        fmt_bytes_human(backup_bytes)
    );

    Ok(VscdbAudit {
        id: format!("ai_storage:vscdb:{ide_slug}"),
        kind: "vscdb".to_string(),
        label_en: format!("{ide_name} state.vscdb"),
        label_zh: format!("{ide_name} 状态库 (state.vscdb)"),
        summary_en,
        summary_zh,
        ide_name: ide_name.to_string(),
        db_path: db_path.to_string_lossy().into_owned(),
        bytes: total_bytes,
        reclaimable_bytes,
        tier: if reclaimable_bytes > 0 {
            "safe".to_string()
        } else {
            "readonly".to_string()
        },
        db_bytes,
        wal_bytes,
        shm_bytes,
        backup_path,
        backup_bytes,
        page_size,
        page_count,
        freelist_count,
        freelist_bytes,
        bloat_ratio,
        top_kv_prefixes,
        kv_stats_partial,
        warnings,
    })
}

// --- Win32 Restart Manager (`rstrtmgr.dll`) Dynamic Loader for Gate 2 ---

#[cfg(windows)]
mod restart_manager {
    use super::*;

    const CCH_RM_SESSION_KEY: usize = 32;
    const CCH_RM_MAX_APP_NAME: usize = 255;
    const CCH_RM_MAX_SVC_NAME: usize = 63;

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct RmFileTime {
        low: u32,
        high: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct RmUniqueProcess {
        dw_process_id: u32,
        process_start_time: RmFileTime,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct RmProcessInfo {
        process: RmUniqueProcess,
        str_app_name: [u16; CCH_RM_MAX_APP_NAME + 1],
        str_service_short_name: [u16; CCH_RM_MAX_SVC_NAME + 1],
        application_type: i32,
        app_status: u32,
        ts_session_id: u32,
        b_restartable: i32,
    }

    impl Default for RmProcessInfo {
        fn default() -> Self {
            unsafe { std::mem::zeroed() }
        }
    }

    type RmStartSessionFn =
        unsafe extern "system" fn(*mut u32, u32, *mut u16) -> u32;
    type RmRegisterResourcesFn = unsafe extern "system" fn(
        u32,
        u32,
        *const *const u16,
        u32,
        *const c_void,
        u32,
        *const *const u16,
    ) -> u32;
    type RmGetListFn = unsafe extern "system" fn(
        u32,
        *mut u32,
        *mut u32,
        *mut RmProcessInfo,
        *mut u32,
    ) -> u32;
    type RmEndSessionFn = unsafe extern "system" fn(u32) -> u32;

    struct RmApis {
        start: RmStartSessionFn,
        register: RmRegisterResourcesFn,
        get_list: RmGetListFn,
        end: RmEndSessionFn,
    }

    fn load_rm_apis() -> Option<&'static RmApis> {
        static APIS: OnceLock<Option<RmApis>> = OnceLock::new();
        APIS.get_or_init(|| unsafe {
            let dll_w = to_wide_nul("rstrtmgr.dll");
            let hmod = LoadLibraryExW(
                PCWSTR(dll_w.as_ptr()),
                None,
                LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
            .ok()?;
            let start = GetProcAddress(hmod, PCSTR(b"RmStartSession\0".as_ptr()))?;
            let register = GetProcAddress(hmod, PCSTR(b"RmRegisterResources\0".as_ptr()))?;
            let get_list = GetProcAddress(hmod, PCSTR(b"RmGetList\0".as_ptr()))?;
            let end = GetProcAddress(hmod, PCSTR(b"RmEndSession\0".as_ptr()))?;
            Some(RmApis {
                start: std::mem::transmute::<_, RmStartSessionFn>(start),
                register: std::mem::transmute::<_, RmRegisterResourcesFn>(register),
                get_list: std::mem::transmute::<_, RmGetListFn>(get_list),
                end: std::mem::transmute::<_, RmEndSessionFn>(end),
            })
        })
        .as_ref()
    }

    struct RmSessionGuard {
        handle: u32,
        end_fn: RmEndSessionFn,
    }
    impl Drop for RmSessionGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = (self.end_fn)(self.handle);
            }
        }
    }

    /// Query Win32 Restart Manager for all processes holding handles on `paths`.
    /// Returns `Ok(Vec<String>)` describing locking processes (empty means 0 RM locks).
    pub fn find_locking_processes(paths: &[PathBuf]) -> std::result::Result<Vec<String>, String> {
        let Some(apis) = load_rm_apis() else {
            return Err("rstrtmgr.dll unavailable".to_string());
        };
        let mut session_handle = 0u32;
        let mut session_key = [0u16; CCH_RM_SESSION_KEY + 1];
        let rc = unsafe { (apis.start)(&mut session_handle, 0, session_key.as_mut_ptr()) };
        if rc != 0 {
            return Err(format!("RmStartSession failed with error {rc}"));
        }
        let _guard = RmSessionGuard {
            handle: session_handle,
            end_fn: apis.end,
        };

        // Strip `\\?\` verbatim prefix because Restart Manager prefers standard Win32 paths.
        let wide_paths: Vec<Vec<u16>> = paths
            .iter()
            .map(|p| {
                let raw = p.to_string_lossy().replace('/', "\\");
                let clean = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
                to_wide_nul(clean)
            })
            .collect();
        let ptrs: Vec<*const u16> = wide_paths.iter().map(|w| w.as_ptr()).collect();
        if ptrs.is_empty() {
            return Ok(Vec::new());
        }

        let reg_rc = unsafe {
            (apis.register)(
                session_handle,
                ptrs.len() as u32,
                ptrs.as_ptr(),
                0,
                std::ptr::null(),
                0,
                std::ptr::null(),
            )
        };
        if reg_rc != 0 {
            return Err(format!("RmRegisterResources failed with error {reg_rc}"));
        }

        let mut needed = 0u32;
        let mut count = 0u32;
        let mut reboot_reasons = 0u32;
        let mut infos: Vec<RmProcessInfo> = Vec::new();
        let mut succeeded = false;
        for _attempt in 0..4 {
            let ptr = if infos.is_empty() {
                std::ptr::null_mut()
            } else {
                infos.as_mut_ptr()
            };
            count = infos.len() as u32;
            let list_rc = unsafe {
                (apis.get_list)(
                    session_handle,
                    &mut needed,
                    &mut count,
                    ptr,
                    &mut reboot_reasons,
                )
            };
            if list_rc == 0 {
                succeeded = true;
                break;
            }
            if list_rc == ERROR_MORE_DATA.0 {
                let next_cap = (needed as usize).saturating_add(8).min(4096);
                infos = vec![RmProcessInfo::default(); next_cap];
                continue;
            }
            return Err(format!("RmGetList failed with error {list_rc}"));
        }
        if !succeeded {
            return Err("RmGetList exceeded ERROR_MORE_DATA retries".to_string());
        }

        let mut holders = Vec::new();
        for info in infos.iter().take(count as usize) {
            let len = info
                .str_app_name
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(info.str_app_name.len());
            let name = String::from_utf16_lossy(&info.str_app_name[..len]);
            holders.push(format!(
                "{} (PID {})",
                if name.is_empty() { "unknown" } else { &name },
                info.process.dw_process_id
            ));
        }
        Ok(holders)
    }
}

#[cfg(windows)]
fn running_ide_processes_matching(db_path: &Path) -> std::result::Result<Vec<String>, String> {
    let norm = norm_cache_path_key(&db_path.to_string_lossy());
    let target_exe: Option<&str> = if norm.contains(r"\cursor\user\") {
        Some("cursor.exe")
    } else if norm.contains(r"\code - insiders\user\") {
        Some("code - insiders.exe")
    } else if norm.contains(r"\code\user\") {
        Some("code.exe")
    } else if norm.contains(r"\windsurf\user\") {
        Some("windsurf.exe")
    } else {
        None
    };
    let Some(expected_exe) = target_exe else {
        return Ok(Vec::new());
    };

    let mut matches = Vec::new();
    let snap = match unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) } {
        Ok(h) if !h.is_invalid() && h != INVALID_HANDLE_VALUE => h,
        _ => return Err("CreateToolhelp32Snapshot failed (fail-closed)".to_string()),
    };
    let mut entry = PROCESSENTRY32W {
        dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    if unsafe { Process32FirstW(snap, &mut entry) }.is_ok() {
        loop {
            let len = entry
                .szExeFile
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(entry.szExeFile.len());
            let exe = String::from_utf16_lossy(&entry.szExeFile[..len]);
            if exe.eq_ignore_ascii_case(expected_exe) {
                matches.push(format!("{exe} (PID {})", entry.th32ProcessID));
            }
            if unsafe { Process32NextW(snap, &mut entry) }.is_err() {
                break;
            }
        }
    }
    unsafe {
        let _ = CloseHandle(snap);
    }
    Ok(matches)
}

#[cfg(not(windows))]
fn running_ide_processes_matching(_db_path: &Path) -> std::result::Result<Vec<String>, String> {
    Ok(Vec::new())
}

/// Gate 2 combined check (Fail-Closed): Restart Manager + IDE process check + Win32 exclusive open probe
/// across `state.vscdb`, `-wal`, `-shm`, and `-journal`.
fn check_vscdb_zero_locks(db_path: &Path) -> Vec<String> {
    let mut files_to_check = vec![db_path.to_path_buf()];
    for suffix in ["-wal", "-shm", "-journal"] {
        let sc = append_os_suffix(db_path, suffix);
        let sp = probe_location(&sc, false);
        if sp.state != LocationState::Missing {
            files_to_check.push(sc);
        }
    }

    let mut blockers = Vec::new();

    #[cfg(windows)]
    {
        match restart_manager::find_locking_processes(&files_to_check) {
            Ok(rm_holders) => blockers.extend(rm_holders),
            Err(e) => blockers.push(format!("RestartManager check inconclusive: {e}")),
        }
    }

    // Check matching IDE process only when db_path lives under a known IDE User directory (fail-closed!).
    match running_ide_processes_matching(db_path) {
        Ok(procs) => {
            for p in procs {
                if !blockers.contains(&p) {
                    blockers.push(p);
                }
            }
        }
        Err(e) => blockers.push(format!("IDE process check inconclusive: {e}")),
    }

    // Defense-in-depth exclusive RW handle probe (catches any in-process or non-RM open handle!).
    #[cfg(windows)]
    {
        for f in &files_to_check {
            let wide = to_win32_wide_path(f);
            let h = unsafe {
                CreateFileW(
                    PCWSTR(wide.as_ptr()),
                    (FILE_GENERIC_READ | FILE_GENERIC_WRITE).0,
                    FILE_SHARE_MODE(0),
                    None,
                    OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                    None,
                )
            };
            match h {
                Ok(handle) if !handle.is_invalid() && handle != INVALID_HANDLE_VALUE => unsafe {
                    let _ = CloseHandle(handle);
                },
                _ => {
                    let msg = format!(
                        "exclusive handle lock on {}",
                        f.file_name()
                            .map(|n| n.to_string_lossy().into_owned())
                            .unwrap_or_else(|| "state.vscdb".to_string())
                    );
                    if !blockers.contains(&msg) {
                        blockers.push(msg);
                    }
                }
            }
        }
    }

    blockers
}

#[cfg(windows)]
fn get_available_disk_bytes(dir: &Path) -> Result<u64> {
    let raw = dir.to_string_lossy().replace('/', "\\");
    let clean = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
    let wide = to_wide_nul(clean);
    let mut free_avail = 0u64;
    let mut total = 0u64;
    let mut total_free = 0u64;
    unsafe {
        GetDiskFreeSpaceExW(
            PCWSTR(wide.as_ptr()),
            Some(&mut free_avail),
            Some(&mut total),
            Some(&mut total_free),
        )
    }
    .map_err(|e| {
        AtlasError::Platform(format!(
            "GetDiskFreeSpaceExW failed for {}: {e}",
            dir.display()
        ))
    })?;
    Ok(free_avail)
}

#[cfg(not(windows))]
fn get_available_disk_bytes(_dir: &Path) -> Result<u64> {
    Ok(u64::MAX)
}

#[cfg(windows)]
fn resolve_volume_mount_root(path: &Path) -> Option<String> {
    let raw = path.to_string_lossy().replace('/', "\\");
    let clean = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
    let wide = to_wide_nul(clean);
    let mut out = vec![0u16; 512];
    if unsafe { GetVolumePathNameW(PCWSTR(wide.as_ptr()), &mut out) }.is_ok() {
        let len = out.iter().position(|&c| c == 0).unwrap_or(out.len());
        let s = String::from_utf16_lossy(&out[..len]).to_ascii_lowercase();
        if !s.is_empty() {
            return Some(s);
        }
    }
    None
}

#[cfg(not(windows))]
fn resolve_volume_mount_root(_path: &Path) -> Option<String> {
    None
}

fn sha256_file_digest(path: &Path) -> Result<[u8; 32]> {
    let mut f = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().into())
}

fn copy_and_sync_exclusive(src: &Path, dst: &Path) -> Result<[u8; 32]> {
    use std::io::Write;
    let mut reader = File::open(src)?;
    let mut writer = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dst)?;
    let mut buf = [0u8; 64 * 1024];
    let copy_res: std::io::Result<()> = (|| {
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            writer.write_all(&buf[..n])?;
        }
        writer.sync_all()?;
        Ok(())
    })();
    drop(writer);
    if let Err(e) = copy_res {
        let _ = std::fs::remove_file(dst);
        return Err(AtlasError::Io(e));
    }
    // Re-read the persisted destination file from disk to verify actual stored bytes (P1-09)!
    sha256_file_digest(dst).inspect_err(|_| {
        let _ = std::fs::remove_file(dst);
    })
}

#[cfg(windows)]
fn replace_file_same_volume_atomic(
    replaced: &Path,
    replacement: &Path,
    backup: &Path,
) -> Result<()> {
    let w_replaced = to_win32_wide_path(replaced);
    let w_replacement = to_win32_wide_path(replacement);
    let w_backup = to_win32_wide_path(backup);
    unsafe {
        ReplaceFileW(
            PCWSTR(w_replaced.as_ptr()),
            PCWSTR(w_replacement.as_ptr()),
            PCWSTR(w_backup.as_ptr()),
            REPLACEFILE_IGNORE_MERGE_ERRORS,
            None,
            None,
        )
    }
    .map_err(|e| {
        AtlasError::Platform(format!(
            "ReplaceFileW failed ({} <- {}, backup {}): {e}",
            replaced.display(),
            replacement.display(),
            backup.display()
        ))
    })
}

fn collect_user_table_row_counts(conn: &Connection) -> Result<HashMap<String, u64>> {
    let tables: Vec<String> = {
        let mut stmt = conn.prepare(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT GLOB 'sqlite_*' ORDER BY name",
        )?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        rows.collect::<std::result::Result<Vec<_>, _>>()?
    };
    let mut counts = HashMap::with_capacity(tables.len());
    for tbl in tables {
        let sql = format!("SELECT COUNT(*) FROM {}", quote_sqlite_ident(&tbl));
        let cnt: i64 = conn.query_row(&sql, [], |r| r.get(0))?;
        counts.insert(tbl, cnt.max(0) as u64);
    }
    Ok(counts)
}

fn verify_sqlite_integrity_ok(db_path: &Path) -> Result<bool> {
    let conn = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    let mut stmt = conn.prepare("PRAGMA integrity_check;")?;
    let rows: Vec<String> = stmt
        .query_map([], |r| r.get::<_, String>(0))?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    Ok(rows.len() == 1 && rows[0].eq_ignore_ascii_case("ok"))
}

/// Core Gate 1 path validator for `state.vscdb` compaction (enforced at kernel boundary, not only UI/CLI).
/// Reuses `validate_supported_delete_path_syntax` to avoid UTF-8 slice panics and enforce strict absolute
/// local drive paths (P1-10).
fn validate_vscdb_target_path(db_path: &Path) -> Result<()> {
    let raw = db_path.to_string_lossy();
    if raw.trim().is_empty() || raw.contains('\0') {
        return Err(AtlasError::InvalidArgument(
            "state.vscdb 路径为空或包含非法 NUL 字节".to_string(),
        ));
    }
    if is_wsl_unc_lexical(&raw) {
        return Err(AtlasError::InvalidArgument(
            "拒绝压缩 WSL UNC 路径上的数据库（零唤醒红线）".to_string(),
        ));
    }
    if db_path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(AtlasError::InvalidArgument(
            "拒绝包含父目录穿越 (`..`) 的数据库路径".to_string(),
        ));
    }
    if let Some(reason) =
        crate::maintenance::whitelist::validate_supported_delete_path_syntax(db_path)
    {
        return Err(AtlasError::InvalidArgument(format!(
            "安全拒绝非法的本地数据库路径（{reason}）：{}",
            db_path.display()
        )));
    }
    let fname = db_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default();
    if !fname.eq_ignore_ascii_case("state.vscdb") {
        return Err(AtlasError::InvalidArgument(format!(
            "安全拒绝：仅允许压缩名为 state.vscdb 的数据库文件（收到：{fname}）"
        )));
    }
    Ok(())
}

/// Re-verify live Ollama manifest DAG before deleting any `ai-ollama-*` blob file (AIS-P0-11).
pub fn reverify_ollama_cleanup_file(path: &Path) -> Result<()> {
    let norm_target = norm_fs_path(path);
    let blobs_dir = norm_target
        .parent()
        .ok_or_else(|| AtlasError::InvalidArgument("missing blobs parent dir".to_string()))?;
    if !blobs_dir
        .file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case("blobs"))
    {
        return Err(AtlasError::InvalidArgument(
            "target is not inside an Ollama blobs directory".to_string(),
        ));
    }
    let root = blobs_dir
        .parent()
        .ok_or_else(|| AtlasError::InvalidArgument("missing Ollama models root".to_string()))?;
    let audit = scan_ollama_root(root, "reverify", &CancellationToken::new());
    let target_key = norm_cache_path_key(&norm_target.to_string_lossy());
    let is_safe_partial = audit.partial_blobs.iter().any(|b| {
        !b.is_locked
            && b.tier == "safe"
            && norm_cache_path_key(&b.path) == target_key
    });
    if is_safe_partial {
        return Ok(());
    }
    if !audit.dag_complete {
        return Err(AtlasError::InvalidArgument(
            "Ollama DAG incomplete (fail-closed)".to_string(),
        ));
    }
    let is_safe_orphan = audit.orphan_blobs.iter().any(|b| {
        !b.is_locked
            && b.tier == "safe"
            && norm_cache_path_key(&b.path) == target_key
    });
    if is_safe_orphan {
        Ok(())
    } else {
        Err(AtlasError::InvalidArgument(
            "blob is now referenced by an active manifest or locked".to_string(),
        ))
    }
}

/// Lossless 4-gate `VACUUM INTO` compaction for Cursor / VS Code `state.vscdb`.
///
/// **STRICT GUARANTEES**:
/// - NEVER executes `DELETE` on any user table row (zero row loss, verified by exact per-table `COUNT(*)` parity).
/// - Gate 1: Core `state.vscdb` filename/path boundary, single-hardlink, non-reparse & cloud placeholder checks.
/// - Gate 2: Fail-closed Win32 Restart Manager (`rstrtmgr.dll`) + IDE process + exclusive handle probe (NEVER kills IDE).
/// - Gate 3: Real volume free-space check on BOTH staging volume and target volume.
/// - Gate 4: Bounded stepped `rusqlite::backup` + `VACUUM INTO` + `PRAGMA integrity_check` + exact row parity +
///   SHA-256 verified target-volume staging + crash-safe `ReplaceFileW` swap with verified rollback.
pub fn compact_state_vscdb_safe(
    db_path: &Path,
    optional_temp_dir: Option<&Path>,
) -> Result<VscdbCompactOutcome> {
    compact_state_vscdb_with_options(db_path, optional_temp_dir, &VscdbCompactOptions::default())
}

/// Configurable variant of `compact_state_vscdb_safe` supporting Recycle Bin archival and custom headroom checks.
pub fn compact_state_vscdb_with_options(
    db_path: &Path,
    optional_temp_dir: Option<&Path>,
    options: &VscdbCompactOptions,
) -> Result<VscdbCompactOutcome> {
    compact_state_vscdb_with_options_inner(
        db_path,
        optional_temp_dir,
        options,
        #[cfg(test)]
        None,
    )
}

#[cfg(test)]
type CompactStageHook<'a> = &'a dyn Fn(&str, &Path, &Path, &Path, &Path);

fn compact_state_vscdb_with_options_inner(
    db_path: &Path,
    optional_temp_dir: Option<&Path>,
    options: &VscdbCompactOptions,
    #[cfg(test)] test_hook: Option<CompactStageHook<'_>>,
) -> Result<VscdbCompactOutcome> {
    validate_vscdb_target_path(db_path)?;
    let db_owned = norm_fs_path(db_path);
    let db_path = db_owned.as_path();
    let temp_owned = optional_temp_dir.map(norm_fs_path);
    let optional_temp_dir = temp_owned.as_deref();
    let mut gates = VscdbGateReport {
        cloud_ok: false,
        lock_free_ok: false,
        disk_space_ok: false,
        backup_and_verify_ok: false,
        blocking_processes: Vec::new(),
        required_free_bytes: 0,
        available_free_bytes: 0,
    };

    // Gate 1: Cloud placeholder, local non-reparse, single-link checks on DB + sidecars + staging dir.
    ensure_sqlite_and_sidecars_not_cloud_offline(db_path)?;
    let main_probe = probe_location(db_path, false);
    if main_probe.is_reparse_point || main_probe.is_symlink_or_junction || main_probe.is_dir {
        return Err(AtlasError::InvalidArgument(format!(
            "refusing to compact reparse point or directory: {}",
            db_path.display()
        )));
    }
    // Fail-closed hardlink check: MUST explicitly obtain FileStandardInfo and confirm single link (P1-10)!
    let std_info = read_file_standard_info(db_path)
        .map_err(|e| {
            AtlasError::Platform(format!(
                "refusing to compact state.vscdb: unable to verify hardlink count ({e})"
            ))
        })?
        .ok_or_else(|| {
            AtlasError::Platform(
                "refusing to compact state.vscdb: FileStandardInfo unavailable (fail-closed)"
                    .to_string(),
            )
        })?;
    if std_info.number_of_links != 1 {
        return Err(AtlasError::InvalidArgument(format!(
            "refusing to compact multi-hardlink state.vscdb (links={})",
            std_info.number_of_links
        )));
    }
    let db_dir = db_path
        .parent()
        .ok_or_else(|| AtlasError::InvalidArgument("db_path has no parent directory".to_string()))?;

    let staging_dir: PathBuf = match optional_temp_dir {
        Some(custom) => {
            let custom_raw = custom.to_string_lossy();
            if is_wsl_unc_lexical(&custom_raw)
                || custom_raw.starts_with(r"\\")
                || custom
                    .components()
                    .any(|c| matches!(c, std::path::Component::ParentDir))
            {
                return Err(AtlasError::InvalidArgument(format!(
                    "unsafe or non-local temp staging dir: {}",
                    custom.display()
                )));
            }
            // Validate existing parent / dir BEFORE creating anything (AIS-P0-6).
            if custom.exists() {
                let sp = probe_location(custom, false);
                if sp.state != LocationState::Present
                    || !sp.is_dir
                    || sp.is_cloud_placeholder
                    || sp.is_reparse_point
                {
                    return Err(AtlasError::InvalidArgument(format!(
                        "unsafe or non-local temp staging dir: {}",
                        custom.display()
                    )));
                }
            } else {
                if let Some(anc) = custom.ancestors().find(|a| a.exists()) {
                    let ap = probe_location(anc, false);
                    if ap.is_reparse_point || ap.is_cloud_placeholder || !ap.is_dir {
                        return Err(AtlasError::InvalidArgument(format!(
                            "unsafe temp staging dir ancestor: {}",
                            anc.display()
                        )));
                    }
                }
                std::fs::create_dir_all(custom)?;
            }
            custom.to_path_buf()
        }
        None => db_dir.to_path_buf(),
    };
    gates.cloud_ok = true;

    let wal_path = append_os_suffix(db_path, "-wal");
    let shm_path = append_os_suffix(db_path, "-shm");
    let journal_path = append_os_suffix(db_path, "-journal");
    if probe_location(&journal_path, false).state != LocationState::Missing {
        return Err(AtlasError::Platform(
            "Gate 2 blocked: hot rollback journal (-journal) detected; open and close the editor cleanly before compacting.".to_string(),
        ));
    }
    let before_bytes = file_size_if_present(db_path)
        .saturating_add(file_size_if_present(&wal_path))
        .saturating_add(file_size_if_present(&shm_path));

    // Gate 2: Fail-closed Restart Manager + IDE process + exclusive handle probe (NEVER kills IDE!).
    let blockers = check_vscdb_zero_locks(db_path);
    if !blockers.is_empty() {
        gates.blocking_processes = blockers.clone();
        return Err(AtlasError::Platform(format!(
            "Gate 2 blocked: database is locked by active process(es) [{}]. Close the editor completely before compacting (RepoAstra never force-kills editors). / 门禁 2 拦截：检测到进程锁定 [{}]，请先完全退出编辑器（绝不强杀）。",
            blockers.join(", "),
            blockers.join(", ")
        )));
    }
    gates.lock_free_ok = true;

    // Gate 3: Free disk space on staging volume (and target volume when cross-volume!).
    let mult = options
        .required_space_multiplier
        .max(DEFAULT_COMPACT_SPACE_MULTIPLIER);
    let required_bytes = ((before_bytes as f64) * mult).ceil().max(0.0) as u64;
    let required_bytes = required_bytes.saturating_add(options.min_extra_free_bytes);
    let available_bytes = get_available_disk_bytes(&staging_dir)?;
    gates.required_free_bytes = required_bytes;
    gates.available_free_bytes = available_bytes;
    if available_bytes < required_bytes {
        return Err(AtlasError::Platform(format!(
            "Gate 3 blocked: insufficient free space on staging volume ({}) — need {}, available {}. Pass an alternate temp dir on another drive (e.g. D:\\) to break C:-full deadlock. / 门禁 3 拦截：目标盘剩余空间不足（需要 {}，当前可用 {}），可指定 D 盘临时目录中转。",
            staging_dir.display(),
            fmt_bytes_human(required_bytes),
            fmt_bytes_human(available_bytes),
            fmt_bytes_human(required_bytes),
            fmt_bytes_human(available_bytes),
        )));
    }

    let same_volume = match (
        resolve_volume_mount_root(&staging_dir),
        resolve_volume_mount_root(db_dir),
    ) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    };
    gates.disk_space_ok = true;

    // Gate 4: Exclusive full-UUID staging workspace + bounded `rusqlite::backup` + `VACUUM INTO`
    //         + `PRAGMA integrity_check` + exact table row-count parity + SHA-256 verified
    //         target-volume staging + crash-safe `ReplaceFileW` swap.
    let full_uuid = uuid::Uuid::new_v4().simple().to_string();
    let file_name = db_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "state.vscdb".to_string());

    let work_dir = staging_dir.join(format!(".atlas-vscdb-work-{full_uuid}"));
    std::fs::create_dir(&work_dir)?;
    let backup_path = work_dir.join(format!("{file_name}.backup.sqlite"));
    let compact_tmp_path = work_dir.join(format!("{file_name}.compact.sqlite"));

    let cleanup_work_dir = || {
        let _ = std::fs::remove_file(&backup_path);
        let _ = std::fs::remove_file(&compact_tmp_path);
        let _ = std::fs::remove_dir(&work_dir);
    };

    // Step 4a-pre: Flush any pending WAL frames cleanly into `state.vscdb` BEFORE acquiring
    // our Win32 write-exclusion handle so the database is in a clean quiescent state (P0-01)!
    {
        let ck_conn = Connection::open_with_flags(
            db_path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .inspect_err(|_| cleanup_work_dir())?;
        ck_conn
            .busy_timeout(Duration::from_millis(3000))
            .inspect_err(|_| cleanup_work_dir())?;
        let (busy, log_frames, ckpt_frames) = ck_conn
            .query_row("PRAGMA wal_checkpoint(TRUNCATE);", [], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                ))
            })
            .map_err(|e| {
                cleanup_work_dir();
                AtlasError::Platform(format!(
                    "Gate 2 blocked: PRAGMA wal_checkpoint(TRUNCATE) failed: {e}"
                ))
            })?;
        if busy != 0 || (log_frames > 0 && ckpt_frames < log_frames) {
            cleanup_work_dir();
            return Err(AtlasError::Platform(format!(
                "Gate 2 blocked: active WAL reader/writer prevented clean wal_checkpoint(TRUNCATE) (busy={busy}, log={log_frames}, checkpointed={ckpt_frames})."
            )));
        }
    }

    // Hold a Win32 write-exclusion handle (`FILE_SHARE_READ` ONLY — blocks all concurrent writers
    // and renames/deletes across the OS while allowing our read-only backup + VACUUM INTO!) (P0-01).
    #[cfg(windows)]
    let write_excl_guard: File = {
        use std::os::windows::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0x0000_0001) // FILE_SHARE_READ only (no WRITE / no DELETE)
            .open(db_path)
            .map_err(|e| {
                cleanup_work_dir();
                AtlasError::Platform(format!(
                    "Gate 2 blocked: unable to acquire write-exclusion handle on state.vscdb (concurrent writer active): {e}"
                ))
            })?
    };

    // Ensure no non-empty or unverifiable WAL/rollback journal remains once write-exclusion is held (P0-01).
    let journal_path = append_os_suffix(db_path, "-journal");
    if let Err(e) = ensure_sidecar_empty_or_absent(&wal_path, "WAL")
        .and_then(|()| ensure_sidecar_empty_or_absent(&journal_path, "journal"))
    {
        #[cfg(windows)]
        drop(write_excl_guard);
        cleanup_work_dir();
        return Err(e);
    }

    // Cryptographic SHA-256 fingerprint of the EXACT source database bytes we are backing up & compacting (P0-01)!
    let pre_src_sha256 = sha256_file_digest(db_path).inspect_err(|_| cleanup_work_dir())?;

    let (src_table_counts, backup_verified) =
        (|| -> Result<(HashMap<String, u64>, bool)> {
            let src_conn = Connection::open_with_flags(
                db_path,
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )?;
            src_conn.busy_timeout(Duration::from_millis(3000))?;

            // 4a. Bounded stepped backup via `rusqlite::backup::Backup` (60s finite deadline, AIS-P1-7).
            {
                let mut dst_backup = Connection::open_with_flags(
                    &backup_path,
                    OpenFlags::SQLITE_OPEN_READ_WRITE
                        | OpenFlags::SQLITE_OPEN_CREATE
                        | OpenFlags::SQLITE_OPEN_NO_MUTEX,
                )?;
                let backup = rusqlite::backup::Backup::new(&src_conn, &mut dst_backup)?;
                let deadline = Instant::now() + Duration::from_secs(60);
                let mut no_progress_steps = 0usize;
                let mut last_remaining = i32::MAX;
                loop {
                    match backup.step(256)? {
                        rusqlite::backup::StepResult::Done => break,
                        rusqlite::backup::StepResult::More => {
                            let rem = backup.progress().remaining;
                            if rem >= last_remaining {
                                no_progress_steps += 1;
                            } else {
                                no_progress_steps = 0;
                                last_remaining = rem;
                            }
                        }
                        rusqlite::backup::StepResult::Busy | rusqlite::backup::StepResult::Locked => {
                            no_progress_steps += 1;
                            std::thread::sleep(Duration::from_millis(10));
                        }
                        _ => {
                            no_progress_steps += 1;
                            std::thread::sleep(Duration::from_millis(10));
                        }
                    }
                    if Instant::now() >= deadline || no_progress_steps > 200 {
                        return Err(AtlasError::Platform(
                            "Gate 4 blocked: sqlite backup exceeded bounded time/progress budget"
                                .to_string(),
                        ));
                    }
                }
            }
            let backup_ok = verify_sqlite_integrity_ok(&backup_path)?;
            if !backup_ok {
                return Err(AtlasError::Platform(
                    "Gate 4 blocked: rusqlite::backup snapshot failed PRAGMA integrity_check"
                        .to_string(),
                ));
            }

            // 4b. Snapshot exact per-table row counts BEFORE VACUUM INTO.
            let before_counts = collect_user_table_row_counts(&src_conn)?;

            // 4c. Lossless `VACUUM INTO` (reads from immutable write-excluded source DB!).
            let compact_str = compact_tmp_path.to_string_lossy().into_owned();
            src_conn.execute("VACUUM INTO ?1", [&compact_str])?;

            Ok((before_counts, backup_ok))
        })()
        .inspect_err(|_| cleanup_work_dir())?;

    // 4d. Verify compacted output with full `PRAGMA integrity_check` + exact table/row parity + SHA-256!
    let (compact_integrity_ok, verified_total_rows, compact_sha256) = (|| -> Result<(bool, u64, [u8; 32])> {
        let ok = verify_sqlite_integrity_ok(&compact_tmp_path)?;
        if !ok {
            return Ok((false, 0, [0u8; 32]));
        }
        let verify_conn = Connection::open_with_flags(
            &compact_tmp_path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        let after_counts = collect_user_table_row_counts(&verify_conn)?;
        if after_counts != src_table_counts {
            return Err(AtlasError::Platform(format!(
                "Gate 4 blocked: row count mismatch after VACUUM INTO (before={src_table_counts:?}, after={after_counts:?})"
            )));
        }
        let total_rows: u64 = after_counts.values().copied().sum();
        drop(verify_conn);
        let hash = sha256_file_digest(&compact_tmp_path)?;
        Ok((true, total_rows, hash))
    })()
    .inspect_err(|_| cleanup_work_dir())?;

    if !compact_integrity_ok {
        cleanup_work_dir();
        return Err(AtlasError::Platform(
            "Gate 4 blocked: compacted database failed PRAGMA integrity_check".to_string(),
        ));
    }

    // 4e. Stage verified compacted file into `db_dir` BEFORE touching live `state.vscdb` (ZERO missing-DB window!).
    let compact_size = file_size_if_present(&compact_tmp_path);
    if !same_volume {
        let target_avail = get_available_disk_bytes(db_dir).inspect_err(|_| cleanup_work_dir())?;
        let needed_target = compact_size.saturating_add(compact_size / 4).saturating_add(4 * 1024 * 1024);
        if target_avail < needed_target {
            cleanup_work_dir();
            return Err(AtlasError::Platform(format!(
                "Gate 3 blocked: insufficient free space on target volume ({}) for staged replacement (need {}, available {}).",
                db_dir.display(),
                fmt_bytes_human(needed_target),
                fmt_bytes_human(target_avail),
            )));
        }
    }

    let incoming_path = db_dir.join(format!("{file_name}.atlas-incoming-{full_uuid}.tmp"));
    let incoming_hash = copy_and_sync_exclusive(&compact_tmp_path, &incoming_path)
        .inspect_err(|_| cleanup_work_dir())?;
    if incoming_hash != compact_sha256 {
        let _ = std::fs::remove_file(&incoming_path);
        cleanup_work_dir();
        return Err(AtlasError::Platform(
            "Gate 4 blocked: staged replacement SHA-256 mismatch".to_string(),
        ));
    }
    if !verify_sqlite_integrity_ok(&incoming_path).unwrap_or(false) {
        let _ = std::fs::remove_file(&incoming_path);
        cleanup_work_dir();
        return Err(AtlasError::Platform(
            "Gate 4 blocked: target-volume staged replacement failed integrity_check".to_string(),
        ));
    }

    // 4f. Anti-TOCTOU pre-commit re-check:
    // First verify source DB content & WAL/journal stayed 100% unchanged while STILL holding write_excl_guard,
    // then release write_excl_guard and run full Gate 2 zero-lock check immediately before `ReplaceFileW`.
    // Right AFTER `ReplaceFileW`, `sha256_file_digest(&rollback_path) == pre_src_sha256` PLUS fallible
    // empty/absent verification of `rollback_wal`, `wal_path`, and `journal_path` cryptographically
    // verifies zero concurrent mutation occurred in the sub-millisecond swap window! (P0-01)
    let pre_swap_res: Result<()> = ensure_sidecar_empty_or_absent(&wal_path, "pre-swap WAL")
        .and_then(|()| ensure_sidecar_empty_or_absent(&journal_path, "pre-swap journal"))
        .and_then(|()| {
            let cur_hash = sha256_file_digest(db_path)?;
            if cur_hash != pre_src_sha256 {
                return Err(AtlasError::Platform(
                    "Gate 2 TOCTOU blocked: source state.vscdb bytes changed during compaction; aborted safely without overwriting.".to_string(),
                ));
            }
            Ok(())
        });
    #[cfg(windows)]
    drop(write_excl_guard);

    if let Err(e) = pre_swap_res {
        let _ = std::fs::remove_file(&incoming_path);
        cleanup_work_dir();
        return Err(e);
    }

    // 4g. Crash-safe same-volume atomic swap via `ReplaceFileW` into unique full-UUID rollback path!
    // `state.vscdb` stays continuously present on disk with ZERO missing-file window.
    let ts = now_unix_s();
    let rollback_path = db_dir.join(format!("{file_name}.atlas-rollback-{ts}-{full_uuid}"));
    let rollback_wal = append_os_suffix(&rollback_path, "-wal");
    let rollback_shm = append_os_suffix(&rollback_path, "-shm");

    #[cfg(test)]
    if let Some(hook) = test_hook {
        hook(
            "after_write_excl_drop",
            db_path,
            &wal_path,
            &rollback_wal,
            &backup_path,
        );
    }

    let pre_commit_blockers = check_vscdb_zero_locks(db_path);
    if !pre_commit_blockers.is_empty() {
        let _ = std::fs::remove_file(&incoming_path);
        cleanup_work_dir();
        return Err(AtlasError::Platform(format!(
            "Gate 2 pre-commit blocked: lock acquired during compaction [{}]; source DB untouched.",
            pre_commit_blockers.join(", ")
        )));
    }

    // Stash any leftover 0-byte WAL/SHM sidecars fail-closed before atomic swap (P0-01 / P1-09).
    let mut moved_wal = false;
    let mut moved_shm = false;
    match checked_sidecar_size(&wal_path, "pre-swap WAL") {
        Ok(None) => {}
        Ok(Some(0)) => {
            if let Err(e) = std::fs::rename(&wal_path, &rollback_wal) {
                let _ = std::fs::remove_file(&incoming_path);
                cleanup_work_dir();
                return Err(AtlasError::Io(e));
            }
            moved_wal = true;
            // Re-verify the stashed WAL itself is still 0 bytes (catches any writer that appended
            // between `checked_sidecar_size` and `rename`)! (P0-01)
            if let Err(e) = ensure_sidecar_empty_or_absent(&rollback_wal, "stashed rollback WAL") {
                let wal_restored = std::fs::rename(&rollback_wal, &wal_path).is_ok();
                let _ = std::fs::remove_file(&incoming_path);
                if wal_restored && verify_sqlite_integrity_ok(db_path).unwrap_or(false) {
                    cleanup_work_dir();
                    return Err(e);
                }
                return Err(AtlasError::Platform(format!(
                    "{e}; rollback WAL restore incomplete (wal_restored={wal_restored}); verified backup preserved at {}",
                    backup_path.display()
                )));
            }
        }
        Ok(Some(bytes)) => {
            let _ = std::fs::remove_file(&incoming_path);
            cleanup_work_dir();
            return Err(AtlasError::Platform(format!(
                "Gate 2 TOCTOU blocked: non-empty WAL ({bytes} bytes) appeared before swap; source DB untouched."
            )));
        }
        Err(e) => {
            let _ = std::fs::remove_file(&incoming_path);
            cleanup_work_dir();
            return Err(e);
        }
    }

    match checked_sidecar_size(&shm_path, "pre-swap SHM") {
        Ok(None) => {}
        Ok(Some(_)) => {
            if let Err(e) = std::fs::rename(&shm_path, &rollback_shm) {
                let wal_restored = if moved_wal {
                    std::fs::rename(&rollback_wal, &wal_path).is_ok()
                } else {
                    true
                };
                let _ = std::fs::remove_file(&incoming_path);
                if wal_restored && verify_sqlite_integrity_ok(db_path).unwrap_or(false) {
                    cleanup_work_dir();
                    return Err(AtlasError::Io(e));
                }
                return Err(AtlasError::Platform(format!(
                    "SHM stash failed ({e}); recovery verification incomplete (wal_restored={wal_restored}); verified backup preserved at {}",
                    backup_path.display()
                )));
            }
            moved_shm = true;
        }
        Err(e) => {
            let wal_restored = if moved_wal {
                std::fs::rename(&rollback_wal, &wal_path).is_ok()
            } else {
                true
            };
            let _ = std::fs::remove_file(&incoming_path);
            if wal_restored && verify_sqlite_integrity_ok(db_path).unwrap_or(false) {
                cleanup_work_dir();
                return Err(e);
            }
            return Err(AtlasError::Platform(format!(
                "{e}; recovery verification incomplete (wal_restored={wal_restored}); verified backup preserved at {}",
                backup_path.display()
            )));
        }
    }

    if let Err(e) = ensure_sidecar_empty_or_absent(&journal_path, "pre-replace journal") {
        let mut restore_errs: Vec<String> = Vec::new();
        if moved_wal
            && let Err(we) = std::fs::rename(&rollback_wal, &wal_path)
        {
            restore_errs.push(format!("WAL restore failed: {we}"));
        }
        if moved_shm
            && let Err(se) = std::fs::rename(&rollback_shm, &shm_path)
        {
            restore_errs.push(format!("SHM restore failed: {se}"));
        }
        let _ = std::fs::remove_file(&incoming_path);
        if restore_errs.is_empty() && verify_sqlite_integrity_ok(db_path).unwrap_or(false) {
            cleanup_work_dir();
            return Err(e);
        }
        return Err(AtlasError::Platform(format!(
            "{e}; recovery verification incomplete ({}); verified backup preserved at {}",
            restore_errs.join("; "),
            backup_path.display()
        )));
    }

    #[cfg(test)]
    if let Some(hook) = test_hook {
        hook(
            "before_replace_file",
            db_path,
            &wal_path,
            &rollback_wal,
            &backup_path,
        );
    }

    // Result-returning rollback helper (P0-01 / P1-09):
    // 1. Re-acquires a Win32 write-exclusion handle on `db_path` and cryptographically verifies
    //    `sha256(db_path) == compact_sha256` AND no non-empty post-swap WAL/journal exists BEFORE
    //    replacing `db_path` (so any concurrent post-swap commit is NEVER overwritten — P0-01!).
    // 2. Stages an independent SHA-verified copy (`restore_staged`) of `rollback_src` for `ReplaceFileW`
    //    so the original `rollback_path` stays 100% preserved on disk until EVERY check succeeds!
    // 3. After `ReplaceFileW`, if `sha256(fail_backup) != compact_sha256` (sub-ms concurrent write!),
    //    STOPS IMMEDIATELY without touching WAL/SHM and preserves `fail_backup`, `rollback_path`,
    //    AND `backup_path`!
    // 4. Unconditionally restores `moved_wal` and `moved_shm` without `.exists()` gating, preserving
    //    `rollback_path` and verified `backup_path` on ANY error (P1-09)!
    let restore_original_checked = |rollback_src: &Path| -> Result<()> {
        #[cfg(windows)]
        let post_swap_excl_guard: File = {
            use std::os::windows::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .read(true)
                .share_mode(0x0000_0001) // FILE_SHARE_READ only
                .open(db_path)
                .map_err(|e| {
                    AtlasError::Platform(format!(
                        "post-swap writer active on state.vscdb ({e}); refused automatic overwrite to protect concurrent commits"
                    ))
                })?
        };
        let live_still_matches_compact = ensure_sidecar_empty_or_absent(&wal_path, "post-swap rollback-guard WAL")
            .and_then(|()| ensure_sidecar_empty_or_absent(&journal_path, "post-swap rollback-guard journal"))
            .and_then(|()| {
                let live_sha = sha256_file_digest(db_path)?;
                if live_sha != compact_sha256 {
                    return Err(AtlasError::Platform(
                        "concurrent post-swap commit detected on state.vscdb (SHA-256 diverged from compacted image); refused automatic overwrite so BOTH live DB and rollback/backup copies are preserved".to_string(),
                    ));
                }
                Ok(())
            });
        #[cfg(windows)]
        drop(post_swap_excl_guard);
        live_still_matches_compact?;

        // Stage an independent verified copy of `rollback_src` so original `rollback_path` remains
        // untouched on disk if `ReplaceFileW` or post-replace verification detects an anomaly (P0-01)!
        let rollback_src_sha = sha256_file_digest(rollback_src)?;
        let restore_staged = db_dir.join(format!("{file_name}.atlas-restore-stage-{full_uuid}"));
        let staged_sha = copy_and_sync_exclusive(rollback_src, &restore_staged)?;
        if staged_sha != rollback_src_sha {
            let _ = std::fs::remove_file(&restore_staged);
            return Err(AtlasError::Platform(
                "staged rollback copy SHA-256 mismatch; original rollback and backup preserved"
                    .to_string(),
            ));
        }

        #[cfg(test)]
        if let Some(hook) = test_hook {
            hook(
                "before_restore_replace",
                db_path,
                &wal_path,
                &rollback_wal,
                &backup_path,
            );
        }

        let fail_backup = db_dir.join(format!("{file_name}.atlas-failed-{full_uuid}"));
        #[cfg(windows)]
        let main_restore = replace_file_same_volume_atomic(db_path, &restore_staged, &fail_backup);
        #[cfg(not(windows))]
        let main_restore = std::fs::rename(&restore_staged, db_path).map_err(AtlasError::Io);
        if let Err(e) = main_restore {
            let _ = std::fs::remove_file(&restore_staged);
            return Err(AtlasError::Platform(format!(
                "main DB restore failed ({e}); original rollback and backup preserved"
            )));
        }

        // Only remove `fail_backup` if it STILL matches `compact_sha256` byte-for-byte!
        // If a concurrent write landed in the sub-ms window before ReplaceFileW, STOP IMMEDIATELY
        // (do NOT touch WAL/SHM, do NOT remove `fail_backup`, `rollback_path`, or `backup_path`!) (P0-01)
        #[cfg(windows)]
        {
            if sha256_file_digest(&fail_backup).ok() != Some(compact_sha256) {
                return Err(AtlasError::Platform(format!(
                    "concurrent post-swap write detected in replaced DB image; stopped rollback immediately and preserved replaced image at {}, rollback at {}, and backup at {}",
                    fail_backup.display(),
                    rollback_src.display(),
                    backup_path.display()
                )));
            }
            let _ = std::fs::remove_file(&fail_backup);
        }

        let mut errs: Vec<String> = Vec::new();
        if moved_wal
            && let Err(e) = std::fs::rename(&rollback_wal, &wal_path)
        {
            errs.push(format!("WAL restore failed: {e}"));
        }
        if moved_shm
            && let Err(e) = std::fs::rename(&rollback_shm, &shm_path)
        {
            errs.push(format!("SHM restore failed: {e}"));
        }
        if !errs.is_empty() {
            return Err(AtlasError::Platform(errs.join("; ")));
        }
        if !verify_sqlite_integrity_ok(db_path).unwrap_or(false) {
            return Err(AtlasError::Platform(
                "restored database failed post-rollback integrity_check".to_string(),
            ));
        }
        // Only clean up the extra original `rollback_src` AFTER restored `db_path` + sidecars passed all checks!
        let _ = std::fs::remove_file(rollback_src);
        Ok(())
    };

    #[cfg(windows)]
    let swap_res = replace_file_same_volume_atomic(db_path, &incoming_path, &rollback_path);
    #[cfg(not(windows))]
    let swap_res: Result<()> = (|| {
        std::fs::rename(db_path, &rollback_path)?;
        std::fs::rename(&incoming_path, db_path)?;
        Ok(())
    })();

    if let Err(e) = swap_res {
        // Original `db_path` should be untouched on ReplaceFileW failure; unconditionally restore ALL
        // moved sidecars (fail on missing/error — P1-09!) AND verify main DB integrity BEFORE deleting `backup_path`!
        let mut restore_errs: Vec<String> = Vec::new();
        if moved_wal
            && let Err(we) = std::fs::rename(&rollback_wal, &wal_path)
        {
            restore_errs.push(format!("WAL restore failed: {we}"));
        }
        if moved_shm
            && let Err(se) = std::fs::rename(&rollback_shm, &shm_path)
        {
            restore_errs.push(format!("SHM restore failed: {se}"));
        }
        let _ = std::fs::remove_file(&incoming_path);
        let main_ok = verify_sqlite_integrity_ok(db_path).unwrap_or(false);
        if restore_errs.is_empty() && main_ok {
            cleanup_work_dir();
            return Err(e);
        }
        return Err(AtlasError::Platform(format!(
            "ReplaceFileW failed ({e}); recovery verification incomplete ({}; main_integrity_ok={main_ok}); verified backup preserved at {}",
            restore_errs.join("; "),
            backup_path.display()
        )));
    }

    #[cfg(test)]
    if let Some(hook) = test_hook {
        hook(
            "after_replace_file",
            db_path,
            &wal_path,
            &rollback_wal,
            &backup_path,
        );
    }

    // Final post-swap cryptographic TOCTOU proof + integrity + row-count parity verification!
    // Checking `sha256_file_digest(&rollback_path) == pre_src_sha256` PLUS fallible empty/absent
    // checks on `rollback_wal` (if stashed), `wal_path`, and `journal_path` mathematically proves
    // ZERO concurrent writes occurred in the sub-millisecond swap window (P0-01)!
    let rollback_wal_clean = if moved_wal {
        matches!(
            checked_sidecar_size(&rollback_wal, "post-swap rollback WAL"),
            Ok(Some(0))
        )
    } else {
        true
    };
    let rollback_unmodified = sha256_file_digest(&rollback_path).ok() == Some(pre_src_sha256)
        && rollback_wal_clean
        && ensure_sidecar_empty_or_absent(&wal_path, "post-swap WAL").is_ok()
        && ensure_sidecar_empty_or_absent(&journal_path, "post-swap journal").is_ok();
    let post_swap_ok = rollback_unmodified
        && (|| -> Result<bool> {
            if !verify_sqlite_integrity_ok(db_path)? {
                return Ok(false);
            }
            let c = Connection::open_with_flags(
                db_path,
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )?;
            Ok(collect_user_table_row_counts(&c)? == src_table_counts)
        })()
        .unwrap_or(false);

    if !post_swap_ok {
        match restore_original_checked(&rollback_path) {
            Ok(()) => {
                cleanup_work_dir();
                return Err(AtlasError::Platform(
                    "post-swap verification failed; original state.vscdb was cleanly restored and verified intact".to_string(),
                ));
            }
            Err(restore_err) => {
                // DO NOT delete `backup_path` or `rollback_path` when rollback fails!
                return Err(AtlasError::Platform(format!(
                    "post-swap verification failed AND rollback failed ({restore_err}); verified backup preserved at {} and rollback at {}",
                    backup_path.display(),
                    rollback_path.display()
                )));
            }
        }
    }

    // Swap succeeded & verified: clean temporary work directory (rollback preserves original DB).
    cleanup_work_dir();
    gates.backup_and_verify_ok = true;

    let (original_disposition, final_rollback_path) = if options.move_rollback_to_recycle_bin {
        match move_to_recycle_bin(&rollback_path) {
            Ok(()) => {
                if moved_wal {
                    let _ = move_to_recycle_bin(&rollback_wal);
                }
                if moved_shm {
                    let _ = move_to_recycle_bin(&rollback_shm);
                }
                ("recycle_bin".to_string(), None)
            }
            Err(_) => (
                "rollback_file".to_string(),
                Some(rollback_path.to_string_lossy().into_owned()),
            ),
        }
    } else {
        (
            "rollback_file".to_string(),
            Some(rollback_path.to_string_lossy().into_owned()),
        )
    };

    let after_bytes = file_size_if_present(db_path);
    let freed_bytes = before_bytes.saturating_sub(after_bytes);
    let verified_table_count = src_table_counts.len();

    let message_en = format!(
        "Lossless VACUUM INTO succeeded: {} -> {} (DB shrunk by {}, {} tables / {} rows verified intact; rollback preserved).",
        fmt_bytes_human(before_bytes),
        fmt_bytes_human(after_bytes),
        fmt_bytes_human(freed_bytes),
        verified_table_count,
        verified_total_rows
    );
    let message_zh = format!(
        "无损 VACUUM INTO 压缩成功：{} → {}（主库缩减 {}，已校验 {} 张表共 {} 行完整无损，并已保留回滚备份）。",
        fmt_bytes_human(before_bytes),
        fmt_bytes_human(after_bytes),
        fmt_bytes_human(freed_bytes),
        verified_table_count,
        verified_total_rows
    );

    Ok(VscdbCompactOutcome {
        ok: true,
        db_path: db_path.to_string_lossy().into_owned(),
        staging_dir: staging_dir.to_string_lossy().into_owned(),
        before_bytes,
        after_bytes,
        freed_bytes,
        integrity_check_ok: true,
        backup_verified,
        verified_table_count,
        verified_total_rows,
        original_disposition,
        rollback_path: final_rollback_path,
        gates,
        message_en,
        message_zh,
    })
}

// ============================================================================
// 4. WSL2 & Docker Desktop VHDX Read-Only Discovery (NEVER Wakes Distros!)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WslVhdxAudit {
    pub id: String,
    pub kind: String,
    pub label_en: String,
    pub label_zh: String,
    pub summary_en: String,
    pub summary_zh: String,
    pub distro_name: String,
    pub source: String, // "wsl2_lxss" | "docker_desktop" | "rancher_desktop"
    pub vhdx_path: String,
    pub bytes: u64,
    pub reclaimable_bytes: u64,
    pub tier: String,
    pub allocated_bytes: u64,
    pub logical_bytes: u64,
    pub is_sparse: bool,
    pub script_windows_home: String,
    pub script_windows_pro: String,
    pub warnings: Vec<BilingualWarning>,
}

/// Generate copy-ready Windows Home (`diskpart`) and Pro (`Optimize-VHD`) safe compaction scripts.
/// **HARD RED-LINE**:
/// - NEVER emits `--allow-unsafe` or `--set-sparse`.
/// - Uses non-expanding PowerShell single-quoted literals (`'...'` and `@' ... '@`) AND strips
///   control characters/newlines/double-quotes from paths so PowerShell NEVER expands `$()` or backticks!
pub fn build_vhdx_compact_scripts(vhdx_path: &Path, is_docker: bool) -> (String, String) {
    let raw = vhdx_path.to_string_lossy().replace('/', "\\");
    let clean = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
    let safe_path: String = clean
        .chars()
        .filter(|c| !c.is_control() && *c != '"')
        .collect();
    let ps_single_quoted = safe_path.replace('\'', "''");
    let docker_tip = if is_docker {
        "# Optional first step (review carefully before running): docker system prune -a\n"
    } else {
        "# Optional first step inside WSL: sudo fstrim -av (mark unused ext4 blocks)\n"
    };

    // Single-quoted `@' ... '@` here-string is strictly verbatim in PowerShell (ZERO `$()` / backtick expansion!).
    let home_script = format!(
        "# Windows Home / Pro (Run in Administrator PowerShell)\n\
         {docker_tip}\
         wsl --shutdown\n\
         @'\n\
         select vdisk file=\"{safe_path}\"\n\
         attach vdisk readonly\n\
         compact vdisk\n\
         detach vdisk\n\
         '@ | diskpart"
    );

    // Single-quoted literal string `'...'` is strictly verbatim in PowerShell (ZERO `$()` / backtick expansion!).
    let pro_script = format!(
        "# Windows Pro / Enterprise with Hyper-V (Run in Administrator PowerShell)\n\
         {docker_tip}\
         wsl --shutdown\n\
         $vhdxPath = '{ps_single_quoted}'\n\
         Optimize-VHD -Path $vhdxPath -Mode Full"
    );

    (home_script, pro_script)
}

fn inspect_single_vhdx(
    distro_name: &str,
    source: &str,
    vhdx_path: &Path,
) -> Option<WslVhdxAudit> {
    let vhdx_owned = norm_fs_path(vhdx_path);
    let vhdx_path = vhdx_owned.as_path();
    let probe = probe_location(vhdx_path, false);
    if probe.state != LocationState::Present
        || probe.is_dir
        || probe.is_cloud_placeholder
        || probe.is_reparse_point
    {
        return None;
    }

    let (allocated_bytes, logical_bytes) =
        match stat_file_for_sizing(vhdx_path, probe.attrs, probe.reparse_tag) {
            Some(st) => (st.physical_bytes, st.end_of_file),
            None => {
                let len = std::fs::metadata(vhdx_path).map(|m| m.len()).unwrap_or(0);
                (len, len)
            }
        };

    #[cfg(windows)]
    let is_sparse = (probe.attrs & FILE_ATTRIBUTE_SPARSE_FILE.0) != 0;
    #[cfg(not(windows))]
    let is_sparse = false;

    let is_docker = source == "docker_desktop"
        || distro_name.to_ascii_lowercase().contains("docker");
    let (script_windows_home, script_windows_pro) = build_vhdx_compact_scripts(vhdx_path, is_docker);

    let mut warnings = vec![BilingualWarning::new(
        "vhdx_readonly_protection",
        "Virtual disk (.vhdx) is strictly read-only protected and never deleted directly. Stopped distros are never woken during scan.",
        "虚拟磁盘（.vhdx）受硬红线只读保护，绝不直接删除；扫描期间绝不唤醒停机发行版。",
    )];
    if is_sparse {
        warnings.push(BilingualWarning::new(
            "vhdx_sparse_advisory",
            "This VHDX has NTFS sparse mode enabled; back up critical data regularly before heavy I/O.",
            "该 VHDX 已开启 NTFS 稀疏模式，重度 I/O 场景建议定期备份重要数据。",
        ));
    }

    let slug = distro_name
        .to_ascii_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect::<String>();
    let kind = if is_docker { "docker_vhdx" } else { "wsl_vhdx" };
    let host_bytes = if allocated_bytes > 0 {
        allocated_bytes
    } else {
        logical_bytes
    };

    Some(WslVhdxAudit {
        id: format!("ai_storage:{kind}:{slug}"),
        kind: kind.to_string(),
        label_en: format!("WSL2 / Virtual Disk · {distro_name}"),
        label_zh: format!("WSL2 / 虚拟磁盘 · {distro_name}"),
        summary_en: format!(
            "Allocated {} (logical {}); read-only discovery with Home (diskpart) & Pro (Optimize-VHD) scripts",
            fmt_bytes_human(allocated_bytes),
            fmt_bytes_human(logical_bytes)
        ),
        summary_zh: format!(
            "物理占用 {}（逻辑 {}）；只读体检，已生成 Home (diskpart) 与 Pro (Optimize-VHD) 安全收缩脚本",
            fmt_bytes_human(allocated_bytes),
            fmt_bytes_human(logical_bytes)
        ),
        distro_name: distro_name.to_string(),
        source: source.to_string(),
        vhdx_path: vhdx_path.to_string_lossy().into_owned(),
        bytes: host_bytes,
        reclaimable_bytes: 0, // Honest: stopped distros are never woken to guess internal usage
        tier: "advisory".to_string(),
        allocated_bytes,
        logical_bytes,
        is_sparse,
        script_windows_home,
        script_windows_pro,
        warnings,
    })
}

/// Discover all WSL2 (`HKCU\Software\Microsoft\Windows\CurrentVersion\Lxss`) and Docker Desktop VHDX
/// files strictly read-only without ever invoking `wsl.exe` or waking stopped distros.
pub fn discover_wsl_and_docker_vhdx(local_appdata: Option<&Path>) -> Vec<WslVhdxAudit> {
    let mut results = Vec::new();
    let mut seen_paths: HashSet<String> = HashSet::new();

    let mut try_push = |distro: &str, source: &str, path: PathBuf| {
        let key = norm_cache_path_key(&path.to_string_lossy());
        if !seen_paths.insert(key) {
            return;
        }
        if let Some(audit) = inspect_single_vhdx(distro, source, &path) {
            results.push(audit);
        }
    };

    // 1. Zero-UAC registry enumeration of `HKCU\Software\Microsoft\Windows\CurrentVersion\Lxss\*`.
    #[cfg(windows)]
    {
        let lxss_subkey = to_wide_nul(r"Software\Microsoft\Windows\CurrentVersion\Lxss");
        let mut root_hk = HKEY::default();
        if unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                PCWSTR(lxss_subkey.as_ptr()),
                Some(0),
                KEY_READ,
                &mut root_hk,
            )
        }
        .is_ok()
        {
            let root_hk = OwnedRegKey(root_hk);
            let mut idx = 0u32;
            let mut name_buf = [0u16; 256];
            loop {
                let mut nlen = name_buf.len() as u32;
                let res = unsafe {
                    RegEnumKeyExW(
                        root_hk.0,
                        idx,
                        Some(PWSTR(name_buf.as_mut_ptr())),
                        &mut nlen,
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
                let guid = String::from_utf16_lossy(&name_buf[..nlen as usize]);
                let wguid = to_wide_nul(&guid);
                let mut sub_hk = HKEY::default();
                if unsafe {
                    RegOpenKeyExW(root_hk.0, PCWSTR(wguid.as_ptr()), Some(0), KEY_READ, &mut sub_hk)
                }
                .is_err()
                {
                    continue;
                }
                let sub_hk = OwnedRegKey(sub_hk);
                // WSL2 has Version == 2; skip WSL1 (no VHDX).
                let version = read_reg_dword(sub_hk.0, "Version").unwrap_or(2);
                if version != 2 {
                    continue;
                }
                let Some(base_raw) = read_reg_string(sub_hk.0, "BasePath") else {
                    continue;
                };
                let base_clean = base_raw.strip_prefix(r"\\?\").unwrap_or(&base_raw);
                let distro_name = read_reg_string(sub_hk.0, "DistributionName")
                    .unwrap_or_else(|| guid.clone());
                let vhd_name = read_reg_string(sub_hk.0, "VhdFileName")
                    .unwrap_or_else(|| "ext4.vhdx".to_string());
                let vhdx_path = PathBuf::from(base_clean).join(vhd_name);
                let source = if distro_name.to_ascii_lowercase().contains("docker") {
                    "docker_desktop"
                } else {
                    "wsl2_lxss"
                };
                try_push(&distro_name, source, vhdx_path);
            }
        }
    }

    // 2. Docker Desktop & Rancher Desktop known VHDX locations (deduplicated by normalized path).
    if let Some(local) = local_appdata {
        let docker_candidates = [
            (
                "Docker Desktop (docker_data.vhdx)",
                "docker_desktop",
                local.join("Docker").join("wsl").join("disk").join("docker_data.vhdx"),
            ),
            (
                "Docker Desktop (data/ext4.vhdx)",
                "docker_desktop",
                local.join("Docker").join("wsl").join("data").join("ext4.vhdx"),
            ),
            (
                "Docker Desktop (main/ext4.vhdx)",
                "docker_desktop",
                local.join("Docker").join("wsl").join("main").join("ext4.vhdx"),
            ),
            (
                "Rancher Desktop (distro/ext4.vhdx)",
                "rancher_desktop",
                local.join("rancher-desktop").join("distro").join("ext4.vhdx"),
            ),
            (
                "Rancher Desktop (distro-data/ext4.vhdx)",
                "rancher_desktop",
                local
                    .join("rancher-desktop")
                    .join("distro-data")
                    .join("ext4.vhdx"),
            ),
        ];
        for (label, src, path) in docker_candidates {
            try_push(label, src, path);
        }
    }

    results.sort_by(|a, b| b.bytes.cmp(&a.bytes));
    results
}

// ============================================================================
// Unified Snapshot Orchestrator
// ============================================================================

/// Run the complete Zero-UAC AI Heavy Storage Clinic scan across all 5 engines in parallel.
pub fn scan_ai_storage(cancel: &CancellationToken) -> AiStorageSnapshot {
    let config = AiStorageScanConfig {
        ollama_root: None,
        huggingface_paths: None,
        lmstudio_model_roots: None,
        lmstudio_backends_roots: None,
        local_appdata: env_non_empty("LOCALAPPDATA"),
        roaming_appdata: env_non_empty("APPDATA"),
        vscdb_targets: None,
        include_wsl_registry: true,
    };
    scan_ai_storage_with_paths(&config, cancel)
}

/// Run the AI Heavy Storage Clinic scan with optional custom paths (ideal for tests & headless CLI).
pub fn scan_ai_storage_with_paths(
    config: &AiStorageScanConfig,
    cancel: &CancellationToken,
) -> AiStorageSnapshot {
    let start = Instant::now();
    let scanned_at_s = now_unix_s();

    let ollama_target = config
        .ollama_root
        .as_ref()
        .map(|p| (p.clone(), "override".to_string()))
        .or_else(discover_ollama_models_root);

    let hf_paths = config
        .huggingface_paths
        .clone()
        .unwrap_or_else(discover_huggingface_paths);

    let (lm_models, lm_backends) = match (
        &config.lmstudio_model_roots,
        &config.lmstudio_backends_roots,
    ) {
        (Some(m), Some(b)) => (m.clone(), b.clone()),
        (Some(m), None) => (m.clone(), Vec::new()),
        (None, Some(b)) => (Vec::new(), b.clone()),
        (None, None) => discover_lmstudio_roots(),
    };

    let local_appdata = config.local_appdata.clone();
    let roaming_appdata = config.roaming_appdata.clone();
    let vscdb_targets = config
        .vscdb_targets
        .clone()
        .unwrap_or_else(|| discover_ide_vscdb_targets(roaming_appdata.as_deref()));
    let include_wsl = config.include_wsl_registry;

    let (ollama, huggingface, lmstudio, aux_caches, vscdb_audits, wsl_vhdx) =
        std::thread::scope(|scope| {
            let c1 = cancel.clone();
            let h_ollama = scope.spawn(move || {
                ollama_target
                    .filter(|(p, _)| p.is_dir())
                    .map(|(p, src)| scan_ollama_root(&p, &src, &c1))
            });

            let c2 = cancel.clone();
            let h_hf = scope.spawn(move || scan_huggingface(&hf_paths, &c2));

            let c3 = cancel.clone();
            let h_lm = scope.spawn(move || scan_lmstudio(&lm_models, &lm_backends, &c3));

            let c4 = cancel.clone();
            let local_c = local_appdata.clone();
            let roam_c = roaming_appdata.clone();
            let h_aux = scope.spawn(move || {
                let mut aux = scan_browser_gemini_nano(local_c.as_deref(), &c4);
                aux.extend(scan_cline_roo_shadow_git(roam_c.as_deref(), &c4));
                aux.sort_by(|a, b| b.bytes.cmp(&a.bytes));
                aux
            });

            let c5 = cancel.clone();
            let h_vscdb = scope.spawn(move || {
                let mut audits = Vec::new();
                for (ide_name, db_path) in vscdb_targets {
                    if c5.is_cancelled() {
                        break;
                    }
                    if let Ok(a) = inspect_state_vscdb_readonly(&ide_name, &db_path, &c5) {
                        audits.push(a);
                    }
                }
                audits.sort_by(|a, b| b.bytes.cmp(&a.bytes));
                audits
            });

            let local_w = local_appdata.clone();
            let h_wsl = scope.spawn(move || {
                if include_wsl {
                    discover_wsl_and_docker_vhdx(local_w.as_deref())
                } else {
                    Vec::new()
                }
            });

            (
                h_ollama.join().ok().flatten(),
                h_hf.join().ok().flatten(),
                h_lm.join().ok().flatten(),
                h_aux.join().unwrap_or_default(),
                h_vscdb.join().unwrap_or_default(),
                h_wsl.join().unwrap_or_default(),
            )
        });

    // Assemble flat bilingual `items` list & aggregate totals cleanly.
    let mut items: Vec<AiStorageItem> = Vec::new();
    let mut top_warnings: Vec<BilingualWarning> = Vec::new();
    let mut total_bytes = 0u64;
    let mut safe_reclaimable_bytes = 0u64;
    let mut review_reclaimable_bytes = 0u64;

    if let Some(ref o) = ollama {
        total_bytes = total_bytes.saturating_add(o.bytes);
        safe_reclaimable_bytes = safe_reclaimable_bytes.saturating_add(o.reclaimable_bytes);
        top_warnings.extend(o.warnings.iter().cloned());
        items.push(AiStorageItem {
            id: o.id.clone(),
            kind: o.kind.clone(),
            label_en: o.label_en.clone(),
            label_zh: o.label_zh.clone(),
            summary_en: o.summary_en.clone(),
            summary_zh: o.summary_zh.clone(),
            path: Some(o.root_path.clone()),
            bytes: o.bytes,
            reclaimable_bytes: o.reclaimable_bytes,
            tier: o.tier.clone(),
            action_kind: if o.reclaimable_bytes > 0 {
                "delete_safe".to_string()
            } else {
                "review_only".to_string()
            },
            default_checked: o.reclaimable_bytes > 0,
            stale_days: None,
            warnings: o.warnings.clone(),
        });
    }

    if let Some(ref hf) = huggingface {
        total_bytes = total_bytes.saturating_add(hf.bytes);
        safe_reclaimable_bytes = safe_reclaimable_bytes.saturating_add(hf.reclaimable_bytes);
        review_reclaimable_bytes = review_reclaimable_bytes
            .saturating_add(hf.xet_bytes.saturating_sub(hf.xet_chunk_cache_bytes));
        top_warnings.extend(hf.warnings.iter().cloned());
        items.push(AiStorageItem {
            id: hf.id.clone(),
            kind: hf.kind.clone(),
            label_en: hf.label_en.clone(),
            label_zh: hf.label_zh.clone(),
            summary_en: hf.summary_en.clone(),
            summary_zh: hf.summary_zh.clone(),
            path: hf.hub_path.clone().or_else(|| hf.xet_path.clone()),
            bytes: hf.bytes,
            reclaimable_bytes: hf.reclaimable_bytes,
            tier: hf.tier.clone(),
            action_kind: if hf.reclaimable_bytes > 0 {
                "delete_safe".to_string()
            } else {
                "review_only".to_string()
            },
            default_checked: hf.reclaimable_bytes > 0,
            stale_days: None,
            warnings: hf.warnings.clone(),
        });
    }

    if let Some(ref lm) = lmstudio {
        total_bytes = total_bytes.saturating_add(lm.bytes);
        safe_reclaimable_bytes = safe_reclaimable_bytes.saturating_add(lm.reclaimable_bytes);
        top_warnings.extend(lm.warnings.iter().cloned());
        items.push(AiStorageItem {
            id: lm.id.clone(),
            kind: lm.kind.clone(),
            label_en: lm.label_en.clone(),
            label_zh: lm.label_zh.clone(),
            summary_en: lm.summary_en.clone(),
            summary_zh: lm.summary_zh.clone(),
            path: lm.model_roots.first().cloned(),
            bytes: lm.bytes,
            reclaimable_bytes: lm.reclaimable_bytes,
            tier: lm.tier.clone(),
            action_kind: if lm.reclaimable_bytes > 0 {
                "delete_safe".to_string()
            } else {
                "review_only".to_string()
            },
            default_checked: lm.reclaimable_bytes > 0,
            stale_days: None,
            warnings: lm.warnings.clone(),
        });
    }

    for aux in &aux_caches {
        total_bytes = total_bytes.saturating_add(aux.bytes);
        review_reclaimable_bytes = review_reclaimable_bytes.saturating_add(aux.bytes);
        items.push(aux.clone());
    }

    for v in &vscdb_audits {
        total_bytes = total_bytes.saturating_add(v.bytes);
        safe_reclaimable_bytes = safe_reclaimable_bytes.saturating_add(v.reclaimable_bytes);
        items.push(AiStorageItem {
            id: v.id.clone(),
            kind: v.kind.clone(),
            label_en: v.label_en.clone(),
            label_zh: v.label_zh.clone(),
            summary_en: v.summary_en.clone(),
            summary_zh: v.summary_zh.clone(),
            path: Some(v.db_path.clone()),
            bytes: v.bytes,
            reclaimable_bytes: v.reclaimable_bytes,
            tier: v.tier.clone(),
            action_kind: "compact_vscdb".to_string(),
            default_checked: false,
            stale_days: None,
            warnings: v.warnings.clone(),
        });
    }

    let mut vhdx_total_bytes = 0u64;
    for w in &wsl_vhdx {
        vhdx_total_bytes = vhdx_total_bytes.saturating_add(w.bytes);
        items.push(AiStorageItem {
            id: w.id.clone(),
            kind: w.kind.clone(),
            label_en: w.label_en.clone(),
            label_zh: w.label_zh.clone(),
            summary_en: w.summary_en.clone(),
            summary_zh: w.summary_zh.clone(),
            path: Some(w.vhdx_path.clone()),
            bytes: w.bytes,
            reclaimable_bytes: 0,
            tier: w.tier.clone(),
            action_kind: "copy_script".to_string(),
            default_checked: false,
            stale_days: None,
            warnings: w.warnings.clone(),
        });
    }

    items.sort_by(|a, b| b.bytes.cmp(&a.bytes));

    AiStorageSnapshot {
        scanned_at_s,
        scan_duration_ms: start.elapsed().as_millis() as u64,
        total_bytes,
        safe_reclaimable_bytes,
        review_reclaimable_bytes,
        vhdx_total_bytes,
        items,
        ollama,
        huggingface,
        lmstudio,
        aux_caches,
        vscdb_audits,
        wsl_vhdx,
        warnings: top_warnings,
    }
}

#[cfg(test)]
mod vscdb_safety_tests {
    use super::*;
    use std::cell::RefCell;

    fn make_wal_test_db(tag: &str) -> (PathBuf, PathBuf) {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "repoastra-vscdb-p0-{tag}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("state.vscdb");
        {
            let conn = Connection::open(&db).unwrap();
            conn.pragma_update(None, "journal_mode", "WAL").unwrap();
            conn.execute("CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value TEXT)", [])
                .unwrap();
            conn.execute("INSERT INTO ItemTable VALUES ('k1', 'v1')", [])
                .unwrap();
        }
        (dir, db)
    }

    #[test]
    fn p0_01_aborts_and_preserves_wal_commit_after_write_excl_drop() {
        let (dir, db) = make_wal_test_db("after-drop");
        let opts = VscdbCompactOptions {
            move_rollback_to_recycle_bin: false,
            ..VscdbCompactOptions::default()
        };
        let hook = |stage: &str, db_p: &Path, _wal_p: &Path, _rb_wal: &Path, _bk: &Path| {
            if stage == "after_write_excl_drop" {
                // Simulate concurrent writer committing a new WAL transaction AFTER write_excl_guard drops!
                let conn = Connection::open(db_p).unwrap();
                conn.pragma_update(None, "wal_autocheckpoint", 0).unwrap();
                conn.execute("INSERT INTO ItemTable VALUES ('k_late', 'late_commit')", [])
                    .unwrap();
            }
        };
        let res = compact_state_vscdb_with_options_inner(&db, None, &opts, Some(&hook));
        assert!(
            res.is_err(),
            "compaction MUST fail closed when a WAL commit lands after write_excl_guard drop"
        );
        // Verify the late WAL commit was NOT lost!
        let conn = Connection::open(&db).unwrap();
        let val: String = conn
            .query_row("SELECT value FROM ItemTable WHERE key = 'k_late'", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(val, "late_commit");
        drop(conn);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn p0_01_post_swap_rejects_nonempty_rollback_wal_and_p1_09_preserves_backup_when_restore_fails()
    {
        let (dir, db) = make_wal_test_db("rb-wal-missing");
        let captured_backup: RefCell<Option<PathBuf>> = RefCell::new(None);
        let opts = VscdbCompactOptions {
            move_rollback_to_recycle_bin: false,
            ..VscdbCompactOptions::default()
        };
        let hook = |stage: &str, _db_p: &Path, wal_p: &Path, rb_wal: &Path, bk: &Path| {
            if stage == "after_write_excl_drop" {
                // Plant a 0-byte `-wal` right before sidecar stash so `moved_wal == true`!
                std::fs::write(wal_p, b"").unwrap();
            } else if stage == "after_replace_file" {
                *captured_backup.borrow_mut() = Some(bk.to_path_buf());
                // Remove `rollback_wal` alone: post-swap check sees missing `rollback_wal`, triggers
                // rollback (live DB still matches compact_sha256), and unconditional `rename(rollback_wal -> wal_path)`
                // fails with NotFound -> MUST preserve verified `backup_path` (P1-09)!
                let _ = std::fs::remove_file(rb_wal);
            }
        };
        let res = compact_state_vscdb_with_options_inner(&db, None, &opts, Some(&hook));
        assert!(
            res.is_err(),
            "missing/unrestorable rollback_wal MUST fail closed and preserve backup"
        );
        let bk = captured_backup.into_inner().expect("hook ran");
        assert!(
            bk.is_file(),
            "verified backup MUST be preserved on disk when rollback_wal restore fails (P1-09): {}",
            bk.display()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn p0_01_post_swap_concurrent_commit_preserves_both_versions_without_overwriting() {
        let (dir, db) = make_wal_test_db("post-swap-commit");
        let captured_backup: RefCell<Option<PathBuf>> = RefCell::new(None);
        let opts = VscdbCompactOptions {
            move_rollback_to_recycle_bin: false,
            ..VscdbCompactOptions::default()
        };
        let hook = |stage: &str, db_p: &Path, _wal_p: &Path, _rb_wal: &Path, bk: &Path| {
            if stage == "after_replace_file" {
                *captured_backup.borrow_mut() = Some(bk.to_path_buf());
                // Simulate another connection inserting & checkpointing a new commit onto the swapped DB!
                let conn = Connection::open(db_p).unwrap();
                conn.execute(
                    "INSERT INTO ItemTable VALUES ('k_post_swap', 'must_not_be_lost')",
                    [],
                )
                .unwrap();
                let _ = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE);", [], |_| Ok(()));
            }
        };
        let res = compact_state_vscdb_with_options_inner(&db, None, &opts, Some(&hook));
        assert!(
            res.is_err(),
            "post-swap row-count/SHA divergence MUST abort compaction without overwriting concurrent commit"
        );
        // 1. Live `state.vscdb` MUST still contain the concurrent post-swap commit!
        let conn = Connection::open(&db).unwrap();
        let val: String = conn
            .query_row(
                "SELECT value FROM ItemTable WHERE key = 'k_post_swap'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(val, "must_not_be_lost");
        drop(conn);
        // 2. Verified backup AND rollback file MUST BOTH be preserved on disk!
        let bk = captured_backup.into_inner().expect("hook ran");
        assert!(
            bk.is_file(),
            "verified backup MUST be preserved when post-swap concurrent commit blocks rollback"
        );
        let has_rollback = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .any(|e| {
                e.file_name()
                    .to_string_lossy()
                    .contains(".atlas-rollback-")
            });
        assert!(
            has_rollback,
            "original rollback DB MUST also be preserved alongside live DB"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn p0_01_subms_write_before_restore_replace_keeps_fail_backup_rollback_and_backup() {
        let (dir, db) = make_wal_test_db("subms-restore-race");
        let captured_backup: RefCell<Option<PathBuf>> = RefCell::new(None);
        let opts = VscdbCompactOptions {
            move_rollback_to_recycle_bin: false,
            ..VscdbCompactOptions::default()
        };
        let hook = |stage: &str, db_p: &Path, wal_p: &Path, rb_wal: &Path, bk: &Path| {
            if stage == "after_write_excl_drop" {
                std::fs::write(wal_p, b"").unwrap();
            } else if stage == "after_replace_file" {
                *captured_backup.borrow_mut() = Some(bk.to_path_buf());
                // Trigger rollback cleanly via mutated `rollback_wal` while live DB still matches compact_sha256.
                std::fs::write(rb_wal, b"unexpected-wal-bytes").unwrap();
            } else if stage == "before_restore_replace" {
                // Simulate a sub-millisecond concurrent commit landing RIGHT between dropping
                // `post_swap_excl_guard` and `replace_file_same_volume_atomic`!
                let conn = Connection::open(db_p).unwrap();
                conn.execute(
                    "INSERT INTO ItemTable VALUES ('k_subms', 'preserved_in_fail_backup')",
                    [],
                )
                .unwrap();
                let _ = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE);", [], |_| Ok(()));
            }
        };
        let res = compact_state_vscdb_with_options_inner(&db, None, &opts, Some(&hook));
        assert!(
            res.is_err(),
            "sub-ms write detected after restore ReplaceFileW MUST stop rollback and return Err"
        );
        let bk = captured_backup.into_inner().expect("hook ran");
        assert!(bk.is_file(), "verified backup MUST stay intact on disk");
        let entries: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        let fail_bk_name = entries
            .iter()
            .find(|n| n.contains(".atlas-failed-"))
            .expect("fail_backup containing sub-ms commit MUST be preserved");
        assert!(
            entries.iter().any(|n| n.contains(".atlas-rollback-") && !n.ends_with("-wal") && !n.ends_with("-shm")),
            "original rollback_path MUST STILL exist on disk when restore fails: {entries:?}"
        );
        assert!(
            entries.iter().any(|n| n.ends_with("-wal") && n.contains(".atlas-rollback-")),
            "rollback_wal MUST NOT be moved back after sub-ms anomaly stops rollback: {entries:?}"
        );
        // Verify the sub-ms commit actually survived intact inside `fail_backup`!
        let conn = Connection::open(dir.join(fail_bk_name)).unwrap();
        let val: String = conn
            .query_row("SELECT value FROM ItemTable WHERE key = 'k_subms'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(val, "preserved_in_fail_backup");
        drop(conn);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn p0_01_post_swap_rejects_mutated_rollback_wal_and_restores_original_cleanly() {
        let (dir, db) = make_wal_test_db("rb-wal-nonempty");
        let opts = VscdbCompactOptions {
            move_rollback_to_recycle_bin: false,
            ..VscdbCompactOptions::default()
        };
        let hook = |stage: &str, _db_p: &Path, wal_p: &Path, rb_wal: &Path, _bk: &Path| {
            if stage == "after_write_excl_drop" {
                std::fs::write(wal_p, b"").unwrap();
            } else if stage == "after_replace_file" {
                // Mutate stashed `rollback_wal` to non-empty -> post-swap check MUST reject and restore!
                std::fs::write(rb_wal, b"unexpected-wal-frame-bytes").unwrap();
            }
        };
        let res = compact_state_vscdb_with_options_inner(&db, None, &opts, Some(&hook));
        assert!(
            res.is_err(),
            "non-empty rollback_wal after ReplaceFileW MUST trigger rollback"
        );
        // Verify original data + restored WAL sidecar survived cleanly!
        let conn = Connection::open(&db).unwrap();
        let val: String = conn
            .query_row("SELECT value FROM ItemTable WHERE key = 'k1'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(val, "v1");
        drop(conn);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn p0_01_checked_sidecar_size_rejects_directory_as_sidecar() {
        let (dir, db) = make_wal_test_db("dir-sidecar");
        let fake_wal = append_os_suffix(&db, "-wal");
        let _ = std::fs::remove_file(&fake_wal);
        std::fs::create_dir(&fake_wal).unwrap();
        assert!(ensure_sidecar_empty_or_absent(&fake_wal, "WAL").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
