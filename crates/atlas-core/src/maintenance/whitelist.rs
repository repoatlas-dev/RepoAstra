//! Hardcoded safety red-lines & user-managed Whitelist (Mole parity).
//!
//! Guarantees that credentials, AI configs/memories/skills, virtual disks (`*.vhdx`/`*.vhd`),
//! LM Studio `backends`, OS roots, current running exe, any ancestor directory of a protected
//! or whitelisted target, and any user-whitelisted directory or file are NEVER targeted or deleted.
//!
//! All paths are canonicalized via lexical `..` folding + Win32 `GetFullPathNameW` +
//! `GetLongPathNameW` (8.3 short-name expansion) + `GetFinalPathNameByHandleW` (junction/symlink/`subst`
//! resolution without hydrating cloud placeholders) before matching.

use crate::error::Result;
use crate::model::LocationState;
use crate::platform::{
    final_path_from_handle, is_current_exe_inside, is_dangerous_root_path, probe_location,
    resolve_final_path,
};
use crate::warmup_cache::{
    WhitelistEntry, delete_whitelist_entry, list_whitelist_entries, try_delete_whitelist_entry,
    try_list_whitelist_entries, try_upsert_whitelist_entry, upsert_whitelist_entry,
};
use std::path::{Path, PathBuf};

#[cfg(windows)]
use crate::platform::path::to_win32_wide_path;
#[cfg(windows)]
use windows::Win32::Foundation::CloseHandle;
#[cfg(windows)]
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, GetFullPathNameW, GetLongPathNameW,
    OPEN_EXISTING,
};
#[cfg(windows)]
use windows::core::PCWSTR;

/// Human-readable summary of hardcoded protected zones shown transparently in AI Care / Settings.
pub fn hardcoded_protected_zones_summary() -> Vec<String> {
    vec![
        "~/.ssh、~/.aws、~/.kube、~/.gnupg、~/.docker（密钥与凭据目录及其祖先）".to_string(),
        "~/.claude/settings.json、CLAUDE.md、skills、projects/*/memory".to_string(),
        "~/.codex/config.toml、auth.json、skills".to_string(),
        "~/.gemini/config、antigravity/knowledge、skills、rules".to_string(),
        "Cursor / VS Code / Windsurf User 配置与 state.vscdb（仅允许审查 state.vscdb.backup 与 Cline/Roo tasks）"
            .to_string(),
        "WSL2 / Docker / Hyper-V 虚拟磁盘 (*.vhdx / *.vhd) 与 LM Studio backends 推理引擎"
            .to_string(),
        "AGENTS.md、SKILL.md 以及当前运行的 atlas-desktop.exe 目录".to_string(),
    ]
}

/// Purely lexical check for WSL UNC paths (`\\wsl$\...`, `\\wsl.localhost\...`, and their
/// `\\?\UNC\...` / forward-slash variants) so zero filesystem syscalls ever wake a dormant WSL2 VM.
pub fn is_wsl_unc_lexical(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    let s = trimmed.replace('/', "\\");
    let stripped = if s
        .as_bytes()
        .get(..8)
        .is_some_and(|b| b.eq_ignore_ascii_case(br"\\?\UNC\"))
    {
        format!(r"\\{}", &s[8..])
    } else if s
        .as_bytes()
        .get(..8)
        .is_some_and(|b| b.eq_ignore_ascii_case(br"\??\UNC\"))
    {
        format!(r"\\{}", &s[8..])
    } else {
        s
    };
    let bytes = stripped.as_bytes();
    bytes
        .get(..7)
        .is_some_and(|b| b.eq_ignore_ascii_case(br"\\wsl$\"))
        || bytes
            .get(..6)
            .is_some_and(|b| b.eq_ignore_ascii_case(br"\\wsl$"))
            && bytes.len() == 6
        || bytes
            .get(..16)
            .is_some_and(|b| b.eq_ignore_ascii_case(br"\\wsl.localhost\"))
        || bytes
            .get(..15)
            .is_some_and(|b| b.eq_ignore_ascii_case(br"\\wsl.localhost"))
            && bytes.len() == 15
}

/// Strictly validate that a deletion path uses a supported absolute local Windows drive path
/// without NTFS Alternate Data Streams (`:stream`), device namespaces (`\\.\`, `\??\`),
/// drive-relative forms (`C:foo`), relative paths, WSL UNC paths, or NUL bytes.
pub fn validate_supported_delete_path_syntax(path: &Path) -> Option<&'static str> {
    let raw = path.to_string_lossy();
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Some("无效空路径或包含 NUL 字节");
    }
    if is_wsl_unc_lexical(trimmed) {
        return Some("WSL 虚拟网络路径禁止直接删除（且避免唤醒休眠 VM）");
    }
    let s = trimmed.replace('/', "\\");
    let bytes = s.as_bytes();
    if bytes.starts_with(br"\\.\") || bytes.starts_with(br"\??\") {
        return Some("拒绝 Windows 设备命名空间路径");
    }
    if bytes
        .get(..8)
        .is_some_and(|b| b.eq_ignore_ascii_case(br"\\?\UNC\"))
        || (bytes.starts_with(br"\\") && !bytes.starts_with(br"\\?\"))
    {
        return Some("拒绝网络共享 UNC 路径删除");
    }
    let body = if bytes.starts_with(br"\\?\") {
        let rest = &s[4..];
        if rest
            .as_bytes()
            .get(..7)
            .is_some_and(|b| b.eq_ignore_ascii_case(b"Volume{"))
        {
            return Some("拒绝直接通过卷 GUID 命名空间执行用户删除");
        }
        rest
    } else {
        s.as_str()
    };
    let b = body.as_bytes();
    if b.len() < 3 || !b[0].is_ascii_alphabetic() || b[1] != b':' || b[2] != b'\\' {
        return Some("仅支持绝对本地盘符路径（拒绝相对路径或盘符相对路径）");
    }
    // Any colon after the `C:` drive prefix indicates an NTFS Alternate Data Stream (`file:stream`)
    // or invalid Windows filename character — reject uniformly to prevent ADS bypasses.
    if body[2..].contains(':') {
        return Some("拒绝 NTFS 备用数据流 (ADS) 或非法冒号路径");
    }
    None
}

/// Strip verbatim Win32 prefixes (`\\?\UNC\`, `\\?\`, `\\.\`), standardize separators to `\`,
/// fold `.` and `..` components, trim trailing Win32 dots/spaces per component, and lowercase.
pub fn lexical_normalize_windows_key(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let mut s = trimmed.replace('/', "\\");
    if s.as_bytes()
        .get(..8)
        .is_some_and(|b| b.eq_ignore_ascii_case(br"\\?\UNC\"))
    {
        s = format!(r"\\{}", &s[8..]);
    } else if s
        .as_bytes()
        .get(..8)
        .is_some_and(|b| b.eq_ignore_ascii_case(br"\??\UNC\"))
    {
        s = format!(r"\\{}", &s[8..]);
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        s = rest.to_string();
    } else if let Some(rest) = s.strip_prefix(r"\\.\") {
        s = rest.to_string();
    } else if let Some(rest) = s.strip_prefix(r"\??\") {
        s = rest.to_string();
    }

    // Separate root prefix (drive `C:` or UNC `\\server\share`) from relative path segments.
    let (prefix, remainder) = if s.starts_with(r"\\") {
        let after = s.trim_start_matches('\\');
        let mut parts = after.split('\\').filter(|p| !p.is_empty());
        match (parts.next(), parts.next()) {
            (Some(server), Some(share)) => {
                let rest_vec: Vec<&str> = parts.collect();
                (
                    format!(r"\\{}\{}", server.to_lowercase(), share.to_lowercase()),
                    rest_vec.join("\\"),
                )
            }
            (Some(server), None) => (format!(r"\\{}", server.to_lowercase()), String::new()),
            _ => return String::new(),
        }
    } else {
        let bytes = s.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            let drv = format!("{}:", (bytes[0] as char).to_ascii_lowercase());
            (drv, s[2..].to_string())
        } else {
            (String::new(), s)
        }
    };

    let mut stack: Vec<String> = Vec::new();
    for raw_seg in remainder.split('\\') {
        if raw_seg.is_empty() || raw_seg == "." {
            continue;
        }
        if raw_seg == ".." {
            let _ = stack.pop();
            continue;
        }
        // Windows Win32 object manager strips trailing dots/spaces on path components.
        // Preserve leading dots like `.ssh` or `.claude`!
        let cleaned = raw_seg.trim_end_matches(['.', ' ']);
        let seg = if cleaned.is_empty() { raw_seg } else { cleaned };
        if seg == "." {
            continue;
        }
        if seg == ".." {
            let _ = stack.pop();
            continue;
        }
        stack.push(seg.to_lowercase());
    }

    if prefix.is_empty() {
        stack.join("\\")
    } else if stack.is_empty() {
        prefix
    } else {
        format!(r"{prefix}\{}", stack.join("\\"))
    }
}

#[cfg(windows)]
fn strip_verbatim_for_win32_canonical(raw: &str) -> String {
    let trimmed = raw.trim().replace('/', "\\");
    if trimmed
        .as_bytes()
        .get(..8)
        .is_some_and(|b| b.eq_ignore_ascii_case(br"\\?\UNC\"))
    {
        format!(r"\\{}", &trimmed[8..])
    } else if let Some(rest) = trimmed.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        trimmed
    }
}

#[cfg(windows)]
fn win32_get_full_path_name(raw: &str) -> Option<String> {
    let cleaned = strip_verbatim_for_win32_canonical(raw);
    if cleaned.is_empty() {
        return None;
    }
    let wide: Vec<u16> = cleaned.encode_utf16().chain(std::iter::once(0)).collect();
    let mut buf = vec![0u16; 512];
    let len = unsafe { GetFullPathNameW(PCWSTR(wide.as_ptr()), Some(&mut buf), None) };
    if len == 0 {
        return None;
    }
    let len = len as usize;
    if len >= buf.len() {
        buf.resize(len + 1, 0);
        let len2 = unsafe { GetFullPathNameW(PCWSTR(wide.as_ptr()), Some(&mut buf), None) } as usize;
        if len2 == 0 || len2 >= buf.len() {
            return None;
        }
        return Some(String::from_utf16_lossy(&buf[..len2]));
    }
    Some(String::from_utf16_lossy(&buf[..len]))
}

#[cfg(windows)]
fn win32_get_long_path_exact(path_str: &str) -> Option<String> {
    let wide: Vec<u16> = path_str.encode_utf16().chain(std::iter::once(0)).collect();
    let mut buf = vec![0u16; 512];
    let len = unsafe { GetLongPathNameW(PCWSTR(wide.as_ptr()), Some(&mut buf)) };
    if len == 0 {
        return None;
    }
    let len = len as usize;
    if len >= buf.len() {
        buf.resize(len + 1, 0);
        let len2 = unsafe { GetLongPathNameW(PCWSTR(wide.as_ptr()), Some(&mut buf)) } as usize;
        if len2 == 0 || len2 >= buf.len() {
            return None;
        }
        return Some(String::from_utf16_lossy(&buf[..len2]));
    }
    Some(String::from_utf16_lossy(&buf[..len]))
}

/// Expand 8.3 short names via `GetLongPathNameW`. If the leaf does not exist on disk yet,
/// walk up ancestors until an existing prefix expands and re-append the remaining suffix.
#[cfg(windows)]
fn win32_expand_long_path_with_fallback(full_path: &str) -> Option<String> {
    if let Some(long) = win32_get_long_path_exact(full_path) {
        return Some(long);
    }
    // Only walk ancestors if the path looks like it may contain an 8.3 short component (`~`).
    if !full_path.contains('~') {
        return None;
    }
    let mut split_idx = full_path.len();
    while let Some(pos) = full_path[..split_idx].rfind('\\') {
        if pos <= 2 {
            break;
        }
        let prefix = &full_path[..pos];
        if let Some(long_prefix) = win32_get_long_path_exact(prefix) {
            let tail = &full_path[pos..];
            return Some(format!(
                "{}{}",
                long_prefix.trim_end_matches('\\'),
                tail
            ));
        }
        split_idx = pos;
    }
    None
}

#[cfg(windows)]
fn win32_final_path_no_follow(path: &Path) -> Option<String> {
    let probe = probe_location(path, false);
    if probe.is_cloud_placeholder || probe.state != LocationState::Present {
        return None;
    }
    let wide = to_win32_wide_path(path);
    let handle = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            FILE_READ_ATTRIBUTES.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        )
    }
    .ok()?;
    if handle.is_invalid() {
        return None;
    }
    let out = final_path_from_handle(handle);
    unsafe {
        let _ = CloseHandle(handle);
    }
    out
}

fn push_unique(out: &mut Vec<String>, key: String) {
    if !key.is_empty() && !out.iter().any(|k| k == &key) {
        out.push(key);
    }
}

/// Collect all security-relevant canonical normalized forms of `path`:
/// 1. Lexical `..`-folded Windows key
/// 2. Win32 `GetFullPathNameW` resolved path
/// 3. Win32 `GetLongPathNameW` 8.3-expanded path (with ancestor fallback)
/// 4. Win32 `GetFinalPathNameByHandleW` without following leaf reparse (resolves parent junctions/`subst`/8.3)
/// 5. Win32 `GetFinalPathNameByHandleW` following leaf reparse (resolves symlink/junction target)
///
/// Safe against OneDrive cloud placeholders (checks `probe_location` before opening handles).
pub fn collect_security_path_candidates(path: &Path) -> Vec<String> {
    let raw = path.to_string_lossy();
    let mut out = Vec::with_capacity(5);
    let lex = lexical_normalize_windows_key(&raw);
    if lex.is_empty() {
        return out;
    }
    push_unique(&mut out, lex);

    // Zero-wakeup guarantee: never call Win32 path/handle APIs on WSL UNC paths.
    if is_wsl_unc_lexical(&raw) {
        return out;
    }

    #[cfg(windows)]
    {
        if let Some(full) = win32_get_full_path_name(&raw) {
            push_unique(&mut out, lexical_normalize_windows_key(&full));
            if let Some(long) = win32_expand_long_path_with_fallback(&full) {
                push_unique(&mut out, lexical_normalize_windows_key(&long));
            }
            let full_p = PathBuf::from(&full);
            if let Some(final_no_follow) = win32_final_path_no_follow(&full_p) {
                push_unique(&mut out, lexical_normalize_windows_key(&final_no_follow));
            }
            if let Some(final_followed) = resolve_final_path(&full_p) {
                push_unique(&mut out, lexical_normalize_windows_key(&final_followed));
            }
        } else {
            if let Some(final_no_follow) = win32_final_path_no_follow(path) {
                push_unique(&mut out, lexical_normalize_windows_key(&final_no_follow));
            }
            if let Some(final_followed) = resolve_final_path(path) {
                push_unique(&mut out, lexical_normalize_windows_key(&final_followed));
            }
        }
    }

    out
}

/// Return the most-resolved canonical security path key for `path`.
pub fn canonicalize_security_path(path: &Path) -> String {
    collect_security_path_candidates(path)
        .into_iter()
        .last()
        .unwrap_or_default()
}

fn path_is_equal_or_ancestor(candidate: &str, target: &str) -> bool {
    if candidate.is_empty() || target.is_empty() {
        return false;
    }
    candidate == target || target.starts_with(&format!(r"{candidate}\"))
}

fn path_is_equal_or_descendant(candidate: &str, root: &str) -> bool {
    if candidate.is_empty() || root.is_empty() {
        return false;
    }
    candidate == root || candidate.starts_with(&format!(r"{root}\"))
}

fn env_norm(var: &str) -> Option<String> {
    let val = std::env::var(var).ok()?;
    let k = lexical_normalize_windows_key(&val);
    if k.is_empty() { None } else { Some(k) }
}

fn is_global_storage_review_carveout(rel: &str) -> bool {
    // 1. Direct `state.vscdb.backup` / `state.vscdb.backup.*` / `state.vscdb.atlas-pre-compact-*.bak`
    if !rel.contains('\\') {
        let base = rel.split(':').next().unwrap_or(rel);
        if base == "state.vscdb.backup"
            || base.starts_with("state.vscdb.backup.")
            || (base.starts_with("state.vscdb.atlas-pre-compact-") && base.ends_with(".bak"))
        {
            return true;
        }
    }

    // 2. Cline / Roo Code / Kilo Code shadow-Git `tasks` subtree inside `globalStorage`
    const TASK_EXTENSIONS: &[&str] = &[
        "saoudrizwan.claude-dev",
        "rooveterinaryinc.roo-cline",
        "rooveterinaryinc.roo-code",
        "cline.cline",
        "kilocode.kilo-code",
    ];
    for ext in TASK_EXTENSIONS {
        let exact = format!(r"{ext}\tasks");
        let prefix = format!(r"{ext}\tasks\");
        if rel == exact || rel.starts_with(&prefix) {
            return true;
        }
    }

    false
}

fn check_single_norm_hard_protected(norm: &str, original_path: Option<&Path>) -> Option<&'static str> {
    if norm.is_empty() {
        return Some("无效空路径");
    }

    // 1. Drive root (`c:`) or UNC share root (`\\server\share`)
    if norm.len() <= 2 && norm.ends_with(':') {
        return Some("系统目录或磁盘根目录");
    }
    if norm.starts_with(r"\\") {
        let parts: Vec<&str> = norm.trim_start_matches('\\').split('\\').collect();
        if parts.len() <= 2 {
            return Some("网络共享根目录");
        }
    }

    // 2. Extract filename (stripping NTFS Alternate Data Stream `:stream` suffix) for exact file & extension red-lines.
    let file_name = norm.rsplit('\\').next().unwrap_or("");
    let base_name = file_name.split(':').next().unwrap_or(file_name);

    // Virtual disk images (`*.vhdx` / `*.vhd`) — NEVER allow direct deletion!
    if base_name.ends_with(".vhdx") || base_name.ends_with(".vhd") {
        return Some("WSL2 / Docker / Hyper-V 虚拟磁盘文件 (*.vhdx/*.vhd) 禁止直接删除");
    }

    if matches!(
        base_name,
        "agents.md"
            | "claude.md"
            | "skill.md"
            | ".npmrc"
            | ".pypirc"
            | ".git-credentials"
            | "state.vscdb"
            | "state.vscdb-wal"
            | "state.vscdb-shm"
            | "state.vscdb-journal"
            | "id_rsa"
            | "id_ed25519"
            | "ntuser.dat"
            | "ntuser.dat.log1"
            | "ntuser.dat.log2"
            | "usrclass.dat"
    ) {
        return Some("核心配置、规则、系统注册表、活跃状态库或凭据文件");
    }

    // 3. Dynamic Windows OS roots & core system subtrees (never hardcoded only to C:).
    let mut os_roots: Vec<String> = vec![
        r"c:\windows".to_string(),
        r"c:\program files".to_string(),
        r"c:\program files (x86)".to_string(),
        r"c:\users".to_string(),
        r"c:\programdata".to_string(),
    ];
    let mut sys_windows_dirs: Vec<String> = vec![r"c:\windows".to_string()];
    for var in ["SystemRoot", "WINDIR"] {
        if let Some(w) = env_norm(var) {
            push_unique(&mut os_roots, w.clone());
            push_unique(&mut sys_windows_dirs, w);
        }
    }
    for var in ["ProgramFiles", "ProgramFiles(x86)", "ProgramData"] {
        if let Some(v) = env_norm(var) {
            push_unique(&mut os_roots, v);
        }
    }
    if let Some(sys_drv) = env_norm("SystemDrive") {
        push_unique(&mut os_roots, format!(r"{sys_drv}\users"));
    }
    for root in &os_roots {
        if path_is_equal_or_ancestor(norm, root) {
            return Some("Windows 系统核心根目录或祖先目录");
        }
    }
    for win_dir in &sys_windows_dirs {
        for sub in ["system32", "syswow64", "winsxs", "boot", "systemapps"] {
            let core = format!(r"{win_dir}\{sub}");
            if path_is_equal_or_descendant(norm, &core) || path_is_equal_or_ancestor(norm, &core) {
                return Some("Windows 核心系统目录");
            }
        }
    }

    // 4. Concrete machine-anchored hard red-line paths & ANCESTOR PENETRATION GUARD.
    // Deleting ANY ancestor of a concrete protected path (e.g., USERPROFILE, AppData\Roaming,
    // AppData\Roaming\Cursor, ~/.gemini/antigravity, ~/.lmstudio) is strictly blocked!
    if let Some(home_norm) = env_norm("USERPROFILE") {
        if path_is_equal_or_ancestor(norm, &home_norm) {
            return Some("用户根目录或其祖先目录");
        }
        const USER_CONTAINER_ROOTS: &[&str] = &[
            "appdata",
            r"appdata\local",
            r"appdata\roaming",
            r"appdata\locallow",
            "desktop",
            "documents",
            "downloads",
            "pictures",
            "videos",
            "music",
            ".gemini",
            ".codex",
            ".claude",
            ".cursor",
            ".docker",
            ".lmstudio",
        ];
        for rel in USER_CONTAINER_ROOTS {
            if norm == format!(r"{home_norm}\{rel}") {
                return Some("用户核心顶层目录（请双击钻取进入后清理具体子项）");
            }
        }

        const CONCRETE_PROTECTED_ANCHORS: &[&str] = &[
            ".ssh",
            ".aws",
            ".kube",
            ".gnupg",
            r".docker\config.json",
            r".claude\settings.json",
            r".claude\skills",
            r".claude\rules",
            r".claude\commands",
            r".claude\projects",
            r".codex\config.toml",
            r".codex\auth.json",
            r".codex\skills",
            r".codex\instructions.md",
            r".gemini\config",
            r".gemini\settings.json",
            r".gemini\antigravity\knowledge",
            r".gemini\antigravity\skills",
            r".gemini\antigravity\rules",
            r".gemini\antigravity\builtin",
            r".lmstudio\backends",
            r".cache\lm-studio\backends",
            r"appdata\roaming\cursor\user\globalstorage\state.vscdb",
            r"appdata\roaming\cursor\user\settings.json",
            r"appdata\roaming\code\user\globalstorage\state.vscdb",
            r"appdata\roaming\code\user\settings.json",
            r"appdata\roaming\code - insiders\user\globalstorage\state.vscdb",
            r"appdata\roaming\windsurf\user\globalstorage\state.vscdb",
        ];
        for rel in CONCRETE_PROTECTED_ANCHORS {
            let anchor = format!(r"{home_norm}\{rel}");
            if path_is_equal_or_ancestor(norm, &anchor) {
                return Some("祖先目录穿透防护：该目录包含受保护的密钥、AI 配置、状态库或推理引擎");
            }
        }
    }

    if let Some(local_appdata_norm) = env_norm("LOCALAPPDATA") {
        if path_is_equal_or_ancestor(norm, &local_appdata_norm) {
            return Some("用户 LocalAppData 根目录或其祖先目录");
        }
    }

    if let Some(appdata_norm) = env_norm("APPDATA") {
        if path_is_equal_or_ancestor(norm, &appdata_norm) {
            return Some("用户 AppData\\Roaming 根目录或其祖先目录");
        }
        for ide in ["cursor", "code", "code - insiders", "windsurf"] {
            let state_anchor = format!(r"{appdata_norm}\{ide}\user\globalstorage\state.vscdb");
            let settings_anchor = format!(r"{appdata_norm}\{ide}\user\settings.json");
            if path_is_equal_or_ancestor(norm, &state_anchor)
                || path_is_equal_or_ancestor(norm, &settings_anchor)
            {
                return Some("祖先目录穿透防护：该目录包含 IDE 核心配置与 state.vscdb");
            }
        }
    }

    // 5. Structural (user-agnostic) credential red-lines + ancestors.
    const CREDENTIAL_SEGMENTS: &[&str] = &[
        r"\.ssh",
        r"\.aws",
        r"\.kube",
        r"\.gnupg",
        r"\.docker\config.json",
    ];
    for seg in CREDENTIAL_SEGMENTS {
        if norm.ends_with(seg) || norm.contains(&format!(r"{seg}\")) {
            return Some("本机密钥/云凭据红线目录");
        }
    }
    if norm.ends_with(r"\.docker") {
        return Some("祖先目录穿透防护：.docker 目录包含 config.json 凭据");
    }

    // 6. LM Studio `backends` inference engine red-lines + ancestors.
    const LMSTUDIO_BACKENDS_SEGMENTS: &[&str] = &[
        r"\.lmstudio\backends",
        r"\.cache\lm-studio\backends",
        r"\lm-studio\backends",
        r"\lm studio\backends",
    ];
    for seg in LMSTUDIO_BACKENDS_SEGMENTS {
        if norm.ends_with(seg) || norm.contains(&format!(r"{seg}\")) {
            return Some("LM Studio 推理引擎目录 (backends) 禁止删除");
        }
    }
    if norm.ends_with(r"\.lmstudio") || norm.ends_with(r"\.cache\lm-studio") {
        return Some("祖先目录穿透防护：LM Studio 根目录包含 backends 推理引擎（请进入 models 清理）");
    }

    // 7. Structural AI core segments (exact or descendant).
    const AI_CORE_SEGMENTS: &[&str] = &[
        r"\.claude\settings.json",
        r"\.claude\settings.local.json",
        r"\.claude\skills",
        r"\.claude\rules",
        r"\.claude\commands",
        r"\.codex\config.toml",
        r"\.codex\auth.json",
        r"\.codex\skills",
        r"\.codex\instructions.md",
        r"\.gemini\config",
        r"\.gemini\settings.json",
        r"\.gemini\antigravity\knowledge",
        r"\.gemini\antigravity\skills",
        r"\.gemini\antigravity\rules",
        r"\.gemini\antigravity\builtin",
        r"\cursor\user\settings.json",
        r"\cursor\user\keybindings.json",
        r"\code\user\settings.json",
        r"\code\user\keybindings.json",
        r"\code - insiders\user\settings.json",
        r"\code - insiders\user\keybindings.json",
        r"\windsurf\user\settings.json",
        r"\windsurf\user\keybindings.json",
    ];
    for seg in AI_CORE_SEGMENTS {
        if norm.ends_with(seg) || norm.contains(&format!(r"{seg}\")) {
            return Some("AI 工具核心配置、记忆或技能目录");
        }
    }

    // 8. Structural ancestor directories whose deletion would wipe protected subtrees
    // (protects synthetic/other-user profiles such as `C:\Users\Dev\AppData\Roaming\Cursor`
    //  or `C:\Users\Dev\.gemini\antigravity` even when username != current `%USERPROFILE%`).
    const STRUCTURAL_ANCESTOR_SUFFIXES: &[&str] = &[
        r"\appdata",
        r"\appdata\local",
        r"\appdata\roaming",
        r"\appdata\locallow",
        r"\.gemini",
        r"\.gemini\antigravity",
        r"\.claude",
        r"\.claude\projects",
        r"\.codex",
        r"\.cursor",
        r"\appdata\roaming\cursor",
        r"\appdata\roaming\cursor\user",
        r"\cursor\user",
        r"\appdata\roaming\code",
        r"\appdata\roaming\code\user",
        r"\code\user",
        r"\appdata\roaming\code - insiders",
        r"\appdata\roaming\code - insiders\user",
        r"\code - insiders\user",
        r"\appdata\roaming\windsurf",
        r"\appdata\roaming\windsurf\user",
        r"\windsurf\user",
    ];
    for suffix in STRUCTURAL_ANCESTOR_SUFFIXES {
        if norm.ends_with(suffix) {
            return Some("祖先目录穿透防护：删除该目录将连带破坏核心配置、记忆库或 state.vscdb");
        }
    }

    // 9. Refined IDE `globalStorage` rules:
    // - Deleting `globalStorage` itself is blocked (ancestor of `state.vscdb`).
    // - `state.vscdb` (and `-wal`/`-shm`/`-journal`) are permanently hard-locked above.
    // - `state.vscdb.backup*` and Cline/Roo `tasks` subtrees are allowed for v0.2 review.
    // - All other `globalStorage` children remain hard-protected.
    const GLOBAL_STORAGE_SEGMENTS: &[&str] = &[
        r"\cursor\user\globalstorage",
        r"\code\user\globalstorage",
        r"\code - insiders\user\globalstorage",
        r"\windsurf\user\globalstorage",
    ];
    for seg in GLOBAL_STORAGE_SEGMENTS {
        if norm.ends_with(seg) {
            return Some("祖先目录穿透防护：IDE globalStorage 包含核心状态库 state.vscdb，禁止整目录删除");
        }
        let prefix = format!(r"{seg}\");
        if let Some(pos) = norm.find(&prefix) {
            let rel = &norm[pos + prefix.len()..];
            if !is_global_storage_review_carveout(rel) {
                return Some(
                    "IDE globalStorage 核心扩展与状态目录禁止直接删除（仅放行 state.vscdb.backup 与 Cline/Roo tasks 供审查）",
                );
            }
        }
    }

    // 10. Protect Claude project memory subtrees (`\.claude\projects\...\memory`)
    //     and any existing single project directory under `\.claude\projects\` that contains `memory`.
    if let Some(pos) = norm.find(r"\.claude\projects\") {
        let rel = &norm[pos + r"\.claude\projects\".len()..];
        if rel == "memory"
            || rel.ends_with(r"\memory")
            || rel.contains(r"\memory\")
        {
            return Some("Claude Code 项目记忆目录");
        }
        if !rel.is_empty() && !rel.contains('\\') {
            if let Some(orig) = original_path {
                if orig.join("memory").exists() {
                    return Some("祖先目录穿透防护：该 Claude 项目目录包含 memory 记忆库");
                }
            }
        }
    }

    None
}

/// Returns `Some(reason)` if `path` (or any of its canonicalized `..` / 8.3 / junction-resolved forms)
/// falls inside, equals, or is an ancestor of a hardcoded forbidden red-line zone.
pub fn is_hard_protected_path(path: &Path) -> Option<&'static str> {
    if is_dangerous_root_path(path) {
        return Some("系统目录或用户根目录");
    }
    if is_current_exe_inside(path) {
        return Some("当前运行的 Atlas 程序所在目录");
    }

    let candidates = collect_security_path_candidates(path);
    if candidates.is_empty() {
        return Some("无效空路径");
    }

    for cand in &candidates {
        if let Some(reason) = check_single_norm_hard_protected(cand, Some(path)) {
            return Some(reason);
        }
    }

    None
}

/// Check if `display_path` matches, lies under (descendant), OR is an ANCESTOR of any entry
/// in `entries` (bidirectional whitelist protection with full canonicalization).
pub fn is_whitelisted_in_slice(entries: &[WhitelistEntry], display_path: &str) -> bool {
    if entries.is_empty() {
        return false;
    }
    let target_candidates = collect_security_path_candidates(Path::new(display_path));
    if target_candidates.is_empty() {
        return false;
    }

    entries.iter().any(|e| {
        let mut entry_keys = Vec::with_capacity(4);
        push_unique(&mut entry_keys, lexical_normalize_windows_key(&e.path_key));
        if !e.display_path.is_empty() {
            for k in collect_security_path_candidates(Path::new(&e.display_path)) {
                push_unique(&mut entry_keys, k);
            }
        }

        target_candidates.iter().any(|cand| {
            entry_keys.iter().any(|ek| {
                // Exact match, target inside whitelisted dir, OR target is ancestor of whitelisted dir!
                cand == ek
                    || cand.starts_with(&format!(r"{ek}\"))
                    || ek.starts_with(&format!(r"{cand}\"))
            })
        })
    })
}

pub fn try_list_whitelist(atlas_db_path: &Path) -> Result<Vec<WhitelistEntry>> {
    try_list_whitelist_entries(atlas_db_path)
}

pub fn try_add_whitelist(
    atlas_db_path: &Path,
    display_path: &str,
    label: &str,
) -> Result<WhitelistEntry> {
    try_upsert_whitelist_entry(atlas_db_path, display_path, label)
}

pub fn try_remove_whitelist(atlas_db_path: &Path, path_key_or_display: &str) -> Result<()> {
    try_delete_whitelist_entry(atlas_db_path, path_key_or_display)
}

/// Fail-closed whitelist check: propagates SQLite read/parse errors so corrupt or locked
/// whitelist databases NEVER silently allow deletion of protected paths.
pub fn try_is_path_whitelisted(atlas_db_path: &Path, path: &Path) -> Result<bool> {
    let entries = try_list_whitelist_entries(atlas_db_path)?;
    Ok(is_whitelisted_in_slice(&entries, &path.to_string_lossy()))
}

pub fn list_whitelist(atlas_db_path: &Path) -> Vec<WhitelistEntry> {
    list_whitelist_entries(atlas_db_path)
}

pub fn add_whitelist(atlas_db_path: &Path, display_path: &str, label: &str) -> WhitelistEntry {
    upsert_whitelist_entry(atlas_db_path, display_path, label)
}

pub fn remove_whitelist(atlas_db_path: &Path, path_key_or_display: &str) {
    delete_whitelist_entry(atlas_db_path, path_key_or_display);
}

pub fn is_path_whitelisted(atlas_db_path: &Path, path: &Path) -> bool {
    // Fail-closed fallback: if DB read fails, treat path as protected/whitelisted!
    match try_list_whitelist_entries(atlas_db_path) {
        Ok(entries) => is_whitelisted_in_slice(&entries, &path.to_string_lossy()),
        Err(_) => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::warmup_cache::norm_cache_path_key;

    #[test]
    fn protects_credentials_and_ai_configs() {
        assert!(is_hard_protected_path(Path::new(r"C:\Users\Dev\.ssh\id_ed25519")).is_some());
        assert!(is_hard_protected_path(Path::new(r"C:\Users\Dev\.aws\credentials")).is_some());
        assert!(is_hard_protected_path(Path::new(r"C:\Users\Dev\.claude\settings.json")).is_some());
        assert!(is_hard_protected_path(Path::new(r"C:\Users\Dev\.codex\config.toml")).is_some());
        assert!(is_hard_protected_path(Path::new(r"C:\Users\Dev\.gemini\antigravity\knowledge\x")).is_some());
        assert!(is_hard_protected_path(Path::new(r"C:\Users\Dev\Proj\AGENTS.md")).is_some());
        assert!(is_hard_protected_path(Path::new(r"C:\Users\Dev\NTUSER.DAT")).is_some());
        if let Ok(home) = std::env::var("USERPROFILE") {
            let p = Path::new(&home).join("AppData");
            assert!(is_hard_protected_path(&p).is_some());
            let sub = Path::new(&home).join(r"AppData\Local\Temp");
            assert!(is_hard_protected_path(&sub).is_none());
        }
        assert!(is_hard_protected_path(Path::new(r"C:\Users\Dev\.claude\debug")).is_none());
        assert!(is_hard_protected_path(Path::new(r"C:\Users\Dev\.cargo\registry\cache")).is_none());
    }

    #[test]
    fn whitelist_matches_exact_descendants_and_ancestors() {
        let entries = vec![WhitelistEntry {
            path_key: norm_cache_path_key(r"C:\Users\Dev\Documents\RepoAstra"),
            display_path: r"C:\Users\Dev\Documents\RepoAstra".to_string(),
            label: "RepoAstra".to_string(),
            added_s: 1,
        }];
        assert!(is_whitelisted_in_slice(
            &entries,
            r"C:\Users\Dev\Documents\RepoAstra"
        ));
        assert!(is_whitelisted_in_slice(
            &entries,
            r"C:\Users\Dev\Documents\RepoAstra\target"
        ));
        assert!(is_whitelisted_in_slice(
            &entries,
            r"C:\Users\Dev\Documents"
        ));
        assert!(!is_whitelisted_in_slice(
            &entries,
            r"C:\Users\Dev\Documents\RepoAstra2"
        ));
    }
}
