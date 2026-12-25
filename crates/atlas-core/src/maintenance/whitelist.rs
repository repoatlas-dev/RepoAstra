//! Hardcoded safety red-lines & user-managed Whitelist (Mole parity).
//!
//! Guarantees that credentials, AI configs/memories/skills, OS roots, current running exe,
//! and any user-whitelisted directory or file are NEVER targeted or deleted.

use crate::platform::{is_current_exe_inside, is_dangerous_root_path};
use crate::warmup_cache::{
    WhitelistEntry, delete_whitelist_entry, list_whitelist_entries, norm_cache_path_key,
    upsert_whitelist_entry,
};
use std::path::Path;

/// Human-readable summary of hardcoded protected zones shown transparently in AI Care / Settings.
pub fn hardcoded_protected_zones_summary() -> Vec<String> {
    vec![
        "~/.ssh、~/.aws、~/.kube、~/.gnupg（密钥与凭据目录）".to_string(),
        "~/.claude/settings.json、CLAUDE.md、skills、projects/*/memory".to_string(),
        "~/.codex/config.toml、auth.json、skills".to_string(),
        "~/.gemini/config、antigravity/knowledge、skills、rules".to_string(),
        "Cursor / VS Code User/settings.json、keybindings.json、state.vscdb".to_string(),
        "AGENTS.md、SKILL.md 以及当前运行的 atlas-desktop.exe 目录".to_string(),
    ]
}

/// Returns `Some(reason)` if `path` falls inside a hardcoded forbidden red-line zone.
pub fn is_hard_protected_path(path: &Path) -> Option<&'static str> {
    if is_dangerous_root_path(path) {
        return Some("系统目录或用户根目录");
    }
    if is_current_exe_inside(path) {
        return Some("当前运行的 Atlas 程序所在目录");
    }

    let norm = norm_cache_path_key(&path.to_string_lossy());
    if norm.is_empty() {
        return Some("无效空路径");
    }

    // Extract filename for exact config or Windows user hive protection.
    let file_name = norm.rsplit('\\').next().unwrap_or("");
    if matches!(
        file_name,
        "agents.md"
            | "claude.md"
            | "skill.md"
            | ".npmrc"
            | ".pypirc"
            | ".git-credentials"
            | "state.vscdb"
            | "id_rsa"
            | "id_ed25519"
            | "ntuser.dat"
            | "ntuser.dat.log1"
            | "ntuser.dat.log2"
            | "usrclass.dat"
    ) {
        return Some("核心配置、规则、系统注册表或凭据文件");
    }

    // Protect critical top-level user/AI container roots from whole-folder deletion
    // (exact match only — users can still drill inside and clean specific cache subfolders).
    if let Ok(home) = std::env::var("USERPROFILE") {
        let home_norm = norm_cache_path_key(&home);
        if !home_norm.is_empty() {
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
            ];
            for rel in USER_CONTAINER_ROOTS {
                if norm == format!(r"{home_norm}\{rel}") {
                    return Some("用户核心顶层目录（请双击钻取进入后清理具体子项）");
                }
            }
        }
    }

    // Protect core Windows OS directories from recursive deletion.
    if norm.starts_with(r"c:\windows\system32")
        || norm.starts_with(r"c:\windows\syswow64")
        || norm.starts_with(r"c:\windows\winsxs")
    {
        return Some("Windows 核心系统目录");
    }

    // Protected path segments (substring match with boundary guards).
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
        r"\cursor\user\globalstorage",
        r"\code\user\settings.json",
        r"\code\user\keybindings.json",
        r"\code\user\globalstorage",
    ];
    for seg in AI_CORE_SEGMENTS {
        if norm.ends_with(seg) || norm.contains(&format!(r"{seg}\")) {
            return Some("AI 工具核心配置、记忆或技能目录");
        }
    }

    // Protect Claude project memory subtrees (`\.claude\projects\...\memory`)
    if norm.contains(r"\.claude\projects\")
        && (norm.ends_with(r"\memory") || norm.contains(r"\memory\"))
    {
        return Some("Claude Code 项目记忆目录");
    }

    None
}

/// Check if `display_path` matches or lies under any entry in `entries`.
pub fn is_whitelisted_in_slice(entries: &[WhitelistEntry], display_path: &str) -> bool {
    if entries.is_empty() {
        return false;
    }
    let norm = norm_cache_path_key(display_path);
    entries.iter().any(|e| {
        norm == e.path_key
            || norm.starts_with(&format!(r"{}\", e.path_key))
    })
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
    let entries = list_whitelist_entries(atlas_db_path);
    is_whitelisted_in_slice(&entries, &path.to_string_lossy())
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn whitelist_matches_exact_and_descendants() {
        let entries = vec![WhitelistEntry {
            path_key: norm_cache_path_key(r"C:\Users\Dev\Documents\RepoAtlas"),
            display_path: r"C:\Users\Dev\Documents\RepoAtlas".to_string(),
            label: "RepoAtlas".to_string(),
            added_s: 1,
        }];
        assert!(is_whitelisted_in_slice(
            &entries,
            r"C:\Users\Dev\Documents\RepoAtlas"
        ));
        assert!(is_whitelisted_in_slice(
            &entries,
            r"C:\Users\Dev\Documents\RepoAtlas\target"
        ));
        assert!(!is_whitelisted_in_slice(
            &entries,
            r"C:\Users\Dev\Documents\RepoAtlas2"
        ));
    }
}
