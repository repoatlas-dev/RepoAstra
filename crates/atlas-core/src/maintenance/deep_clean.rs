//! P1 Mole-Parity Deep Clean Engine:
//! 1. **AI Cleanup & Care (`ai_care`)**: Antigravity, Claude Code, Codex, Cursor caches/logs/worktrees,
//!    plus Ollama / HuggingFace / LM Studio local model weights (Review, never auto-selected).
//! 2. **Global Dev Caches (`dev_caches`)**: Cargo, pnpm, npm, yarn, bun, pip, uv, conda, Gradle, Maven,
//!    NuGet, Go mod/build cache, plus Docker/WSL VHDX read-only size advisory.
//! 3. **Windows System & App Junk (`system_junk`)**: `%TEMP%`, CrashDumps, Windows Recycle Bin,
//!    Edge/Chrome/Brave caches, VS Code / JetBrains caches & logs.
//! 4. **Residual Installers (`installers`)**: `Downloads` & `Desktop` `.exe`/`.msi`/`.msix` files
//!    (all Review tier, never auto-selected; flags stale `>14 days && >10 MB`).
//!
//! All directory scans run in parallel over `NtQueryDirectoryFileEx` (`fast_dir_stats`),
//! respect hardcoded red-lines + user Whitelist, and persist snapshots in `warmup_cache.sqlite`.

use crate::error::{AtlasError, Result};
use crate::maintenance::whitelist::{
    hardcoded_protected_zones_summary, is_hard_protected_path, is_whitelisted_in_slice,
};
use crate::platform::{
    adaptive_worker_count, delete_path_guarded, empty_recycle_bin, fast_dir_stats_with_workers,
    fast_list_children, move_batch_to_recycle_bin, query_recycle_bin_stats,
};
use crate::state::db::now_unix_s;
use crate::warmup_cache::{
    WhitelistEntry, list_whitelist_entries, load_maintenance_cache_json,
    save_maintenance_cache_json, try_list_whitelist_entries,
};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::Instant;
use tokio_util::sync::CancellationToken;

const DEEP_CLEAN_CACHE_KEY: &str = "deep_clean_v1";
/// Cap single cache directory walk at 150k entries so massive caches remain sub-second.
const CACHE_SCAN_MAX_ENTRIES: usize = 150_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeepCleanItem {
    pub id: String,
    pub category: String, // "ai_care" | "dev_caches" | "system_junk" | "installers"
    pub group: String,
    pub title: String,
    pub path: String,
    pub bytes: u64,
    pub file_count: usize,
    pub capped: bool,
    pub tier: String, // "safe" | "review" | "advisory"
    pub default_checked: bool,
    pub action_kind: String, // "delete_path" | "delete_dir_contents" | "empty_recycle_bin" | "advisory_only"
    pub reason: String,
    pub risk_note: Option<String>,
    pub last_modified_s: i64,
    pub stale_days: i64,
    pub is_stale_highlight: bool,
    pub whitelisted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeepCleanCategorySummary {
    pub category: String,
    pub label: String,
    pub total_bytes: u64,
    pub safe_bytes: u64,
    pub item_count: usize,
    pub safe_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeepCleanSnapshot {
    pub scanned_at_s: i64,
    pub scan_duration_ms: u64,
    pub from_cache: bool,
    pub total_bytes: u64,
    pub safe_bytes: u64,
    pub categories: Vec<DeepCleanCategorySummary>,
    pub items: Vec<DeepCleanItem>,
    pub protected_summary: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeepCleanOutcome {
    pub id: String,
    pub title: String,
    pub ok: bool,
    pub message: String,
    pub freed_bytes: u64,
    pub retry_permanent_eligible: bool,
}

#[derive(Debug, Clone)]
struct CandidateTarget {
    id: String,
    category: &'static str,
    group: String,
    title: String,
    path: PathBuf,
    tier: &'static str,
    default_checked: bool,
    action_kind: &'static str,
    reason: String,
    risk_note: Option<String>,
}

fn env_path(key: &str) -> Option<PathBuf> {
    std::env::var_os(key)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

fn push_if_exists(targets: &mut Vec<CandidateTarget>, t: CandidateTarget) {
    if t.path.exists() && is_hard_protected_path(&t.path).is_none() {
        targets.push(t);
    }
}

fn build_static_candidates() -> Vec<CandidateTarget> {
    let mut targets = Vec::with_capacity(64);
    let home = env_path("USERPROFILE");
    let local = env_path("LOCALAPPDATA");
    let roaming = env_path("APPDATA");
    let temp = env_path("TEMP");

    // ------------------------------------------------------------------
    // 1. AI Cleanup & Care (`ai_care`)
    // ------------------------------------------------------------------
    if let Some(ref h) = home {
        // Claude Code caches/logs (Safe) vs sessions (Review)
        let claude = h.join(".claude");
        for (sub, label, reason) in [
            ("debug", "Claude Code 调试日志", "运行时调试日志，可随时重新生成"),
            ("paste-cache", "Claude Code 粘贴缓存", "临时粘贴板内容缓存，删后无影响"),
            ("cache", "Claude Code 运行缓存", "临时运行缓存，不影响配置与对话"),
            ("shell-snapshots", "Claude Code Shell 快照", "历史终端环境快照，可安全清理"),
            ("file-history", "Claude Code 文件历史快照", "编辑回退临时副本，通常可清理释放空间"),
            ("todos", "Claude Code 旧任务缓存", "旧会话任务列表临时文件"),
        ] {
            push_if_exists(
                &mut targets,
                CandidateTarget {
                    id: format!("ai:claude:{sub}"),
                    category: "ai_care",
                    group: "Claude Code".to_string(),
                    title: label.to_string(),
                    path: claude.join(sub),
                    tier: "safe",
                    default_checked: true,
                    action_kind: "delete_dir_contents",
                    reason: reason.to_string(),
                    risk_note: None,
                },
            );
        }
        // Claude worktrees under ~/.claude/worktrees
        push_if_exists(
            &mut targets,
            CandidateTarget {
                id: "ai:claude:worktrees".to_string(),
                category: "ai_care",
                group: "Claude Code".to_string(),
                title: "Claude Code 临时 Worktrees".to_string(),
                path: claude.join("worktrees"),
                tier: "review",
                default_checked: false,
                action_kind: "delete_dir_contents",
                reason: "并发 Agent 遗留的独立 Git worktree 工作目录".to_string(),
                risk_note: Some("清理前建议确认其中没有未合入的实验代码".to_string()),
            },
        );

        // Codex caches/logs (Safe) vs sessions/worktrees (Review)
        let codex = h.join(".codex");
        for (sub, label, reason) in [
            ("log", "Codex 运行日志", "历史运行与诊断日志，可安全清理"),
            ("tmp", "Codex 临时目录", "执行过程中留下的临时文件"),
            ("cache", "Codex 运行缓存", "可重建缓存，保留 config.toml 与 auth.json"),
        ] {
            push_if_exists(
                &mut targets,
                CandidateTarget {
                    id: format!("ai:codex:{sub}"),
                    category: "ai_care",
                    group: "Codex".to_string(),
                    title: label.to_string(),
                    path: codex.join(sub),
                    tier: "safe",
                    default_checked: true,
                    action_kind: "delete_dir_contents",
                    reason: reason.to_string(),
                    risk_note: None,
                },
            );
        }
        push_if_exists(
            &mut targets,
            CandidateTarget {
                id: "ai:codex:worktrees".to_string(),
                category: "ai_care",
                group: "Codex".to_string(),
                title: "Codex 临时 Worktrees".to_string(),
                path: codex.join("worktrees"),
                tier: "review",
                default_checked: false,
                action_kind: "delete_dir_contents",
                reason: "Codex 创建的临时 worktree 沙箱目录".to_string(),
                risk_note: Some("请确认无未提交改动后再清理".to_string()),
            },
        );

        // Antigravity temp caches/recordings/logs (strictly skips config/knowledge/skills/rules)
        let agy = h.join(".gemini").join("antigravity");
        for (sub, label, reason) in [
            ("browser_recordings", "Antigravity 浏览器录制缓存", "历史浏览器自动化录屏与截图缓存"),
            ("cache", "Antigravity 运行缓存", "可重建运行缓存，不影响配置与知识库"),
            ("logs", "Antigravity 运行日志", "旧诊断日志，可安全清理"),
            ("tmp", "Antigravity 临时目录", "临时中转文件"),
        ] {
            push_if_exists(
                &mut targets,
                CandidateTarget {
                    id: format!("ai:agy:{sub}"),
                    category: "ai_care",
                    group: "Antigravity".to_string(),
                    title: label.to_string(),
                    path: agy.join(sub),
                    tier: "safe",
                    default_checked: true,
                    action_kind: "delete_dir_contents",
                    reason: reason.to_string(),
                    risk_note: None,
                },
            );
        }

        // Cursor worktrees under ~/.cursor/worktrees
        push_if_exists(
            &mut targets,
            CandidateTarget {
                id: "ai:cursor:worktrees".to_string(),
                category: "ai_care",
                group: "Cursor".to_string(),
                title: "Cursor 临时 Worktrees".to_string(),
                path: h.join(".cursor").join("worktrees"),
                tier: "review",
                default_checked: false,
                action_kind: "delete_dir_contents",
                reason: "Cursor 并发 Agent 生成的孤立工作树目录".to_string(),
                risk_note: Some("清理前建议核对是否存在未提交改动".to_string()),
            },
        );

        // Local AI Model Weights (Review ONLY — never auto-selected!)
        push_if_exists(
            &mut targets,
            CandidateTarget {
                id: "ai:models:ollama".to_string(),
                category: "ai_care",
                group: "本地大模型权重".to_string(),
                title: "Ollama 本地模型库".to_string(),
                path: h.join(".ollama").join("models"),
                tier: "review",
                default_checked: false,
                action_kind: "delete_dir_contents",
                reason: "已下载的本地 Ollama 模型权重文件（通常数 GB 到数十 GB）".to_string(),
                risk_note: Some("删除后需重新 `ollama pull` 下载，默认不勾选".to_string()),
            },
        );
        push_if_exists(
            &mut targets,
            CandidateTarget {
                id: "ai:models:huggingface".to_string(),
                category: "ai_care",
                group: "本地大模型权重".to_string(),
                title: "Hugging Face 模型缓存".to_string(),
                path: h.join(".cache").join("huggingface").join("hub"),
                tier: "review",
                default_checked: false,
                action_kind: "delete_dir_contents",
                reason: "Transformers / Diffusers 下载的本地权重与分词器缓存".to_string(),
                risk_note: Some("重新下载耗时较长，默认不勾选".to_string()),
            },
        );
        push_if_exists(
            &mut targets,
            CandidateTarget {
                id: "ai:models:lmstudio".to_string(),
                category: "ai_care",
                group: "本地大模型权重".to_string(),
                title: "LM Studio 本地模型".to_string(),
                path: h.join(".lmstudio").join("models"),
                tier: "review",
                default_checked: false,
                action_kind: "delete_dir_contents",
                reason: "LM Studio 下载的 GGUF / MLX 权重文件".to_string(),
                risk_note: Some("删除后需重新下载模型，默认不勾选".to_string()),
            },
        );
    }

    if let Some(ref r) = roaming {
        let cursor_roam = r.join("Cursor");
        for (sub, label) in [
            ("Cache", "Cursor HTTP 缓存"),
            ("CachedData", "Cursor V8 字节码缓存"),
            ("Code Cache", "Cursor 代码缓存"),
            ("GPUCache", "Cursor GPU 着色器缓存"),
            ("logs", "Cursor 历史日志"),
            ("Crashpad", "Cursor 崩溃转储"),
        ] {
            push_if_exists(
                &mut targets,
                CandidateTarget {
                    id: format!("ai:cursor_app:{sub}"),
                    category: "ai_care",
                    group: "Cursor".to_string(),
                    title: label.to_string(),
                    path: cursor_roam.join(sub),
                    tier: "safe",
                    default_checked: true,
                    action_kind: "delete_dir_contents",
                    reason: "Cursor 桌面端可再生缓存/日志（完整保留 User 配置与状态库）".to_string(),
                    risk_note: None,
                },
            );
        }
    }

    // ------------------------------------------------------------------
    // 2. Global Dev Caches (`dev_caches`)
    // ------------------------------------------------------------------
    let cargo_home = env_path("CARGO_HOME").or_else(|| home.as_ref().map(|h| h.join(".cargo")));
    if let Some(ref ch) = cargo_home {
        push_if_exists(
            &mut targets,
            CandidateTarget {
                id: "dev:cargo:registry_cache".to_string(),
                category: "dev_caches",
                group: "Rust / Cargo".to_string(),
                title: "Cargo 下载包缓存 (registry/cache)".to_string(),
                path: ch.join("registry").join("cache"),
                tier: "safe",
                default_checked: true,
                action_kind: "delete_dir_contents",
                reason: "已下载的 .crate 压缩包缓存，下次编译按需拉取，不影响工具链".to_string(),
                risk_note: None,
            },
        );
        push_if_exists(
            &mut targets,
            CandidateTarget {
                id: "dev:cargo:registry_src".to_string(),
                category: "dev_caches",
                group: "Rust / Cargo".to_string(),
                title: "Cargo 解压源码缓存 (registry/src)".to_string(),
                path: ch.join("registry").join("src"),
                tier: "safe",
                default_checked: true,
                action_kind: "delete_dir_contents",
                reason: "历史版本依赖解压源码目录，删后 Cargo 会自动重新解压".to_string(),
                risk_note: None,
            },
        );
        push_if_exists(
            &mut targets,
            CandidateTarget {
                id: "dev:cargo:git_checkouts".to_string(),
                category: "dev_caches",
                group: "Rust / Cargo".to_string(),
                title: "Cargo Git 依赖检出缓存".to_string(),
                path: ch.join("git").join("checkouts"),
                tier: "safe",
                default_checked: true,
                action_kind: "delete_dir_contents",
                reason: "Git 来源依赖的本地检出副本，构建时自动恢复".to_string(),
                risk_note: None,
            },
        );
    }

    if let Some(ref l) = local {
        // Node / JS package managers
        for (id, group, title, path, tier, def_chk, reason, risk) in [
            (
                "dev:pnpm:store",
                "Node / JS",
                "pnpm 全局内容寻址仓库 (pnpm/store)",
                l.join("pnpm").join("store"),
                "review",
                false,
                "pnpm 硬链接共享仓库；清理后下次 `pnpm install` 会重新下载所需包",
                Some("建议优先在终端跑 `pnpm store prune` 精准清除孤立包，全清默认不勾选"),
            ),
            (
                "dev:npm:cache",
                "Node / JS",
                "npm 全局缓存 (npm-cache)",
                l.join("npm-cache"),
                "safe",
                true,
                "npm HTTP 下载缓存，删后不影响现有项目运行",
                None,
            ),
            (
                "dev:yarn:cache",
                "Node / JS",
                "Yarn 全局缓存",
                l.join("Yarn").join("Cache"),
                "safe",
                true,
                "Yarn 本地包下载缓存，可安全回收",
                None,
            ),
            (
                "dev:pip:cache",
                "Python",
                "pip 全局下载缓存",
                l.join("pip").join("Cache"),
                "safe",
                true,
                "Python wheel / sdist 下载缓存，删后不影响虚拟环境",
                None,
            ),
            (
                "dev:uv:cache",
                "Python",
                "uv 全局缓存",
                l.join("uv").join("cache"),
                "safe",
                true,
                "uv 包管理器本地下载与构建缓存，可安全清理",
                None,
            ),
            (
                "dev:nuget:v3cache",
                ".NET / NuGet",
                "NuGet HTTP v3 缓存",
                l.join("NuGet").join("v3-cache"),
                "safe",
                true,
                "NuGet 包元数据与 HTTP 缓存",
                None,
            ),
            (
                "dev:go:build",
                "Go",
                "Go 编译缓存 (go-build)",
                l.join("go-build"),
                "safe",
                true,
                "Go 增量构建缓存，删后下次 `go build` 自动重建",
                None,
            ),
        ] {
            push_if_exists(
                &mut targets,
                CandidateTarget {
                    id: id.to_string(),
                    category: "dev_caches",
                    group: group.to_string(),
                    title: title.to_string(),
                    path,
                    tier,
                    default_checked: def_chk,
                    action_kind: "delete_dir_contents",
                    reason: reason.to_string(),
                    risk_note: risk.map(|s| s.to_string()),
                },
            );
        }

        // Docker Desktop / WSL VHDX read-only size advisory (NEVER raw-delete virtual disks!)
        let docker_vhdx = l
            .join("Docker")
            .join("wsl")
            .join("disk")
            .join("docker_data.vhdx");
        let docker_vhdx_legacy = l
            .join("Docker")
            .join("wsl")
            .join("data")
            .join("ext4.vhdx");
        for (idx, vhdx) in [docker_vhdx, docker_vhdx_legacy].into_iter().enumerate() {
            if vhdx.is_file() {
                push_if_exists(
                    &mut targets,
                    CandidateTarget {
                        id: format!("dev:docker:vhdx:{idx}"),
                        category: "dev_caches",
                        group: "Docker / WSL".to_string(),
                        title: "Docker WSL 虚拟磁盘（只读提示）".to_string(),
                        path: vhdx,
                        tier: "advisory",
                        default_checked: false,
                        action_kind: "advisory_only",
                        reason: "检测到大型 Docker 虚拟磁盘；请用 `docker system prune` 与 `wsl --shutdown` 安全收缩，Atlas 禁止直接删 .vhdx".to_string(),
                        risk_note: Some("只读体积提醒，不会执行文件删除".to_string()),
                    },
                );
            }
        }
    }

    if let Some(ref r) = roaming {
        push_if_exists(
            &mut targets,
            CandidateTarget {
                id: "dev:npm:roaming_cache".to_string(),
                category: "dev_caches",
                group: "Node / JS".to_string(),
                title: "npm 缓存 (AppData/Roaming/npm-cache)".to_string(),
                path: r.join("npm-cache"),
                tier: "safe",
                default_checked: true,
                action_kind: "delete_dir_contents",
                reason: "旧版或全局 npm 缓存目录，可安全清理".to_string(),
                risk_note: None,
            },
        );
    }

    if let Some(ref h) = home {
        for (id, group, title, path, tier, def_chk, reason, risk) in [
            (
                "dev:bun:cache",
                "Node / JS",
                "Bun 全局包缓存",
                h.join(".bun").join("install").join("cache"),
                "safe",
                true,
                "Bun 包下载缓存，删后可自动重建",
                None,
            ),
            (
                "dev:conda:pkgs",
                "Python",
                "Conda 包缓存 (.conda/pkgs)",
                h.join(".conda").join("pkgs"),
                "safe",
                true,
                "Conda 解压与 tarball 缓存包",
                None,
            ),
            (
                "dev:gradle:caches",
                "Java / JVM",
                "Gradle 全局缓存 (.gradle/caches)",
                h.join(".gradle").join("caches"),
                "safe",
                true,
                "Gradle 构建与依赖缓存，删后下次构建重新拉取",
                None,
            ),
            (
                "dev:maven:m2",
                "Java / JVM",
                "Maven 本地仓库 (.m2/repository)",
                h.join(".m2").join("repository"),
                "review",
                false,
                "Maven 本地依赖库，重新下载可能较慢",
                Some("大体积 Java 项目重拉依赖较耗时，默认不勾选"),
            ),
            (
                "dev:nuget:packages",
                ".NET / NuGet",
                "NuGet 全局包目录 (.nuget/packages)",
                h.join(".nuget").join("packages"),
                "review",
                false,
                "NuGet 还原缓存包目录，删后需 `dotnet restore`",
                Some("建议确认无需离线还原后再清理"),
            ),
            (
                "dev:go:modcache",
                "Go",
                "Go Module 下载缓存",
                h.join("go").join("pkg").join("mod").join("cache"),
                "safe",
                true,
                "Go 模块下载 zip 缓存，可安全回收",
                None,
            ),
        ] {
            push_if_exists(
                &mut targets,
                CandidateTarget {
                    id: id.to_string(),
                    category: "dev_caches",
                    group: group.to_string(),
                    title: title.to_string(),
                    path,
                    tier,
                    default_checked: def_chk,
                    action_kind: "delete_dir_contents",
                    reason: reason.to_string(),
                    risk_note: risk.map(|s| s.to_string()),
                },
            );
        }
    }

    // ------------------------------------------------------------------
    // 3. Windows System & App Junk (`system_junk`)
    // ------------------------------------------------------------------
    if let Some(ref t) = temp {
        push_if_exists(
            &mut targets,
            CandidateTarget {
                id: "sys:windows:temp".to_string(),
                category: "system_junk",
                group: "Windows 临时文件".to_string(),
                title: "当前用户临时目录 (%TEMP%)".to_string(),
                path: t.clone(),
                tier: "safe",
                default_checked: true,
                action_kind: "delete_dir_contents",
                reason: "系统与应用临时中转文件（正在被占用的文件会自动跳过）".to_string(),
                risk_note: None,
            },
        );
    }

    if let Some(ref l) = local {
        push_if_exists(
            &mut targets,
            CandidateTarget {
                id: "sys:windows:crashdumps".to_string(),
                category: "system_junk",
                group: "Windows 临时文件".to_string(),
                title: "应用崩溃转储 (CrashDumps)".to_string(),
                path: l.join("CrashDumps"),
                tier: "safe",
                default_checked: true,
                action_kind: "delete_dir_contents",
                reason: "历史程序崩溃生成的 .dmp 转储文件，单文件常达数百 MB".to_string(),
                risk_note: None,
            },
        );

        // Browser caches (STRICTLY Cache_Data / Code Cache — never Cookies, Passwords, History, or Extensions!)
        for (id, group, title, path) in [
            (
                "sys:browser:edge_cache",
                "浏览器缓存",
                "Microsoft Edge 页面缓存",
                l.join("Microsoft")
                    .join("Edge")
                    .join("User Data")
                    .join("Default")
                    .join("Cache")
                    .join("Cache_Data"),
            ),
            (
                "sys:browser:edge_code_cache",
                "浏览器缓存",
                "Microsoft Edge JS/WASM 代码缓存",
                l.join("Microsoft")
                    .join("Edge")
                    .join("User Data")
                    .join("Default")
                    .join("Code Cache"),
            ),
            (
                "sys:browser:chrome_cache",
                "浏览器缓存",
                "Google Chrome 页面缓存",
                l.join("Google")
                    .join("Chrome")
                    .join("User Data")
                    .join("Default")
                    .join("Cache")
                    .join("Cache_Data"),
            ),
            (
                "sys:browser:chrome_code_cache",
                "浏览器缓存",
                "Google Chrome JS/WASM 代码缓存",
                l.join("Google")
                    .join("Chrome")
                    .join("User Data")
                    .join("Default")
                    .join("Code Cache"),
            ),
            (
                "sys:browser:brave_cache",
                "浏览器缓存",
                "Brave 页面缓存",
                l.join("BraveSoftware")
                    .join("Brave-Browser")
                    .join("User Data")
                    .join("Default")
                    .join("Cache")
                    .join("Cache_Data"),
            ),
        ] {
            push_if_exists(
                &mut targets,
                CandidateTarget {
                    id: id.to_string(),
                    category: "system_junk",
                    group: group.to_string(),
                    title: title.to_string(),
                    path,
                    tier: "safe",
                    default_checked: true,
                    action_kind: "delete_dir_contents",
                    reason: "仅清浏览器静态与脚本缓存，不碰书签、登录态、密码和扩展".to_string(),
                    risk_note: None,
                },
            );
        }

        // JetBrains IDE caches & logs (scan children of %LOCALAPPDATA%\JetBrains)
        let jb_root = l.join("JetBrains");
        if let Some(children) = fast_list_children(&jb_root) {
            for ch in children {
                if !ch.is_dir || ch.is_reparse_point || ch.is_cloud_placeholder {
                    continue;
                }
                let ide_dir = jb_root.join(&ch.name);
                for (sub, label_suffix) in [("caches", "索引缓存"), ("log", "运行日志")] {
                    let sub_p = ide_dir.join(sub);
                    push_if_exists(
                        &mut targets,
                        CandidateTarget {
                            id: format!("sys:jetbrains:{}:{sub}", ch.name.to_ascii_lowercase()),
                            category: "system_junk",
                            group: "IDE 缓存与日志".to_string(),
                            title: format!("JetBrains {} {}", ch.name, label_suffix),
                            path: sub_p,
                            tier: "safe",
                            default_checked: true,
                            action_kind: "delete_dir_contents",
                            reason: "JetBrains IDE 可重建缓存/旧日志，保留配置与插件".to_string(),
                            risk_note: None,
                        },
                    );
                }
            }
        }
    }

    if let Some(ref r) = roaming {
        let vscode = r.join("Code");
        for (sub, label) in [
            ("Cache", "VS Code HTTP 缓存"),
            ("CachedData", "VS Code 字节码缓存"),
            ("Code Cache", "VS Code 代码缓存"),
            ("GPUCache", "VS Code GPU 缓存"),
            ("logs", "VS Code 历史日志"),
            ("Crashpad", "VS Code 崩溃转储"),
        ] {
            push_if_exists(
                &mut targets,
                CandidateTarget {
                    id: format!("sys:vscode:{sub}"),
                    category: "system_junk",
                    group: "IDE 缓存与日志".to_string(),
                    title: label.to_string(),
                    path: vscode.join(sub),
                    tier: "safe",
                    default_checked: true,
                    action_kind: "delete_dir_contents",
                    reason: "VS Code 桌面端可再生缓存/日志，保留 User 配置与扩展".to_string(),
                    risk_note: None,
                },
            );
        }
    }

    targets
}

fn scan_installers(now_s: i64, whitelist: &[WhitelistEntry]) -> Vec<DeepCleanItem> {
    let Some(home) = env_path("USERPROFILE") else {
        return Vec::new();
    };
    let roots = [
        ("Downloads", home.join("Downloads")),
        ("Desktop", home.join("Desktop")),
    ];
    let mut items = Vec::new();

    for (group_name, root_dir) in roots {
        let Some(entries) = fast_list_children(&root_dir) else {
            continue;
        };
        for ent in entries {
            if ent.is_reparse_point || ent.is_cloud_placeholder {
                continue;
            }
            if !ent.is_dir {
                maybe_push_installer(
                    &mut items,
                    group_name,
                    &root_dir.join(&ent.name),
                    &ent.name,
                    ent.allocated_size.max(ent.logical_size),
                    ent.last_write_s,
                    now_s,
                    whitelist,
                );
            } else {
                // Depth-2 check inside immediate subfolders of Downloads/Desktop (e.g. extracted setup folders)
                let sub_dir = root_dir.join(&ent.name);
                if let Some(sub_entries) = fast_list_children(&sub_dir) {
                    for sub in sub_entries {
                        if sub.is_dir || sub.is_reparse_point || sub.is_cloud_placeholder {
                            continue;
                        }
                        maybe_push_installer(
                            &mut items,
                            group_name,
                            &sub_dir.join(&sub.name),
                            &format!("{}/{}", ent.name, sub.name),
                            sub.allocated_size.max(sub.logical_size),
                            sub.last_write_s,
                            now_s,
                            whitelist,
                        );
                    }
                }
            }
        }
    }

    items.sort_by(|a, b| b.bytes.cmp(&a.bytes));
    items.truncate(120);
    items
}

#[allow(clippy::too_many_arguments)]
fn maybe_push_installer(
    out: &mut Vec<DeepCleanItem>,
    group: &str,
    full_path: &Path,
    display_name: &str,
    bytes: u64,
    mtime_s: i64,
    now_s: i64,
    whitelist: &[WhitelistEntry],
) {
    let lower = display_name.to_ascii_lowercase();
    let is_installer_ext = lower.ends_with(".exe")
        || lower.ends_with(".msi")
        || lower.ends_with(".msix")
        || lower.ends_with(".msixbundle")
        || lower.ends_with(".msp");
    // Ignore tiny <1 MB launchers/scripts to reduce noise
    if !is_installer_ext || bytes < 1024 * 1024 {
        return;
    }
    if is_hard_protected_path(full_path).is_some() {
        return;
    }
    let path_str = full_path.to_string_lossy().into_owned();
    let whitelisted = is_whitelisted_in_slice(whitelist, &path_str);
    let stale_days = if mtime_s > 0 {
        ((now_s - mtime_s).max(0)) / 86_400
    } else {
        0
    };
    let is_stale_highlight = stale_days >= 14 && bytes >= 10 * 1024 * 1024;
    let reason = if is_stale_highlight {
        format!("陈旧安装包（{stale_days} 天未动，位于 {group}），通常安装完即可删除")
    } else {
        format!("位于 {group} 的安装程序（{stale_days} 天前）")
    };

    out.push(DeepCleanItem {
        id: format!("installer:{}", crate::warmup_cache::norm_cache_path_key(&path_str)),
        category: "installers".to_string(),
        group: group.to_string(),
        title: display_name.to_string(),
        path: path_str,
        bytes,
        file_count: 1,
        capped: false,
        tier: "review".to_string(),
        default_checked: false, // Installers are ALWAYS Review — never auto-selected!
        action_kind: "delete_path".to_string(),
        reason,
        risk_note: Some("安装包默认不自动勾选，确认不再需要后再清理".to_string()),
        last_modified_s: mtime_s,
        stale_days,
        is_stale_highlight,
        whitelisted,
    });
}

fn summarize_categories(items: &[DeepCleanItem]) -> Vec<DeepCleanCategorySummary> {
    const CATS: &[(&str, &str)] = &[
        ("ai_care", "AI 工具清理"),
        ("dev_caches", "全局开发缓存"),
        ("system_junk", "系统与应用垃圾"),
        ("installers", "残余安装包"),
    ];
    CATS.iter()
        .map(|&(cat, label)| {
            let mut total_bytes = 0u64;
            let mut safe_bytes = 0u64;
            let mut item_count = 0usize;
            let mut safe_count = 0usize;
            for it in items.iter().filter(|i| i.category == cat && !i.whitelisted) {
                item_count += 1;
                if it.tier != "advisory" {
                    total_bytes = total_bytes.saturating_add(it.bytes);
                }
                if it.tier == "safe" && it.default_checked {
                    safe_bytes = safe_bytes.saturating_add(it.bytes);
                    safe_count += 1;
                }
            }
            DeepCleanCategorySummary {
                category: cat.to_string(),
                label: label.to_string(),
                total_bytes,
                safe_bytes,
                item_count,
                safe_count,
            }
        })
        .collect()
}

/// Load the cached `DeepCleanSnapshot` from `warmup_cache.sqlite` (<5ms instant UI paint)
/// and reapply the latest user whitelist immediately so whitelist toggles reflect instantaneously!
pub fn load_cached_deep_clean(atlas_db_path: &Path) -> Option<DeepCleanSnapshot> {
    let (json, _) = load_maintenance_cache_json(atlas_db_path, DEEP_CLEAN_CACHE_KEY)?;
    let mut snap = serde_json::from_str::<DeepCleanSnapshot>(&json).ok()?;
    let whitelist = list_whitelist_entries(atlas_db_path);
    for it in &mut snap.items {
        it.whitelisted = !it.path.is_empty() && is_whitelisted_in_slice(&whitelist, &it.path);
        if it.whitelisted {
            it.default_checked = false;
        }
    }
    snap.categories = summarize_categories(&snap.items);
    snap.total_bytes = snap.categories.iter().map(|c| c.total_bytes).sum();
    snap.safe_bytes = snap.categories.iter().map(|c| c.safe_bytes).sum();
    snap.from_cache = true;
    Some(snap)
}

/// Run a live parallel `NtQueryDirectoryFileEx` Deep Clean scan across all 4 categories and persist to cache.
pub fn scan_deep_clean(atlas_db_path: &Path, cancel: &CancellationToken) -> DeepCleanSnapshot {
    let start = Instant::now();
    let now_s = now_unix_s();
    let whitelist = list_whitelist_entries(atlas_db_path);
    let candidates = build_static_candidates();

    // Bounded worker pool across targets (avoids 25×10 = 250 thread oversubscription on NTFS!).
    let pool_workers = adaptive_worker_count().min(8);
    let queue = std::sync::Mutex::new(std::collections::VecDeque::from(candidates));
    let out_items = std::sync::Mutex::new(Vec::<DeepCleanItem>::with_capacity(64));

    let scanned_static: Vec<DeepCleanItem> = std::thread::scope(|scope| {
        for _ in 0..pool_workers {
            let q_ref = &queue;
            let out_ref = &out_items;
            let wl_ref = &whitelist;
            let cancel_c = cancel.clone();
            scope.spawn(move || loop {
                if cancel_c.is_cancelled() {
                    break;
                }
                let next_cand = { q_ref.lock().unwrap().pop_front() };
                let Some(cand) = next_cand else {
                    break;
                };
                let path_str = cand.path.to_string_lossy().into_owned();
                let whitelisted = is_whitelisted_in_slice(wl_ref, &path_str);
                // 2 inner workers per cache root inside bounded 8-worker outer pool = crisp ~16 max threads.
                let stats = fast_dir_stats_with_workers(
                    &cand.path,
                    Some(CACHE_SCAN_MAX_ENTRIES),
                    false,
                    2,
                    &cancel_c,
                );
                let bytes = stats.allocated_bytes.max(stats.logical_bytes);
                if bytes < 64 * 1024 && cand.tier != "advisory" {
                    continue;
                }
                let stale_days = if stats.latest_mtime_s > 0 {
                    ((now_s - stats.latest_mtime_s).max(0)) / 86_400
                } else {
                    0
                };
                out_ref.lock().unwrap().push(DeepCleanItem {
                    id: cand.id,
                    category: cand.category.to_string(),
                    group: cand.group,
                    title: cand.title,
                    path: path_str,
                    bytes,
                    file_count: stats.file_count,
                    capped: stats.capped,
                    tier: cand.tier.to_string(),
                    default_checked: cand.default_checked && !whitelisted,
                    action_kind: cand.action_kind.to_string(),
                    reason: cand.reason,
                    risk_note: cand.risk_note,
                    last_modified_s: stats.latest_mtime_s,
                    stale_days,
                    is_stale_highlight: false,
                    whitelisted,
                });
            });
        }

        let installers_handle = scope.spawn(|| scan_installers(now_s, &whitelist));
        let rb_handle = scope.spawn(query_recycle_bin_stats);

        let mut extras = Vec::new();
        if let Ok(inst) = installers_handle.join() {
            extras.extend(inst);
        }
        if let Ok((rb_bytes, rb_count)) = rb_handle.join() {
            if rb_bytes > 0 || rb_count > 0 {
                extras.push(DeepCleanItem {
                    id: "sys:windows:recycle_bin".to_string(),
                    category: "system_junk".to_string(),
                    group: "Windows 回收站".to_string(),
                    title: format!("Windows 回收站（{rb_count} 项）"),
                    path: String::new(),
                    bytes: rb_bytes,
                    file_count: rb_count as usize,
                    capped: false,
                    tier: "review".to_string(),
                    default_checked: false, // Emptying Recycle Bin is irreversible -> explicit opt-in!
                    action_kind: "empty_recycle_bin".to_string(),
                    reason: "一键清空 Windows 本地回收站释放已删文件空间".to_string(),
                    risk_note: Some("清空回收站不可撤销，默认不自动勾选".to_string()),
                    last_modified_s: now_s,
                    stale_days: 0,
                    is_stale_highlight: false,
                    whitelisted: false,
                });
            }
        }
        extras
    });

    let mut items = out_items.into_inner().unwrap();
    items.extend(scanned_static);
    items.sort_by(|a, b| {
        a.whitelisted
            .cmp(&b.whitelisted)
            .then_with(|| b.bytes.cmp(&a.bytes))
    });

    let categories = summarize_categories(&items);
    let total_bytes: u64 = categories.iter().map(|c| c.total_bytes).sum();
    let safe_bytes: u64 = categories.iter().map(|c| c.safe_bytes).sum();

    let snap = DeepCleanSnapshot {
        scanned_at_s: now_s,
        scan_duration_ms: start.elapsed().as_millis() as u64,
        from_cache: false,
        total_bytes,
        safe_bytes,
        categories,
        items,
        protected_summary: hardcoded_protected_zones_summary(),
    };

    if !cancel.is_cancelled() {
        if let Ok(json) = serde_json::to_string(&snap) {
            save_maintenance_cache_json(atlas_db_path, DEEP_CLEAN_CACHE_KEY, &json);
        }
    }
    snap
}

/// Delete children inside a cache directory (e.g. `%TEMP%`, Browser `Cache_Data`), gracefully
/// skipping locked/in-use children and strictly honoring hardcoded red-lines + whitelist.
fn clean_dir_contents_safe(
    atlas_db_path: &Path,
    dir: &Path,
    permanent: bool,
    whitelist: &[WhitelistEntry],
) -> Result<(usize, usize, u64)> {
    if let Some(reason) = is_hard_protected_path(dir) {
        return Err(AtlasError::InvalidArgument(format!(
            "安全拒绝（{reason}）：{}",
            dir.display()
        )));
    }
    if is_whitelisted_in_slice(whitelist, &dir.to_string_lossy()) {
        return Err(AtlasError::InvalidArgument(format!(
            "已加入白名单，跳过清理：{}",
            dir.display()
        )));
    }

    let Some(children) = fast_list_children(dir) else {
        return Err(AtlasError::Platform(format!(
            "无法完整枚举目录内容，已中止清理：{}",
            dir.display()
        )));
    };
    let mut targets: Vec<(PathBuf, u64)> = Vec::with_capacity(children.len());
    let mut skipped_protected = 0usize;
    for ch in children {
        if ch.is_reparse_point || ch.is_cloud_placeholder {
            skipped_protected += 1;
            continue;
        }
        let p = dir.join(&ch.name);
        if is_hard_protected_path(&p).is_some()
            || is_whitelisted_in_slice(whitelist, &p.to_string_lossy())
        {
            skipped_protected += 1;
            continue;
        }
        let est = if ch.allocated_size > 0 {
            ch.allocated_size
        } else {
            ch.logical_size
        };
        targets.push((p, est));
    }

    if targets.is_empty() {
        return Ok((0, skipped_protected, 0));
    }

    let mut ok_count = 0usize;
    let mut locked_count = skipped_protected;
    let mut freed_bytes = 0u64;

    if !permanent {
        let target_paths: Vec<PathBuf> = targets.iter().map(|(p, _)| p.clone()).collect();
        let batch_res = move_batch_to_recycle_bin(&target_paths);
        let mut recycle_aborted = false;
        for (idx, r) in batch_res.into_iter().enumerate() {
            match r {
                Ok(()) => {
                    ok_count += 1;
                    freed_bytes = freed_bytes.saturating_add(targets[idx].1);
                }
                Err(e) => {
                    if e.to_string().contains("回收站中止") {
                        recycle_aborted = true;
                    }
                    locked_count += 1;
                }
            }
        }
        if ok_count == 0 && recycle_aborted {
            return Err(AtlasError::Platform(
                "回收站中止了删除：目录内文件被占用或超出回收站容量上限，可点击「改用永久删除重试」"
                    .to_string(),
            ));
        }
    } else {
        for (p, est) in &targets {
            match delete_path_guarded(Some(atlas_db_path), p, true) {
                Ok(()) => {
                    ok_count += 1;
                    freed_bytes = freed_bytes.saturating_add(*est);
                }
                Err(_) => locked_count += 1,
            }
        }
    }

    Ok((ok_count, locked_count, freed_bytes))
}

/// Execute user-selected `DeepCleanItem`s with full red-line + fail-closed whitelist enforcement.
pub fn execute_deep_clean_items(
    atlas_db_path: &Path,
    items: &[DeepCleanItem],
    permanent: bool,
    cancel: &CancellationToken,
) -> Vec<DeepCleanOutcome> {
    let whitelist = match try_list_whitelist_entries(atlas_db_path) {
        Ok(w) => w,
        Err(e) => {
            return items
                .iter()
                .map(|it| DeepCleanOutcome {
                    id: it.id.clone(),
                    title: it.title.clone(),
                    ok: false,
                    message: format!("白名单数据库读取失败，已按安全原则拒绝全部清理（fail-closed）：{e}"),
                    freed_bytes: 0,
                    retry_permanent_eligible: false,
                })
                .collect();
        }
    };

    // Guard against mixed Recycle Bin batch: NEVER empty the Recycle Bin in the same batch as
    // normal delete items (otherwise freshly recycled items get permanently destroyed!).
    let has_empty_rb = items.iter().any(|it| it.action_kind == "empty_recycle_bin");
    let has_normal_delete = items.iter().any(|it| {
        matches!(
            it.action_kind.as_str(),
            "delete_dir_contents" | "delete_path" | "delete_file" | "delete_dir"
        )
    });
    if has_empty_rb && has_normal_delete {
        return items
            .iter()
            .map(|it| DeepCleanOutcome {
                id: it.id.clone(),
                title: it.title.clone(),
                ok: false,
                message: "安全拦截：禁止将「清空回收站」与普通删除项混合提交（避免刚移入回收站的文件被立即永久清空），请单独执行清空回收站。"
                    .to_string(),
                freed_bytes: 0,
                retry_permanent_eligible: false,
            })
            .collect();
    }

    let mut outcomes = Vec::with_capacity(items.len());

    for it in items {
        if cancel.is_cancelled() {
            outcomes.push(DeepCleanOutcome {
                id: it.id.clone(),
                title: it.title.clone(),
                ok: false,
                message: "已取消".to_string(),
                freed_bytes: 0,
                retry_permanent_eligible: false,
            });
            continue;
        }

        if it.action_kind == "advisory_only" {
            outcomes.push(DeepCleanOutcome {
                id: it.id.clone(),
                title: it.title.clone(),
                ok: false,
                message: "此项为只读体积提醒，不会自动删除虚拟磁盘".to_string(),
                freed_bytes: 0,
                retry_permanent_eligible: false,
            });
            continue;
        }

        if it.action_kind == "empty_recycle_bin" {
            let (actual_rb_bytes, _) = query_recycle_bin_stats();
            match empty_recycle_bin() {
                Ok(()) => outcomes.push(DeepCleanOutcome {
                    id: it.id.clone(),
                    title: it.title.clone(),
                    ok: true,
                    message: "已清空 Windows 回收站".to_string(),
                    freed_bytes: actual_rb_bytes,
                    retry_permanent_eligible: false,
                }),
                Err(e) => outcomes.push(DeepCleanOutcome {
                    id: it.id.clone(),
                    title: it.title.clone(),
                    ok: false,
                    message: e.to_string(),
                    freed_bytes: 0,
                    retry_permanent_eligible: false,
                }),
            }
            continue;
        }

        // Strict allowlist of executable delete action_kinds — unknown action_kind fails closed!
        if !matches!(
            it.action_kind.as_str(),
            "delete_dir_contents" | "delete_path" | "delete_file" | "delete_dir"
        ) {
            outcomes.push(DeepCleanOutcome {
                id: it.id.clone(),
                title: it.title.clone(),
                ok: false,
                message: format!("安全拦截：不支持的清理操作类型 action_kind={}", it.action_kind),
                freed_bytes: 0,
                retry_permanent_eligible: false,
            });
            continue;
        }

        let target = PathBuf::from(&it.path);
        // Strictly reject invalid/UNC/WSL/ADS paths lexically BEFORE ANY filesystem probe or canonicalize! (P1-12)
        if let Some(reason) =
            crate::maintenance::whitelist::validate_supported_delete_path_syntax(&target)
        {
            outcomes.push(DeepCleanOutcome {
                id: it.id.clone(),
                title: it.title.clone(),
                ok: false,
                message: format!("安全拒绝（{reason}）"),
                freed_bytes: 0,
                retry_permanent_eligible: false,
            });
            continue;
        }
        if let Some(reason) = is_hard_protected_path(&target) {
            outcomes.push(DeepCleanOutcome {
                id: it.id.clone(),
                title: it.title.clone(),
                ok: false,
                message: format!("红线保护拒绝删除（{reason}）"),
                freed_bytes: 0,
                retry_permanent_eligible: false,
            });
            continue;
        }
        if is_whitelisted_in_slice(&whitelist, &it.path) {
            outcomes.push(DeepCleanOutcome {
                id: it.id.clone(),
                title: it.title.clone(),
                ok: false,
                message: "该路径已加入白名单，已跳过".to_string(),
                freed_bytes: 0,
                retry_permanent_eligible: false,
            });
            continue;
        }

        let resolved_target = std::fs::canonicalize(&target).unwrap_or_else(|_| target.clone());
        let is_ollama_models_root = |p: &Path| -> bool {
            p.join("blobs").is_dir()
                && (p.join("manifests").is_dir() || p.join("manifests-v2").is_dir())
        };
        let is_ollama_blobs_dir = |p: &Path| -> bool {
            let is_blobs = p
                .file_name()
                .and_then(|s| s.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case("blobs"));
            if !is_blobs {
                return false;
            }
            p.parent().is_some_and(|root| {
                root.join("manifests").is_dir() || root.join("manifests-v2").is_dir()
            })
        };
        let is_ollama_manifests_dir = |p: &Path| -> bool {
            for anc in p.ancestors() {
                let is_manifests = anc
                    .file_name()
                    .and_then(|s| s.to_str())
                    .is_some_and(|n| {
                        n.eq_ignore_ascii_case("manifests")
                            || n.eq_ignore_ascii_case("manifests-v2")
                    });
                if is_manifests && anc.parent().is_some_and(|root| root.join("blobs").is_dir()) {
                    return true;
                }
            }
            false
        };
        let is_ollama_blob_file = |p: &Path| -> bool {
            p.parent().is_some_and(is_ollama_blobs_dir)
        };
        let is_protected_ollama_container = |p: &Path| -> bool {
            is_ollama_blobs_dir(p) || is_ollama_manifests_dir(p) || is_ollama_models_root(p)
        };

        let res = if it.action_kind == "delete_dir_contents" {
            if is_protected_ollama_container(&target)
                || is_protected_ollama_container(&resolved_target)
            {
                outcomes.push(DeepCleanOutcome {
                    id: it.id.clone(),
                    title: it.title.clone(),
                    ok: false,
                    message: "安全拦截：禁止整目录清空 Ollama blobs 或模型根目录，请仅清理经清单 DAG 核验的孤儿/断传分片".to_string(),
                    freed_bytes: 0,
                    retry_permanent_eligible: false,
                });
                continue;
            }
            clean_dir_contents_safe(atlas_db_path, &target, permanent, &whitelist).map(
                |(ok_n, skip_n, actual_freed)| {
                    let verb = if permanent { "永久清理" } else { "移入回收站" };
                    let msg = if skip_n > 0 {
                        format!("已{verb} {ok_n} 项（跳过 {skip_n} 个占用中或受保护文件）")
                    } else {
                        format!("已{verb} {ok_n} 项")
                    };
                    let reported = if skip_n == 0 && ok_n > 0 {
                        actual_freed.max(it.bytes)
                    } else {
                        actual_freed.min(it.bytes)
                    };
                    (msg, reported, ok_n > 0 || skip_n == 0)
                },
            )
        } else {
            // Re-verify Ollama blobs against a live manifest DAG before deleting (AIS-P0-11)!
            // Enforced by BOTH item ID prefix (`ollama-` / `ai-ollama-`) AND structural canonical path checks
            // across all single-target action kinds (`delete_path`, `delete_file`, `delete_dir`) so callers cannot bypass.
            let needs_ollama_reverify = it.id.starts_with("ai-ollama-")
                || it.id.starts_with("ollama-")
                || is_ollama_blob_file(&target)
                || is_ollama_blob_file(&resolved_target)
                || is_protected_ollama_container(&target)
                || is_protected_ollama_container(&resolved_target);
            if needs_ollama_reverify {
                if let Err(reason) =
                    crate::maintenance::ai_storage::reverify_ollama_cleanup_file(&target)
                {
                    outcomes.push(DeepCleanOutcome {
                        id: it.id.clone(),
                        title: it.title.clone(),
                        ok: false,
                        message: format!("安全复核拦截（Ollama 模型清单已变更或无法证明孤儿）：{reason}"),
                        freed_bytes: 0,
                        retry_permanent_eligible: false,
                    });
                    continue;
                }
            }
            let pre_bytes = std::fs::metadata(&target)
                .map(|m| if m.is_file() { m.len() } else { it.bytes })
                .unwrap_or(it.bytes);
            delete_path_guarded(Some(atlas_db_path), &target, permanent).map(|()| {
                let msg = if permanent {
                    "已永久删除".to_string()
                } else {
                    "已移入 Windows 回收站".to_string()
                };
                (msg, pre_bytes, true)
            })
        };

        match res {
            Ok((msg, freed_bytes, did_work)) => outcomes.push(DeepCleanOutcome {
                id: it.id.clone(),
                title: it.title.clone(),
                ok: did_work,
                message: msg,
                freed_bytes: if did_work { freed_bytes } else { 0 },
                retry_permanent_eligible: false,
            }),
            Err(e) => {
                let err_msg = e.to_string();
                let eligible = !permanent
                    && it.tier == "safe"
                    && err_msg.contains("回收站中止");
                outcomes.push(DeepCleanOutcome {
                    id: it.id.clone(),
                    title: it.title.clone(),
                    ok: false,
                    message: err_msg,
                    freed_bytes: 0,
                    retry_permanent_eligible: eligible,
                });
            }
        }
    }

    outcomes
}
