//! v0.2.0 Single-Source Tri-Modal Local Hardcoded-Redaction Share Receipt Engine (`receipt.rs`).
//!
//! Privacy is enforced **structurally in the Rust kernel** via two layers:
//! 1. **Allowlist Semantic Mapping**: Every input category label is canonicalized through a fixed
//!    catalog of generic bilingual buckets — raw filesystem paths, `%USERNAME%`, hostnames, and
//!    real repository names are NEVER echoed to any output string or metric.
//! 2. **Pattern-Matching Leak Guard**: Every generated text and serialized metric is audited against
//!    environment usernames/hostnames, Windows drive paths (`[A-Za-z]:\...`), UNC paths, Unix home
//!    paths (`/Users/...`, `/home/...`), and secret token patterns (`sk-`, `ghp_`, `Bearer `).
//!
//! Produces a single `RedactedReceipt` powering 3 outputs:
//! - `text_zh`: strictly 5-line minimalist plain text / Markdown for V2EX & Linux.do threads.
//! - `text_en`: strictly 5-line minimalist plain text for Reddit / Show HN / X posts.
//! - `metrics` & `top_categories`: structured payload for local frontend HTML5 Canvas clipboard cards.

use crate::state::db::now_unix_s;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

pub const RECEIPT_FOOTER_URL: &str = "https://github.com/repoastra/RepoAstra";
const DEFAULT_APP_VERSION: &str = concat!("v", env!("CARGO_PKG_VERSION"));

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReceiptCategoryInput {
    /// Raw category name/id from caller; ALWAYS passed through `sanitize_category_label` allowlist.
    pub name: String,
    pub bytes: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ReceiptInput {
    #[serde(default)]
    pub locale: Option<String>,
    #[serde(default, alias = "reclaimedBytes")]
    pub reclaimed_bytes: u64,
    #[serde(default, alias = "zombiesKilled")]
    pub zombies_killed: usize,
    #[serde(default, alias = "zombieRamFreedBytes")]
    pub zombie_ram_freed_bytes: u64,
    #[serde(default, alias = "projectsCount")]
    pub projects_count: usize,
    #[serde(default, alias = "topCategories")]
    pub top_categories: Vec<ReceiptCategoryInput>,
    #[serde(default, alias = "elapsedMs")]
    pub elapsed_ms: u64,
    #[serde(default, alias = "entriesScanned")]
    pub entries_scanned: Option<u64>,
    #[serde(default, alias = "appVersion")]
    pub app_version: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RedactedCategoryMetric {
    pub key: String,
    pub label_en: String,
    pub label_zh: String,
    pub bytes: u64,
    pub gb: f64,
    pub share_pct: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RedactedMetricItem {
    pub id: String,
    pub label_en: String,
    pub label_zh: String,
    pub value_en: String,
    pub value_zh: String,
    pub numeric_value: f64,
    pub unit: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedactedReceipt {
    pub generated_at_s: i64,
    pub app_version: String,
    pub locale: String,
    pub reclaimed_bytes: u64,
    pub reclaimed_gb: f64,
    pub zombies_killed: usize,
    pub zombie_ram_freed_bytes: u64,
    pub projects_count: usize,
    pub elapsed_ms: u64,
    pub top_categories: Vec<RedactedCategoryMetric>,
    pub metrics: Vec<RedactedMetricItem>,
    /// Strictly 5-line minimalist receipt for V2EX / Linux.do replies.
    pub text_zh: String,
    /// Strictly 5-line minimalist receipt for Reddit / Show HN / X posts.
    pub text_en: String,
    pub footer_url: String,
    pub redaction_verified: bool,
}

fn bytes_to_gb(bytes: u64) -> f64 {
    let gb = bytes as f64 / (1024.0 * 1024.0 * 1024.0);
    (gb * 100.0).round() / 100.0
}

fn format_gb_compact(bytes: u64) -> String {
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    if bytes >= 100 * 1024 * 1024 {
        format!("{:.2} GB", bytes as f64 / GIB)
    } else if bytes >= 1024 * 1024 {
        format!("{:.1} MB", bytes as f64 / MIB)
    } else if bytes > 0 {
        format!("{:.2} MB", bytes as f64 / MIB)
    } else {
        "0.00 GB".to_string()
    }
}

fn format_elapsed(elapsed_ms: u64) -> String {
    if elapsed_ms >= 1000 {
        format!("{:.2}s", elapsed_ms as f64 / 1000.0)
    } else {
        format!("{elapsed_ms} ms")
    }
}

fn sanitize_version_tag(raw: Option<&str>) -> String {
    let Some(v) = raw else {
        return DEFAULT_APP_VERSION.to_string();
    };
    let trimmed = v.trim();
    let body = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed);
    // Strict 3-part numeric SemVer ONLY (`MAJOR.MINOR.PATCH`) so usernames/repo names/IPv4 addresses
    // can NEVER be smuggled through `app_version`!
    let parts: Vec<&str> = body.split('.').collect();
    if parts.len() != 3
        || parts.iter().any(|p| {
            p.is_empty() || p.len() > 4 || !p.bytes().all(|b| b.is_ascii_digit())
        })
    {
        return DEFAULT_APP_VERSION.to_string();
    }
    format!("v{}.{}.{}", parts[0], parts[1], parts[2])
}

fn sanitize_locale(raw: Option<&str>) -> String {
    match raw.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        Some(s) if s.starts_with("zh") => "zh-CN".to_string(),
        _ => "en-US".to_string(),
    }
}

/// Hardcoded allowlist mapper: converts any raw category/path/group hint into a guaranteed-safe
/// generic bilingual bucket `(key, label_en, label_zh)`. NEVER echoes raw input!
pub fn sanitize_category_label(raw: &str) -> (&'static str, &'static str, &'static str) {
    let low = raw.to_ascii_lowercase();

    // Order specific AI/tool keywords before generic fallback keywords.
    if low.contains("ollama") {
        return (
            "ollama",
            "Ollama Orphan & Partial Blobs",
            "Ollama 孤儿与断传分片",
        );
    }
    if low.contains("huggingface") || low.contains("hf_xet") || low.contains("hf_hub") || low.contains("hf ") || low == "hf" {
        return (
            "huggingface",
            "Hugging Face & Xet Cache",
            "Hugging Face / Xet 缓存",
        );
    }
    if low.contains("lmstudio") || low.contains("lm studio") || low.contains("lm-studio") {
        return ("lmstudio", "LM Studio Model Cache", "LM Studio 模型缓存");
    }
    if low.contains("vscdb") || low.contains("cursor") || low == "ai_storage" || low.contains("ai storage") {
        return (
            "vscdb_cursor",
            "AI Storage & state.vscdb",
            "AI 模型与状态库 (state.vscdb)",
        );
    }
    if low == "project_caches" || low.contains("project build") || low.contains("项目构建") {
        return ("project_caches", "Project Build Caches", "项目构建缓存");
    }
    if low.contains("cline") || low.contains("roo") || low.contains("shadow git") || low.contains("影子") {
        return (
            "shadow_git",
            "AI Agent Shadow Git Tasks",
            "AI Agent 影子 Git 快照",
        );
    }
    if low.contains("gemini") || low.contains("optimizationguide") {
        return (
            "gemini_nano",
            "Browser On-Device AI Model",
            "浏览器端侧 AI 模型",
        );
    }
    if low.contains("claude")
        || low.contains("codex")
        || low.contains("antigravity")
        || low.contains("windsurf")
        || low.contains("ai_care")
        || low.contains("ai tool")
        || low.contains("ai 工具")
        || low.contains("worktree")
    {
        return ("ai_tools", "AI Tool Caches & Logs", "AI 工具缓存与日志");
    }
    if low.contains("vhdx") || low.contains("wsl") || low.contains("docker") {
        return (
            "wsl_docker",
            "WSL2 / Docker Virtual Disk",
            "WSL2 / Docker 虚拟磁盘",
        );
    }
    if low.contains("cargo") || low.contains("rust") || low.ends_with("\\target") || low.ends_with("/target") || low == "target" {
        return ("rust_cargo", "Rust / Cargo Build Cache", "Rust / Cargo 构建缓存");
    }
    if low.contains("node_modules")
        || low.contains("pnpm")
        || low.contains("npm")
        || low.contains("yarn")
        || low.contains("bun")
        || low.contains("node")
    {
        return ("node_js", "Node / JS Package Cache", "Node / JS 依赖与包缓存");
    }
    if low.contains("python")
        || low.contains("pip")
        || low.contains("uv")
        || low.contains("conda")
        || low.contains("venv")
        || low.contains("pycache")
    {
        return ("python", "Python / uv / Conda Cache", "Python / uv / Conda 缓存");
    }
    if low.contains("gradle")
        || low.contains("maven")
        || low.contains("nuget")
        || low.contains("go-build")
        || low.contains("gomod")
        || low.contains("dev_caches")
        || low.contains("构建")
        || low.contains("开发缓存")
    {
        return ("dev_caches", "Global Dev Build Caches", "全局开发构建缓存");
    }
    if low.contains("chrome")
        || low.contains("edge")
        || low.contains("brave")
        || low.contains("browser")
        || low.contains("浏览器")
    {
        return ("browser_cache", "Browser Static Cache", "浏览器静态缓存");
    }
    if low.contains("installer")
        || low.contains("安装包")
        || low.ends_with(".exe")
        || low.ends_with(".msi")
    {
        return ("installers", "Residual Installers", "残余安装包");
    }
    if low.contains("temp")
        || low.contains("crashdump")
        || low.contains("recycle")
        || low.contains("system_junk")
        || low.contains("系统")
        || low.contains("临时")
    {
        return ("system_junk", "Windows Temp & System Junk", "Windows 临时与系统垃圾");
    }

    // Catch-all: NEVER pass unrecognized names (which could be private repo names or usernames)!
    ("other_cache", "Other Dev Cache", "其他开发缓存")
}

/// Build a fully redacted, single-source tri-modal `RedactedReceipt` purely locally.
pub fn build_redacted_receipt(input: &ReceiptInput) -> RedactedReceipt {
    let app_version = sanitize_version_tag(input.app_version.as_deref());
    let locale = sanitize_locale(input.locale.as_deref());

    // Aggregate raw categories strictly into allowlisted canonical buckets.
    let mut bucket_map: HashMap<&'static str, (&'static str, &'static str, u64)> = HashMap::new();
    for cat in &input.top_categories {
        if cat.bytes == 0 {
            continue;
        }
        let (key, en, zh) = sanitize_category_label(&cat.name);
        bucket_map
            .entry(key)
            .and_modify(|entry| entry.2 = entry.2.saturating_add(cat.bytes))
            .or_insert((en, zh, cat.bytes));
    }

    let mut sorted_buckets: Vec<(&'static str, &'static str, &'static str, u64)> = bucket_map
        .into_iter()
        .map(|(k, (en, zh, b))| (k, en, zh, b))
        .collect();
    sorted_buckets.sort_by(|a, b| b.3.cmp(&a.3).then_with(|| a.0.cmp(b.0)));
    sorted_buckets.truncate(3);

    let category_sum: u128 = sorted_buckets.iter().map(|x| x.3 as u128).sum();
    let denom = (input.reclaimed_bytes as u128).max(category_sum).max(1) as f64;

    let top_categories: Vec<RedactedCategoryMetric> = sorted_buckets
        .into_iter()
        .map(|(key, en, zh, bytes)| {
            let share = ((bytes as f64 / denom) * 1000.0).round() / 10.0;
            RedactedCategoryMetric {
                key: key.to_string(),
                label_en: en.to_string(),
                label_zh: zh.to_string(),
                bytes,
                gb: bytes_to_gb(bytes),
                share_pct: share.min(100.0),
            }
        })
        .collect();

    let reclaimed_gb = bytes_to_gb(input.reclaimed_bytes);
    let reclaimed_str = format_gb_compact(input.reclaimed_bytes);
    let elapsed_str = format_elapsed(input.elapsed_ms);

    let top_zh_line = if top_categories.is_empty() {
        "空间 Top 3：暂无待清理大项（环境整洁）".to_string()
    } else {
        let parts: Vec<String> = top_categories
            .iter()
            .map(|c| format!("{} ({})", c.label_zh, format_gb_compact(c.bytes)))
            .collect();
        format!("空间 Top 3：{}", parts.join(" · "))
    };

    let top_en_line = if top_categories.is_empty() {
        "Top 3: No major bloat detected (workspace clean)".to_string()
    } else {
        let parts: Vec<String> = top_categories
            .iter()
            .map(|c| format!("{} ({})", c.label_en, format_gb_compact(c.bytes)))
            .collect();
        format!("Top 3: {}", parts.join(" · "))
    };

    let zombie_zh_suffix = if input.zombie_ram_freed_bytes > 0 {
        format!(
            "{} 个 (-{} RAM)",
            input.zombies_killed,
            format_gb_compact(input.zombie_ram_freed_bytes)
        )
    } else {
        format!("{} 个", input.zombies_killed)
    };
    let zombie_en_suffix = if input.zombie_ram_freed_bytes > 0 {
        format!(
            "{} (-{} RAM)",
            input.zombies_killed,
            format_gb_compact(input.zombie_ram_freed_bytes)
        )
    } else {
        format!("{}", input.zombies_killed)
    };

    let scan_zh_suffix = match input.entries_scanned {
        Some(n) if n > 0 => format!(" · 扫描 {n} 条目"),
        _ => String::new(),
    };
    let scan_en_suffix = match input.entries_scanned {
        Some(n) if n > 0 => format!(" · {n} entries"),
        _ => String::new(),
    };

    // Strictly 5 lines for V2EX / Linux.do!
    let text_zh = [
        format!("RepoAstra {app_version} 脱敏战绩小票（全程零 UAC · 100% 本地）"),
        format!(
            "释放空间：{reclaimed_str} | 匿名项目：{} 个 | 驱魔僵尸 MCP：{zombie_zh_suffix}",
            input.projects_count
        ),
        top_zh_line,
        format!("扫描耗时：{elapsed_str}{scan_zh_suffix}（零用户名 / 零路径 / 零仓库名）"),
        RECEIPT_FOOTER_URL.to_string(),
    ]
    .join("\n");

    // Strictly 5 lines for Reddit / Show HN / X!
    let text_en = [
        format!("RepoAstra {app_version} Redacted Receipt (Zero-UAC · 100% Local)"),
        format!(
            "Reclaimed: {reclaimed_str} | Projects: {} | Zombies Exorcised: {zombie_en_suffix}",
            input.projects_count
        ),
        top_en_line,
        format!("Scan Time: {elapsed_str}{scan_en_suffix} (No username · No paths · No repo names)"),
        RECEIPT_FOOTER_URL.to_string(),
    ]
    .join("\n");

    // Structured metrics array ready for local HTML5 Canvas clipboard image rendering.
    let metrics = vec![
        RedactedMetricItem {
            id: "reclaimed_gb".to_string(),
            label_en: "Space Reclaimed".to_string(),
            label_zh: "释放空间".to_string(),
            value_en: reclaimed_str.clone(),
            value_zh: reclaimed_str,
            numeric_value: reclaimed_gb,
            unit: "GB".to_string(),
        },
        RedactedMetricItem {
            id: "zombies_killed".to_string(),
            label_en: "Zombies Exorcised".to_string(),
            label_zh: "驱魔僵尸 MCP".to_string(),
            value_en: zombie_en_suffix,
            value_zh: zombie_zh_suffix,
            numeric_value: input.zombies_killed as f64,
            unit: "count".to_string(),
        },
        RedactedMetricItem {
            id: "projects_count".to_string(),
            label_en: "Local Projects".to_string(),
            label_zh: "匿名项目数".to_string(),
            value_en: format!("{}", input.projects_count),
            value_zh: format!("{} 个", input.projects_count),
            numeric_value: input.projects_count as f64,
            unit: "count".to_string(),
        },
        RedactedMetricItem {
            id: "elapsed_ms".to_string(),
            label_en: "Scan Time".to_string(),
            label_zh: "扫描耗时".to_string(),
            value_en: elapsed_str.clone(),
            value_zh: elapsed_str,
            numeric_value: input.elapsed_ms as f64,
            unit: "ms".to_string(),
        },
    ];

    let mut receipt = RedactedReceipt {
        generated_at_s: now_unix_s(),
        app_version,
        locale,
        reclaimed_bytes: input.reclaimed_bytes,
        reclaimed_gb,
        zombies_killed: input.zombies_killed,
        zombie_ram_freed_bytes: input.zombie_ram_freed_bytes,
        projects_count: input.projects_count,
        elapsed_ms: input.elapsed_ms,
        top_categories,
        metrics,
        text_zh,
        text_en,
        footer_url: RECEIPT_FOOTER_URL.to_string(),
        redaction_verified: false,
    };

    receipt.redaction_verified = verify_receipt_privacy(&receipt, &[]).is_ok();
    receipt
}

// ============================================================================
// Pattern-Matching Privacy Assertion Fallback Guard (Zero-Dep Regex Equivalent)
// ============================================================================

/// Detect Windows drive paths (`[A-Za-z]:\` or `[A-Za-z]:/`), UNC paths (`\\host\share`),
/// Unix home paths (`/Users/<name>` or `/home/<name>`), or secret tokens (`sk-`, `ghp_`, `Bearer `).
fn detect_pattern_leaks(text: &str) -> Vec<String> {
    let mut leaks = Vec::new();
    let bytes = text.as_bytes();

    // 1. Windows drive path regex equivalent: `(^|[^A-Za-z0-9])[A-Za-z]:[\\/][^\s]+`
    for i in 0..bytes.len().saturating_sub(2) {
        if bytes[i].is_ascii_alphabetic()
            && bytes[i + 1] == b':'
            && (bytes[i + 2] == b'\\' || bytes[i + 2] == b'/')
        {
            let prev_is_word = i > 0 && bytes[i - 1].is_ascii_alphanumeric();
            if !prev_is_word {
                leaks.push(format!("windows_drive_path_at_offset_{i}"));
                break;
            }
        }
    }

    // 2. UNC path regex equivalent: `\\\\[^\\\s]+\\[^\\\s]+` — scan ALL occurrences, not just first!
    let mut unc_search = 0usize;
    while let Some(rel) = text[unc_search..].find(r"\\") {
        let pos = unc_search + rel;
        let rest = &text[pos + 2..];
        if !rest.is_empty() && !rest.starts_with(char::is_whitespace) && rest.contains('\\') {
            leaks.push("unc_path_detected".to_string());
            break;
        }
        unc_search = pos + 2;
    }

    // 3. Unix/Windows home paths: `/Users/<segment>`, `/home/<segment>`, `\Users\`
    let lower = text.to_ascii_lowercase();
    if lower.contains("/users/") || lower.contains("/home/") || lower.contains(r"\users\") {
        leaks.push("user_home_path_detected".to_string());
    }

    // 4. Secret token prefixes — scan ALL occurrences across every prefix!
    for (prefix, tag) in [
        ("sk-", "secret_sk_token"),
        ("ghp_", "secret_ghp_token"),
        ("gho_", "secret_gho_token"),
        ("github_pat_", "secret_github_pat_token"),
        ("aiza", "secret_google_api_token"),
        ("xoxb-", "secret_slack_token"),
        ("akia", "secret_aws_key_token"),
        ("bearer ", "secret_bearer_token"),
    ] {
        let mut s_idx = 0usize;
        while let Some(rel) = lower[s_idx..].find(prefix) {
            let idx = s_idx + rel;
            let after = &lower[idx + prefix.len()..];
            let token_len = after
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
                .count();
            if token_len >= 8 {
                leaks.push(tag.to_string());
                break;
            }
            s_idx = idx + prefix.len();
        }
    }

    // 5. Email address pattern (`local@domain.tld`) and IPv4 address (`a.b.c.d`)
    for tok in text.split_whitespace() {
        let cleaned = tok.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '@' && c != '.' && c != '-' && c != '_');
        if let Some((local, dom)) = cleaned.split_once('@') {
            if !local.is_empty() && dom.contains('.') && !dom.starts_with('.') && !dom.ends_with('.') {
                leaks.push("email_address_detected".to_string());
                break;
            }
        }
        let octets: Vec<&str> = cleaned.split('.').collect();
        if octets.len() == 4
            && octets
                .iter()
                .all(|o| !o.is_empty() && o.len() <= 3 && o.parse::<u8>().is_ok())
        {
            leaks.push("ipv4_address_detected".to_string());
            break;
        }
    }

    leaks
}

fn contains_token_case_insensitive_bounded(haystack_lower: &str, needle_raw: &str) -> bool {
    let needle = needle_raw.trim().to_ascii_lowercase();
    if needle.len() < 3 {
        return false;
    }
    let h_bytes = haystack_lower.as_bytes();
    let n_len = needle.len();
    let mut start = 0usize;
    while let Some(rel) = haystack_lower[start..].find(&needle) {
        let idx = start + rel;
        let before_ok = idx == 0 || !h_bytes[idx - 1].is_ascii_alphanumeric();
        let after_idx = idx + n_len;
        let after_ok = after_idx >= h_bytes.len() || !h_bytes[after_idx].is_ascii_alphanumeric();
        if before_ok && after_ok {
            return true;
        }
        // Advance by full UTF-8 character width to prevent panicking inside multibyte UTF-8 characters!
        let step = haystack_lower[idx..]
            .chars()
            .next()
            .map(char::len_utf8)
            .unwrap_or(1);
        start = idx + step;
    }
    false
}

/// Audit EVERY user-facing text & metric field of `RedactedReceipt` against:
/// - Windows drive paths, UNC paths, `/Users/`, `/home/`, emails, IPv4, secret token prefixes
/// - Current OS `%USERNAME%` / `%COMPUTERNAME%` / `%USERPROFILE%` (full path AND leaf folder name)
/// - Any caller-supplied `extra_sensitive` strings (without echoing matched secrets into error output)
pub fn verify_receipt_privacy(
    receipt: &RedactedReceipt,
    extra_sensitive: &[&str],
) -> std::result::Result<(), Vec<String>> {
    let mut all_fields: Vec<(&str, &str)> = vec![
        ("app_version", &receipt.app_version),
        ("locale", &receipt.locale),
        ("text_zh", &receipt.text_zh),
        ("text_en", &receipt.text_en),
        ("footer_url", &receipt.footer_url),
    ];
    for c in &receipt.top_categories {
        all_fields.push(("category.key", &c.key));
        all_fields.push(("category.label_en", &c.label_en));
        all_fields.push(("category.label_zh", &c.label_zh));
    }
    for m in &receipt.metrics {
        all_fields.push(("metric.id", &m.id));
        all_fields.push(("metric.unit", &m.unit));
        all_fields.push(("metric.label_en", &m.label_en));
        all_fields.push(("metric.label_zh", &m.label_zh));
        all_fields.push(("metric.value_en", &m.value_en));
        all_fields.push(("metric.value_zh", &m.value_zh));
    }

    // Gather OS-derived PII tokens (skip ultra-common dictionary words that appear in generic UI copy).
    let mut env_tokens: Vec<String> = Vec::new();
    const COMMON_UI_WORDS: &[&str] = &[
        "user", "admin", "root", "local", "cache", "temp", "windows", "system", "node", "rust",
        "code", "cursor", "repo", "astra", "repoastra", "github", "scan", "time", "zero",
        "projects", "project", "space", "build", "tools", "model",
    ];
    for key in ["USERNAME", "USER", "COMPUTERNAME"] {
        if let Ok(val) = std::env::var(key) {
            let trimmed = val.trim();
            if trimmed.len() >= 3
                && !COMMON_UI_WORDS
                    .iter()
                    .any(|w| w.eq_ignore_ascii_case(trimmed))
            {
                env_tokens.push(trimmed.to_string());
            }
        }
    }
    if let Ok(profile) = std::env::var("USERPROFILE") {
        let trimmed = profile.trim();
        if !trimmed.is_empty() {
            env_tokens.push(trimmed.to_string());
            if let Some(leaf) = std::path::Path::new(trimmed).file_name().and_then(|s| s.to_str()) {
                if leaf.len() >= 3
                    && !COMMON_UI_WORDS
                        .iter()
                        .any(|w| w.eq_ignore_ascii_case(leaf))
                {
                    env_tokens.push(leaf.to_string());
                }
            }
        }
    }

    let mut violations = Vec::new();
    for (field_name, value) in all_fields {
        for leak in detect_pattern_leaks(value) {
            violations.push(format!("{field_name}: {leak}"));
        }
        let lower = value.to_ascii_lowercase();
        for tok in &env_tokens {
            if contains_token_case_insensitive_bounded(&lower, tok) {
                violations.push(format!("{field_name}: leaked_env_identity"));
            }
        }
        for (idx, tok) in extra_sensitive.iter().enumerate() {
            let t = tok.trim();
            if !t.is_empty() && lower.contains(&t.to_ascii_lowercase()) {
                // Never echo the raw secret into error logs/strings!
                violations.push(format!("{field_name}: leaked_extra_sensitive_token[{idx}]"));
            }
        }
    }

    if violations.is_empty() {
        Ok(())
    } else {
        Err(violations)
    }
}
