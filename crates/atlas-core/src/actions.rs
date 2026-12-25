use crate::error::{AtlasError, Result};
use crate::git::probe::push_safe_readonly_git_flags;
use crate::git::scheduler::{GitJobRequest, GitOpKey, GitScheduler};
use crate::maintenance::whitelist::{
    canonicalize_security_path, collect_security_path_candidates, is_hard_protected_path,
    is_path_whitelisted, lexical_normalize_windows_key,
};
use crate::model::LocationState;
use crate::platform::windows::recycle::delete_path_guarded;
use crate::platform::{
    CrossProcessQuota, ProcessSpec, QuotaPriority, QuotaWeight, probe_location, run_process_in_job,
};
use crate::sniff::agy::default_agy_root;
use crate::sniff::codex::default_codex_root;
use crate::state::db::open_reader_db;
use crate::state::repo::get_project_detail;
use crate::state::writer::DbWriter;
use crate::warmup_cache::{invalidate_clone_warmup, invalidate_project_warmup};
use crate::workspace::{
    ActionItem, ConversationRef, build_workspace_snapshot, classify_ephemeral_path, which_in_path,
};
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio_util::sync::CancellationToken;

fn run_user_cmd(
    exe: &Path,
    args: &[String],
    cwd: Option<&Path>,
    timeout: Duration,
    cancel: &CancellationToken,
) -> Result<crate::platform::ProcessOutput> {
    let env: BTreeMap<String, String> = std::env::vars().collect();
    let spec = ProcessSpec {
        exe,
        args,
        cwd,
        env,
        timeout,
        max_stdout_bytes: 64 * 1024,
        max_stderr_bytes: 64 * 1024,
    };
    run_process_in_job(&spec, cancel)
}

const ALLOWLIST_CACHE_DIRS: &[&str] = &[
    "target",
    "node_modules",
    "dist",
    ".next",
    ".nuxt",
    ".turbo",
    ".parcel-cache",
    ".vite",
    ".cache",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "build",
    ".gradle",
    "out",
    "obj",
    "bin",
];

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ActionExecOptions {
    #[serde(default)]
    pub permanent_delete: bool,
    #[serde(default)]
    pub github_visibility: Option<String>, // "private" | "public"
    #[serde(default)]
    pub github_repo_name: Option<String>,
    #[serde(default)]
    pub allow_sensitive_push: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActionItemOutcome {
    pub id: String,
    pub action_type: String,
    pub title: String,
    pub ok: bool,
    pub message: String,
    pub freed_bytes: u64,
    pub url: Option<String>,
    /// True ONLY when a regenerable cache/clone failed Recycle Bin due to quota/abort (never permanent mode),
    /// enabling a single-item inline "改用永久删除重试" button per Q6.
    #[serde(default)]
    pub retry_permanent_eligible: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GhUploadResult {
    pub ok: bool,
    pub repo_url: Option<String>,
    pub message: String,
    pub command_output: String,
}

/// Structured pending-confirmation proposal returned when an AI turn emits an `atlas-gh-upload`
/// fenced block. NEVER auto-executed; ALWAYS forces `allow_sensitive = false` and
/// `requires_confirmation = true` to neutralize Indirect Prompt Injection (XPIA).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GhUploadProposal {
    pub project_id: String,
    pub project_name: String,
    pub project_path: String,
    /// `"private"` (default) or `"public"`.
    pub visibility: String,
    pub repo_name: Option<String>,
    /// Hardcoded `false` for all AI-originated proposals — AI can NEVER bypass sensitive-file gates.
    pub allow_sensitive: bool,
    /// Hardcoded `true` — frontend must present an explicit human confirmation modal.
    pub requires_confirmation: bool,
    /// Optional security warning surfaced to the confirmation modal (e.g. if AI attempted
    /// `allow_sensitive: true` or `"public"` visibility).
    pub warning: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct RawGhUploadDirective {
    #[serde(default)]
    visibility: Option<String>,
    #[serde(default)]
    repo_name: Option<String>,
    #[serde(default)]
    allow_sensitive: Option<bool>,
}

/// Extract a fenced code block (e.g. ```` ```atlas-gh-upload ... ``` ````) from model output.
pub fn extract_fenced_code_block(text: &str, fence_lang: &str) -> Option<String> {
    let marker = format!("```{fence_lang}");
    let start_idx = text.rfind(&marker)?;
    let after_marker = &text[start_idx + marker.len()..];
    let body_start = after_marker.find('\n')? + 1;
    let body = &after_marker[body_start..];
    let end_idx = body.find("```")?;
    Some(body[..end_idx].trim().to_string())
}

/// Parse an LLM `atlas-gh-upload` directive into a non-executing, confirmation-gated
/// `GhUploadProposal`. Hardcodes `allow_sensitive = false` and `requires_confirmation = true`
/// regardless of what the LLM (or an injected README) output.
pub fn parse_safe_gh_upload_proposal(
    full_text: &str,
    project_id: &str,
    project_name: &str,
    project_path: &str,
) -> Option<GhUploadProposal> {
    let raw_gh = extract_fenced_code_block(full_text, "atlas-gh-upload")?;
    let directive = serde_json::from_str::<RawGhUploadDirective>(&raw_gh).ok()?;

    let requested_public = directive
        .visibility
        .as_deref()
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("public"));
    let visibility = if requested_public {
        "public".to_string()
    } else {
        "private".to_string()
    };

    let repo_name = directive
        .repo_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(sanitize_gh_repo_name);

    let mut warnings = Vec::new();
    if directive.allow_sensitive == Some(true) {
        warnings.push(
            "安全拦截：AI 提案尝试设置 allow_sensitive=true，后端已强制锁定为 false（禁止跳过敏感文件检测）"
                .to_string(),
        );
    }
    if requested_public {
        warnings.push(
            "高风险提示：提案请求创建公开仓库（public），请人工核对仓库内容与敏感文件后再确认"
                .to_string(),
        );
    }

    Some(GhUploadProposal {
        project_id: project_id.to_string(),
        project_name: project_name.to_string(),
        project_path: project_path.to_string(),
        visibility,
        repo_name,
        allow_sensitive: false,
        requires_confirmation: true,
        warning: if warnings.is_empty() {
            None
        } else {
            Some(warnings.join("；"))
        },
    })
}

/// Win32 DPAPI (`CryptProtectData` / `CryptUnprotectData`) helper for encrypting secrets
/// (such as `settings.json` `api_key`) bound to the current Windows user logon credentials.
pub mod dpapi {
    use std::ffi::c_void;
    use std::ptr::null_mut;

    pub const DPAPI_SECRET_PREFIX: &str = "dpapi:v1:";
    const DPAPI_ENTROPY: &[u8] = b"RepoAstra.LlmSettings.ApiKey.v1";

    #[cfg(windows)]
    const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x1;

    #[cfg(windows)]
    #[repr(C)]
    struct CryptDataBlob {
        cb_data: u32,
        pb_data: *mut u8,
    }

    #[cfg(windows)]
    #[link(name = "crypt32")]
    unsafe extern "system" {
        fn CryptProtectData(
            p_data_in: *const CryptDataBlob,
            sz_data_descr: *const u16,
            p_optional_entropy: *const CryptDataBlob,
            pv_reserved: *mut c_void,
            p_prompt_struct: *mut c_void,
            dw_flags: u32,
            p_data_out: *mut CryptDataBlob,
        ) -> i32;

        fn CryptUnprotectData(
            p_data_in: *const CryptDataBlob,
            ppsz_data_descr: *mut *mut u16,
            p_optional_entropy: *const CryptDataBlob,
            pv_reserved: *mut c_void,
            p_prompt_struct: *mut c_void,
            dw_flags: u32,
            p_data_out: *mut CryptDataBlob,
        ) -> i32;
    }

    #[cfg(windows)]
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LocalFree(hmem: *mut c_void) -> *mut c_void;
    }

    fn hex_encode(bytes: &[u8]) -> String {
        const LUT: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(bytes.len() * 2);
        for &b in bytes {
            out.push(LUT[(b >> 4) as usize] as char);
            out.push(LUT[(b & 0x0f) as usize] as char);
        }
        out
    }

    fn hex_decode(s: &str) -> std::result::Result<Vec<u8>, String> {
        let b = s.as_bytes();
        if b.len() % 2 != 0 {
            return Err("invalid DPAPI hex payload length".to_string());
        }
        let mut out = Vec::with_capacity(b.len() / 2);
        let nibble = |c: u8| -> std::result::Result<u8, String> {
            match c {
                b'0'..=b'9' => Ok(c - b'0'),
                b'a'..=b'f' => Ok(c - b'a' + 10),
                b'A'..=b'F' => Ok(c - b'A' + 10),
                _ => Err("invalid hex character in DPAPI payload".to_string()),
            }
        };
        for pair in b.chunks_exact(2) {
            out.push((nibble(pair[0])? << 4) | nibble(pair[1])?);
        }
        Ok(out)
    }

    pub fn is_dpapi_protected(value: &str) -> bool {
        value.starts_with(DPAPI_SECRET_PREFIX)
    }

    /// Encrypt `plaintext` with Win32 DPAPI (`CryptProtectData`, Current User scope + app entropy).
    /// Returns empty string for empty plaintext; otherwise returns `"dpapi:v1:<hex>"`.
    pub fn protect_secret(plaintext: &str) -> std::result::Result<String, String> {
        if plaintext.is_empty() {
            return Ok(String::new());
        }
        #[cfg(windows)]
        {
            let mut input_bytes = plaintext.as_bytes().to_vec();
            let mut entropy_bytes = DPAPI_ENTROPY.to_vec();
            let data_in = CryptDataBlob {
                cb_data: u32::try_from(input_bytes.len())
                    .map_err(|_| "secret too large for DPAPI".to_string())?,
                pb_data: input_bytes.as_mut_ptr(),
            };
            let entropy = CryptDataBlob {
                cb_data: entropy_bytes.len() as u32,
                pb_data: entropy_bytes.as_mut_ptr(),
            };
            let mut data_out = CryptDataBlob {
                cb_data: 0,
                pb_data: null_mut(),
            };

            let ok = unsafe {
                CryptProtectData(
                    &data_in,
                    std::ptr::null(),
                    &entropy,
                    null_mut(),
                    null_mut(),
                    CRYPTPROTECT_UI_FORBIDDEN,
                    &mut data_out,
                )
            };
            // Best-effort scrub of plaintext buffer.
            for b in &mut input_bytes {
                *b = 0;
            }
            if ok == 0 || data_out.pb_data.is_null() {
                let err = std::io::Error::last_os_error();
                return Err(format!("CryptProtectData failed: {err}"));
            }

            let cipher = unsafe {
                std::slice::from_raw_parts(data_out.pb_data, data_out.cb_data as usize).to_vec()
            };
            unsafe {
                let _ = LocalFree(data_out.pb_data.cast());
            }
            Ok(format!("{DPAPI_SECRET_PREFIX}{}", hex_encode(&cipher)))
        }
        #[cfg(not(windows))]
        {
            let _ = DPAPI_ENTROPY;
            Err("Win32 DPAPI is only available on Windows".to_string())
        }
    }

    /// Decrypt a `"dpapi:v1:<hex>"` string via Win32 DPAPI (`CryptUnprotectData`).
    pub fn unprotect_secret(stored: &str) -> std::result::Result<String, String> {
        if stored.is_empty() {
            return Ok(String::new());
        }
        let hex_body = stored
            .strip_prefix(DPAPI_SECRET_PREFIX)
            .ok_or_else(|| "missing dpapi:v1: prefix".to_string())?;
        let mut cipher_bytes = hex_decode(hex_body)?;
        if cipher_bytes.is_empty() {
            return Err("empty DPAPI ciphertext".to_string());
        }

        #[cfg(windows)]
        {
            let mut entropy_bytes = DPAPI_ENTROPY.to_vec();
            let data_in = CryptDataBlob {
                cb_data: u32::try_from(cipher_bytes.len())
                    .map_err(|_| "ciphertext too large for DPAPI".to_string())?,
                pb_data: cipher_bytes.as_mut_ptr(),
            };
            let entropy = CryptDataBlob {
                cb_data: entropy_bytes.len() as u32,
                pb_data: entropy_bytes.as_mut_ptr(),
            };
            let mut data_out = CryptDataBlob {
                cb_data: 0,
                pb_data: null_mut(),
            };

            let ok = unsafe {
                CryptUnprotectData(
                    &data_in,
                    null_mut(),
                    &entropy,
                    null_mut(),
                    null_mut(),
                    CRYPTPROTECT_UI_FORBIDDEN,
                    &mut data_out,
                )
            };
            if ok == 0 || data_out.pb_data.is_null() {
                let err = std::io::Error::last_os_error();
                return Err(format!("CryptUnprotectData failed: {err}"));
            }

            let plain_bytes = unsafe {
                let slice = std::slice::from_raw_parts_mut(data_out.pb_data, data_out.cb_data as usize);
                let vec = slice.to_vec();
                for b in slice.iter_mut() {
                    *b = 0;
                }
                let _ = LocalFree(data_out.pb_data.cast());
                vec
            };
            String::from_utf8(plain_bytes)
                .map_err(|e| format!("DPAPI decrypted payload is not valid UTF-8: {e}"))
        }
        #[cfg(not(windows))]
        {
            let _ = (&cipher_bytes, DPAPI_ENTROPY);
            Err("Win32 DPAPI is only available on Windows".to_string())
        }
    }
}

/// Execute user-confirmed action items (from the Right-Pane Studio cards or Global Cleanup).
/// NEVER creates unwanted backup archives; uses Windows Recycle Bin by default
/// (or permanent delete if `options.permanent_delete == true`).
pub async fn execute_action_items(
    db_path: &Path,
    scheduler: Option<&GitScheduler>,
    project_id: Option<&str>,
    items: &[ActionItem],
    options: &ActionExecOptions,
    cancel: &CancellationToken,
) -> Vec<ActionItemOutcome> {
    let mut root_cache: HashMap<String, Option<PathBuf>> = HashMap::new();
    let resolve_root = |pid_opt: Option<&str>, cache: &mut HashMap<String, Option<PathBuf>>| -> Option<PathBuf> {
        let pid = pid_opt?;
        if let Some(found) = cache.get(pid) {
            return found.clone();
        }
        let resolved = (|| {
            let conn = open_reader_db(db_path).ok()?;
            let det = get_project_detail(&conn, pid).ok()?;
            if det.project.display_path.is_empty() {
                None
            } else {
                Some(PathBuf::from(det.project.display_path))
            }
        })();
        cache.insert(pid.to_string(), resolved.clone());
        resolved
    };

    let mut outcomes = Vec::with_capacity(items.len());
    for item in items {
        if cancel.is_cancelled() {
            outcomes.push(ActionItemOutcome {
                id: item.id.clone(),
                action_type: item.action_type.clone(),
                title: item.title.clone(),
                ok: false,
                message: "已取消".to_string(),
                freed_bytes: 0,
                url: None,
                retry_permanent_eligible: false,
            });
            continue;
        }

        let item_pid = item.project_id.as_deref().or(project_id);
        let item_root = resolve_root(item_pid, &mut root_cache);

        let res = match item.action_type.as_str() {
            "clean_cache_dir" => {
                exec_clean_cache(
                    db_path,
                    item_root.as_deref(),
                    item.target_path.as_deref(),
                    options.permanent_delete,
                    item.bytes.unwrap_or(0),
                )
                .await
            }
            "clean_ephemeral_clone" => {
                exec_clean_ephemeral_clone(
                    db_path,
                    scheduler,
                    item_root.as_deref(),
                    item.target_path.as_deref(),
                    options.permanent_delete,
                    item.bytes.unwrap_or(0),
                    cancel,
                )
                .await
            }
            "delete_branch" => {
                exec_delete_branch(
                    scheduler,
                    item_root.as_deref(),
                    item.branch_ref.as_deref(),
                    item.branch_oid.as_deref(),
                    cancel,
                )
                .await
            }
            "delete_conversations" => {
                exec_delete_conversations(
                    db_path,
                    &item.conversation_ids,
                    options.permanent_delete,
                )
                .await
            }
            "push_github" => {
                let dir = item
                    .target_path
                    .as_deref()
                    .map(PathBuf::from)
                    .or_else(|| item_root.clone());
                match dir {
                    Some(d) => {
                        let vis = options
                            .github_visibility
                            .as_deref()
                            .unwrap_or("private");
                        match gh_upload_project(
                            &d,
                            vis,
                            options.github_repo_name.as_deref(),
                            options.allow_sensitive_push,
                            cancel,
                        )
                        .await
                        {
                            Ok(r) => Ok((r.message, 0, r.repo_url)),
                            Err(e) => Err(e),
                        }
                    }
                    None => Err(AtlasError::InvalidArgument(
                        "缺少目标项目目录路径".to_string(),
                    )),
                }
            }
            other => Err(AtlasError::InvalidArgument(format!(
                "unsupported action_type: {other}"
            ))),
        };

        match res {
            Ok((msg, freed, url)) => {
                // Immediately invalidate warmup cache for the modified project/clone
                if let Some(pid) = item_pid {
                    invalidate_project_warmup(db_path, pid);
                }
                if item.action_type == "clean_ephemeral_clone" {
                    if let Some(tp) = &item.target_path {
                        invalidate_clone_warmup(db_path, tp);
                    }
                }
                outcomes.push(ActionItemOutcome {
                    id: item.id.clone(),
                    action_type: item.action_type.clone(),
                    title: item.title.clone(),
                    ok: true,
                    message: msg,
                    freed_bytes: freed,
                    url,
                    retry_permanent_eligible: false,
                });
            }
            Err(e) => {
                let friendly = match &e {
                    AtlasError::InvalidArgument(msg)
                    | AtlasError::Platform(msg)
                    | AtlasError::Git(msg)
                    | AtlasError::NotFound(msg) => msg.clone(),
                    _ => e.to_string(),
                };
                let retry_permanent_eligible = !options.permanent_delete
                    && matches!(
                        item.action_type.as_str(),
                        "clean_cache_dir" | "clean_ephemeral_clone"
                    )
                    && friendly.contains("回收站中止了删除");
                outcomes.push(ActionItemOutcome {
                    id: item.id.clone(),
                    action_type: item.action_type.clone(),
                    title: item.title.clone(),
                    ok: false,
                    message: friendly,
                    freed_bytes: 0,
                    url: None,
                    retry_permanent_eligible,
                });
            }
        }
    }

    outcomes
}

async fn exec_clean_cache(
    db_path: &Path,
    project_root: Option<&Path>,
    target_path: Option<&str>,
    permanent: bool,
    est_bytes: u64,
) -> Result<(String, u64, Option<String>)> {
    let target = PathBuf::from(
        target_path.ok_or_else(|| AtlasError::InvalidArgument("missing target_path".to_string()))?,
    );
    if let Some(reason) = is_hard_protected_path(&target) {
        return Err(AtlasError::InvalidArgument(format!(
            "安全红线保护，禁止清理（{reason}）：{}",
            target.display()
        )));
    }
    if is_path_whitelisted(db_path, &target) {
        return Err(AtlasError::InvalidArgument(format!(
            "该目录已加入白名单，已跳过清理：{}",
            target.display()
        )));
    }
    let root = project_root
        .ok_or_else(|| AtlasError::InvalidArgument("missing project root for cache cleanup".to_string()))?;

    // Verify target is strictly inside project_root after canonicalization (`..`, 8.3, junctions)
    // and that the canonical leaf name is allowlisted!
    let target_candidates = collect_security_path_candidates(&target);
    let root_candidates = collect_security_path_candidates(root);
    if target_candidates.is_empty() || root_candidates.is_empty() {
        return Err(AtlasError::InvalidArgument(format!(
            "invalid cache delete path: {}",
            target.display()
        )));
    }
    let strictly_inside = target_candidates.iter().all(|t| {
        root_candidates
            .iter()
            .any(|r| t.starts_with(&format!(r"{r}\")))
    });
    if !strictly_inside {
        return Err(AtlasError::InvalidArgument(format!(
            "refusing cache delete outside project root: {}",
            target.display()
        )));
    }
    let canonical_target = canonicalize_security_path(&target);
    let leaf = canonical_target
        .rsplit('\\')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    if !ALLOWLIST_CACHE_DIRS.iter().any(|c| *c == leaf) {
        return Err(AtlasError::InvalidArgument(format!(
            "directory '{leaf}' is not in the regenerable cache allowlist"
        )));
    }

    let t_clone = target.clone();
    let db_clone = db_path.to_path_buf();
    tokio::task::spawn_blocking(move || delete_path_guarded(Some(&db_clone), &t_clone, permanent))
        .await
        .map_err(|e| AtlasError::Platform(format!("delete task panicked: {e}")))??;

    let verb = if permanent { "已永久删除" } else { "已移入回收站" };
    Ok((format!("{verb}：{}", target.display()), est_bytes, None))
}

async fn exec_clean_ephemeral_clone(
    db_path: &Path,
    scheduler: Option<&GitScheduler>,
    project_root: Option<&Path>,
    target_path: Option<&str>,
    permanent: bool,
    est_bytes: u64,
    cancel: &CancellationToken,
) -> Result<(String, u64, Option<String>)> {
    let target = PathBuf::from(
        target_path.ok_or_else(|| AtlasError::InvalidArgument("missing clone target_path".to_string()))?,
    );
    if let Some(reason) = is_hard_protected_path(&target) {
        return Err(AtlasError::InvalidArgument(format!(
            "安全红线保护，禁止清理副本（{reason}）：{}",
            target.display()
        )));
    }
    if is_path_whitelisted(db_path, &target) {
        return Err(AtlasError::InvalidArgument(format!(
            "该副本目录已加入白名单，已跳过清理：{}",
            target.display()
        )));
    }
    let target_s = target.to_string_lossy().into_owned();
    let eph = classify_ephemeral_path(&target_s);
    if eph.is_none() {
        return Err(AtlasError::InvalidArgument(format!(
            "refusing ephemeral clone delete on non-ephemeral path: {target_s}"
        )));
    }

    // If it's a registered linked worktree and we have the parent repo, try clean `git worktree remove` first (NO `--force`!)
    if eph == Some("worktree") {
        if let (Some(sched), Some(root)) = (scheduler, project_root) {
            let mut args = Vec::new();
            push_safe_readonly_git_flags(&mut args);
            args.extend([
                "-C".to_string(),
                root.to_string_lossy().into_owned(),
                "worktree".to_string(),
                "remove".to_string(),
                target_s.clone(),
            ]);
            let req = GitJobRequest::simple(
                GitOpKey {
                    common_id: root.to_string_lossy().into_owned(),
                    op: format!("worktree_remove:{target_s}"),
                    args: args.clone(),
                },
                args,
                CrossProcessQuota::volume_key_for_path(root),
                QuotaPriority::Foreground,
                QuotaWeight::Light,
                Duration::from_secs(15),
                cancel.clone(),
            );
            if let Ok(out) = sched.execute(req).await {
                if out.exit_code == 0 {
                    return Ok((format!("已移除 Git worktree：{target_s}"), est_bytes, None));
                }
            }
        }
    }

    let t_clone = target.clone();
    let db_clone = db_path.to_path_buf();
    tokio::task::spawn_blocking(move || delete_path_guarded(Some(&db_clone), &t_clone, permanent))
        .await
        .map_err(|e| AtlasError::Platform(format!("clone delete task panicked: {e}")))??;

    // Best-effort `git worktree prune` on parent repo so dead metadata disappears
    if eph == Some("worktree") {
        if let (Some(sched), Some(root)) = (scheduler, project_root) {
            let mut args = Vec::new();
            push_safe_readonly_git_flags(&mut args);
            args.extend([
                "-C".to_string(),
                root.to_string_lossy().into_owned(),
                "worktree".to_string(),
                "prune".to_string(),
            ]);
            let req = GitJobRequest::simple(
                GitOpKey {
                    common_id: root.to_string_lossy().into_owned(),
                    op: "worktree_prune".to_string(),
                    args: args.clone(),
                },
                args,
                CrossProcessQuota::volume_key_for_path(root),
                QuotaPriority::Foreground,
                QuotaWeight::Light,
                Duration::from_secs(10),
                cancel.clone(),
            );
            let _ = sched.execute(req).await;
        }
    }

    let verb = if permanent { "已永久删除副本" } else { "已移入回收站" };
    Ok((format!("{verb}：{target_s}"), est_bytes, None))
}

async fn exec_delete_branch(
    scheduler: Option<&GitScheduler>,
    project_root: Option<&Path>,
    branch_ref: Option<&str>,
    branch_oid: Option<&str>,
    cancel: &CancellationToken,
) -> Result<(String, u64, Option<String>)> {
    let sched = scheduler.ok_or_else(|| AtlasError::Git("Git 不可用".to_string()))?;
    let root = project_root
        .ok_or_else(|| AtlasError::InvalidArgument("missing project root for branch delete".to_string()))?;
    let refname = branch_ref
        .ok_or_else(|| AtlasError::InvalidArgument("missing branch_ref".to_string()))?;
    if !refname.starts_with("refs/heads/") {
        return Err(AtlasError::InvalidArgument(format!(
            "refusing to delete non-local branch ref: {refname}"
        )));
    }
    let oid = branch_oid
        .ok_or_else(|| AtlasError::InvalidArgument("missing expected branch_oid for CAS delete".to_string()))?;

    // Guard: refuse to delete currently checked out HEAD branch
    let mut head_args = Vec::new();
    push_safe_readonly_git_flags(&mut head_args);
    head_args.extend([
        "-C".to_string(),
        root.to_string_lossy().into_owned(),
        "symbolic-ref".to_string(),
        "-q".to_string(),
        "HEAD".to_string(),
    ]);
    let head_req = GitJobRequest::simple(
        GitOpKey {
            common_id: root.to_string_lossy().into_owned(),
            op: "check_head_before_delete".to_string(),
            args: head_args.clone(),
        },
        head_args,
        CrossProcessQuota::volume_key_for_path(root),
        QuotaPriority::Foreground,
        QuotaWeight::Light,
        Duration::from_secs(6),
        cancel.clone(),
    );
    if let Ok(out) = sched.execute(head_req).await {
        if out.exit_code == 0 {
            let head_ref = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if head_ref == refname {
                return Err(AtlasError::InvalidArgument(format!(
                    "不能删除当前正在检出的 HEAD 分支：{refname}"
                )));
            }
        }
    }

    // Atomic CAS delete: `git update-ref -d <refname> <expected_oid>`
    let mut args = Vec::new();
    push_safe_readonly_git_flags(&mut args);
    args.extend([
        "-C".to_string(),
        root.to_string_lossy().into_owned(),
        "update-ref".to_string(),
        "-d".to_string(),
        refname.to_string(),
        oid.to_string(),
    ]);
    let req = GitJobRequest::simple(
        GitOpKey {
            common_id: root.to_string_lossy().into_owned(),
            op: format!("delete_branch:{refname}"),
            args: args.clone(),
        },
        args,
        CrossProcessQuota::volume_key_for_path(root),
        QuotaPriority::Foreground,
        QuotaWeight::Light,
        Duration::from_secs(10),
        cancel.clone(),
    );
    let out = sched.execute(req).await?;
    if out.exit_code != 0 {
        return Err(AtlasError::Git(format!(
            "删除分支失败（可能分支已更新或被 worktree 占用）：{}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok((format!("已删除分支 {refname}"), 0, None))
}

fn atomic_write_json_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let Some(parent) = path.parent() else {
        return std::fs::write(path, bytes);
    };
    let tmp = parent.join(format!(
        ".{}.atlas-tmp-{}",
        path.file_name()
            .map(|s| s.to_string_lossy())
            .unwrap_or_default(),
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::write(&tmp, bytes)?;
    if std::fs::rename(&tmp, path).is_err() {
        // Fallback when target exists on Windows: overwrite via write then remove tmp
        let res = std::fs::write(path, bytes);
        let _ = std::fs::remove_file(&tmp);
        return res;
    }
    Ok(())
}

/// Real Deep-Clean deletion for Antigravity / Codex conversations (NO redundant backup files!).
/// Deletes local brain/conversation/worktree files (via Recycle Bin or permanent delete) and
/// removes the corresponding index entries while protecting active conversations.
async fn exec_delete_conversations(
    db_path: &Path,
    convs: &[ConversationRef],
    permanent: bool,
) -> Result<(String, u64, Option<String>)> {
    if convs.is_empty() {
        return Err(AtlasError::InvalidArgument("未提供待清理的对话 ID".to_string()));
    }
    let convs_owned = convs.to_vec();
    let db_owned = db_path.to_path_buf();
    tokio::task::spawn_blocking(move || -> Result<(String, u64, Option<String>)> {
        let mut deleted_count = 0usize;
        let mut notes: Vec<String> = Vec::new();

        let agy_root = default_agy_root();
        let codex_root = default_codex_root();

        for c in &convs_owned {
            // Strict ID sanity validation (UUID / safe slug — NEVER path traversal!)
            if c.id.is_empty()
                || c.id.contains('/')
                || c.id.contains('\\')
                || c.id.contains("..")
                || c.id.contains('\0')
            {
                notes.push(format!("跳过非法会话 ID: {}", c.id));
                continue;
            }

            if c.source == "agy" {
                if let Some(ar) = &agy_root {
                    // 1. Delete local brain/<id>, conversations/<id>.pb, worktrees/<id>
                    for target in [
                        ar.join("brain").join(&c.id),
                        ar.join("conversations").join(format!("{}.pb", c.id)),
                        ar.join("worktrees").join(&c.id),
                    ] {
                        if probe_location(&target, false).state == LocationState::Present {
                            if let Err(e) = delete_path_guarded(Some(&db_owned), &target, permanent)
                            {
                                notes.push(format!("文件删除警告 ({}): {e}", target.display()));
                            }
                        }
                    }
                    // 2. Delete index rows in conversation_summaries.db
                    let db_p = ar.join("conversation_summaries.db");
                    if probe_location(&db_p, false).state == LocationState::Present {
                        if let Ok(conn) = Connection::open(&db_p) {
                            let _ = conn.busy_timeout(Duration::from_millis(3000));
                            let _ = conn.execute(
                                "DELETE FROM conversation_summaries WHERE conversation_id = ?1 OR parent_conversation_id = ?1",
                                params![&c.id],
                            );
                        } else {
                            notes.push("conversation_summaries.db 被占用，文件已删但索引行待下次刷新".to_string());
                        }
                    }
                    deleted_count += 1;
                }
            } else if c.source == "codex" {
                if let Some(cr) = &codex_root {
                    // 1. Delete thread row (+ rollout jsonl if present) from state_5.sqlite
                    let db_p = cr.join("state_5.sqlite");
                    if probe_location(&db_p, false).state == LocationState::Present {
                        if let Ok(conn) = Connection::open(&db_p) {
                            let _ = conn.busy_timeout(Duration::from_millis(3000));
                            // Try deleting rollout file if column exists
                            if let Ok(rollout) = conn.query_row(
                                "SELECT rollout_path FROM threads WHERE id = ?1",
                                params![&c.id],
                                |r| r.get::<_, Option<String>>(0),
                            ) {
                                if let Some(rp) = rollout {
                                    let p = PathBuf::from(rp);
                                    if probe_location(&p, false).state == LocationState::Present {
                                        let _ = delete_path_guarded(Some(&db_owned), &p, permanent);
                                    }
                                }
                            }
                            let _ = conn.execute("DELETE FROM threads WHERE id = ?1", params![&c.id]);
                        }
                    }
                    // 2. Clean thread references in `.codex-global-state.json` atomically
                    let gs_p = cr.join(".codex-global-state.json");
                    if let Ok(bytes) = std::fs::read(&gs_p) {
                        if let Ok(mut val) = serde_json::from_slice::<serde_json::Value>(&bytes) {
                            if let Some(obj) = val.as_object_mut() {
                                if let Some(assigns) = obj
                                    .get_mut("thread-project-assignments")
                                    .and_then(|v| v.as_object_mut())
                                {
                                    assigns.remove(&c.id);
                                }
                                if let Some(arr) = obj
                                    .get_mut("projectless-thread-ids")
                                    .and_then(|v| v.as_array_mut())
                                {
                                    arr.retain(|x| x.as_str() != Some(c.id.as_str()));
                                }
                            }
                            if let Ok(new_bytes) = serde_json::to_vec_pretty(&val) {
                                let _ = atomic_write_json_file(&gs_p, &new_bytes);
                            }
                        }
                    }
                    // 3. If it had an isolated `Documents\Codex\YYYY-MM-DD\<slug>` folder, delete that folder too
                    if let Some(wp) = &c.workspace_path {
                        if classify_ephemeral_path(wp) == Some("codex_chat_dir") {
                            let p = PathBuf::from(wp);
                            if probe_location(&p, false).state == LocationState::Present {
                                let _ = delete_path_guarded(Some(&db_owned), &p, permanent);
                            }
                        }
                    }
                    deleted_count += 1;
                }
            }
        }

        let summary = if notes.is_empty() {
            format!("已彻底清理 {deleted_count} 条对话记录及本地产物")
        } else {
            format!("已清理 {deleted_count} 条对话（提示：{}）", notes.join("；"))
        };
        Ok((summary, 0, None))
    })
    .await
    .map_err(|e| AtlasError::Platform(format!("conversation cleanup task panicked: {e}")))?
}

/// Upload or push a local project to GitHub using the installed `gh` CLI (and `git`).
/// Exposed BOTH to the Right-Pane action button AND as an executable tool for the Center AI Chat!
pub async fn gh_upload_project(
    project_dir: &Path,
    visibility: &str,
    repo_name: Option<&str>,
    allow_sensitive: bool,
    cancel: &CancellationToken,
) -> Result<GhUploadResult> {
    let dir = project_dir.to_path_buf();
    let vis = if visibility.eq_ignore_ascii_case("public") {
        "public".to_string()
    } else {
        "private".to_string()
    };
    let custom_name = repo_name.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    let cancel_c = cancel.clone();

    tokio::task::spawn_blocking(move || -> Result<GhUploadResult> {
        let probe = probe_location(&dir, false);
        if probe.state != LocationState::Present || !probe.is_dir {
            return Err(AtlasError::InvalidArgument(format!(
                "项目目录不存在：{}",
                dir.display()
            )));
        }

        let gh_exe = which_in_path("gh.exe")
            .ok_or_else(|| AtlasError::Platform("未检测到 gh CLI，请先安装 GitHub CLI (winget install GitHub.cli)".to_string()))?;
        let git_exe = which_in_path("git.exe")
            .ok_or_else(|| AtlasError::Git("未检测到 git.exe".to_string()))?;

        // 1. Verify `gh auth status`
        let auth_out = run_user_cmd(
            &gh_exe,
            &["auth".to_string(), "status".to_string()],
            Some(&dir),
            Duration::from_secs(8),
            &cancel_c,
        )?;
        if auth_out.exit_code != 0 {
            return Err(AtlasError::Platform(
                "gh CLI 尚未登录，请先在终端运行 `gh auth login` 后再上传。".to_string(),
            ));
        }

        // 2. Ensure Git repository exists; if not, initialize with an initial commit
        let has_git = probe_location(&dir.join(".git"), false).state == LocationState::Present;
        if !has_git {
            let init_out = run_user_cmd(
                &git_exe,
                &["init".to_string(), "-b".to_string(), "main".to_string()],
                Some(&dir),
                Duration::from_secs(15),
                &cancel_c,
            )?;
            if init_out.exit_code != 0 {
                return Err(AtlasError::Git(format!(
                    "git init 失败：{}",
                    String::from_utf8_lossy(&init_out.stderr)
                )));
            }
        }

        // 3. Check sensitive files unless explicitly allowed
        if !allow_sensitive {
            let gh_st = crate::workspace::check_gh_status(Some(&dir), None, &cancel_c);
            if !gh_st.sensitive_files.is_empty() {
                let mut check_args = vec!["check-ignore".to_string()];
                check_args.extend(gh_st.sensitive_files.clone());
                let check_out = run_user_cmd(
                    &git_exe,
                    &check_args,
                    Some(&dir),
                    Duration::from_secs(8),
                    &cancel_c,
                );
                let ignored_set: std::collections::HashSet<String> = check_out
                    .map(|o| {
                        String::from_utf8_lossy(&o.stdout)
                            .lines()
                            .map(|l| l.trim().to_string())
                            .collect()
                    })
                    .unwrap_or_default();
                let exposed: Vec<String> = gh_st
                    .sensitive_files
                    .into_iter()
                    .filter(|f| !ignored_set.contains(f))
                    .collect();
                if !exposed.is_empty() {
                    return Err(AtlasError::InvalidArgument(format!(
                        "安全拦截：检测到未被 .gitignore 忽略的敏感文件（{}），请先加入 .gitignore 后再上传。",
                        exposed.join(", ")
                    )));
                }
            }
        }

        // 4. Verify repository has at least 1 commit; if empty unborn HEAD, stage & commit
        let rev_out = run_user_cmd(
            &git_exe,
            &["rev-parse".to_string(), "--verify".to_string(), "HEAD".to_string()],
            Some(&dir),
            Duration::from_secs(8),
            &cancel_c,
        )?;
        if rev_out.exit_code != 0 {
            let _ = run_user_cmd(
                &git_exe,
                &["add".to_string(), "-A".to_string()],
                Some(&dir),
                Duration::from_secs(30),
                &cancel_c,
            )?;
            let commit_out = run_user_cmd(
                &git_exe,
                &[
                    "commit".to_string(),
                    "-m".to_string(),
                    "Initial commit".to_string(),
                ],
                Some(&dir),
                Duration::from_secs(30),
                &cancel_c,
            )?;
            if commit_out.exit_code != 0 {
                return Err(AtlasError::Git(format!(
                    "自动初始化提交失败：{}",
                    String::from_utf8_lossy(&commit_out.stderr).trim()
                )));
            }
        }

        // 5. Check if `origin` remote already exists
        let remote_out = run_user_cmd(
            &git_exe,
            &["remote".to_string(), "get-url".to_string(), "origin".to_string()],
            Some(&dir),
            Duration::from_secs(8),
            &cancel_c,
        )?;

        if remote_out.exit_code == 0 {
            let origin_url = String::from_utf8_lossy(&remote_out.stdout).trim().to_string();
            let push_out = run_user_cmd(
                &git_exe,
                &[
                    "push".to_string(),
                    "-u".to_string(),
                    "origin".to_string(),
                    "HEAD".to_string(),
                ],
                Some(&dir),
                Duration::from_secs(60),
                &cancel_c,
            )?;
            let combined = format!(
                "{}\n{}",
                String::from_utf8_lossy(&push_out.stdout),
                String::from_utf8_lossy(&push_out.stderr)
            )
            .trim()
            .to_string();
            if push_out.exit_code != 0 {
                return Err(AtlasError::Git(format!("git push 失败：{combined}")));
            }
            return Ok(GhUploadResult {
                ok: true,
                repo_url: Some(origin_url.clone()),
                message: format!("已推送到远端仓库：{origin_url}"),
                command_output: combined,
            });
        }

        // 6. Create new GitHub repo and push via `gh repo create`
        let default_name = dir
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "project".to_string());
        let repo_slug = sanitize_gh_repo_name(custom_name.as_deref().unwrap_or(&default_name));
        let vis_flag = if vis == "public" { "--public" } else { "--private" };

        let create_out = run_user_cmd(
            &gh_exe,
            &[
                "repo".to_string(),
                "create".to_string(),
                repo_slug.clone(),
                vis_flag.to_string(),
                "--source".to_string(),
                ".".to_string(),
                "--remote".to_string(),
                "origin".to_string(),
                "--push".to_string(),
            ],
            Some(&dir),
            Duration::from_secs(90),
            &cancel_c,
        )?;
        let stdout_s = String::from_utf8_lossy(&create_out.stdout).trim().to_string();
        let stderr_s = String::from_utf8_lossy(&create_out.stderr).trim().to_string();
        let combined = format!("{stdout_s}\n{stderr_s}").trim().to_string();
        if create_out.exit_code != 0 {
            return Err(AtlasError::Platform(format!(
                "gh repo create 失败：{combined}"
            )));
        }
        let repo_url = combined
            .split_whitespace()
            .find(|w| w.starts_with("https://github.com/"))
            .map(|s| s.trim_end_matches('.').to_string());
        Ok(GhUploadResult {
            ok: true,
            repo_url: repo_url.clone(),
            message: format!(
                "已创建 GitHub {} 仓库并完成推送：{}",
                if vis == "public" { "公开" } else { "私有" },
                repo_url.as_deref().unwrap_or(&repo_slug)
            ),
            command_output: combined,
        })
    })
    .await
    .map_err(|e| AtlasError::Platform(format!("gh upload task panicked: {e}")))?
}

fn sanitize_gh_repo_name(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches(['-', '.']);
    if trimmed.is_empty() {
        "atlas-project".to_string()
    } else {
        trimmed.to_string()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeleteProjectOptions {
    #[serde(default = "default_true")]
    pub delete_directory: bool,
    #[serde(default = "default_true")]
    pub delete_attached_clones: bool,
    #[serde(default)]
    pub delete_conversations: bool,
    #[serde(default)]
    pub permanent_delete: bool,
}

fn default_true() -> bool {
    true
}

impl Default for DeleteProjectOptions {
    fn default() -> Self {
        Self {
            delete_directory: true,
            delete_attached_clones: true,
            delete_conversations: false,
            permanent_delete: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeleteProjectResult {
    pub ok: bool,
    pub project_id: String,
    pub project_name: String,
    pub deleted_dir: bool,
    pub deleted_clones: usize,
    pub deleted_conversations: usize,
    pub removed_from_db: bool,
    pub db_revision: i64,
    pub message: String,
    pub warnings: Vec<String>,
}

fn norm_win_path_key(p: &Path) -> String {
    lexical_normalize_windows_key(&p.to_string_lossy())
}

/// Fail-closed guard preventing accidental deletion of OS roots, user home/library roots,
/// agent state roots (`.gemini`, `.codex`, `.claude`), any hardcoded red-line or ancestor,
/// or the running Atlas executable's ancestor.
pub fn validate_safe_project_delete_target(target: &Path) -> Result<()> {
    let candidates = collect_security_path_candidates(target);
    if candidates.is_empty()
        || candidates.iter().any(|c| c.len() <= 3)
        || target.parent().is_none()
    {
        return Err(AtlasError::InvalidArgument(format!(
            "安全拒绝：禁止删除磁盘根目录或过浅路径（{}）",
            target.display()
        )));
    }

    // Unified global hardcoded red-line + canonicalization + ancestor penetration check!
    if let Some(reason) = is_hard_protected_path(target) {
        return Err(AtlasError::InvalidArgument(format!(
            "安全红线拒绝删除（{reason}）：{}",
            target.display()
        )));
    }

    // Extra explicit check for custom/default agent roots & their ancestors.
    for root in [default_agy_root(), default_codex_root()]
        .into_iter()
        .flatten()
    {
        let root_cands = collect_security_path_candidates(&root);
        for c in &candidates {
            for r in &root_cands {
                if c == r || r.starts_with(&format!(r"{c}\")) {
                    return Err(AtlasError::InvalidArgument(format!(
                        "安全拒绝：禁止删除系统或 Agent 核心目录及其祖先（{}）",
                        target.display()
                    )));
                }
            }
        }
    }

    Ok(())
}

/// Full project deletion guard enforcing BOTH the unified hardcoded red-line AND
/// bidirectional user Whitelist protection (exact, descendant, and ancestor penetration).
pub fn validate_safe_project_delete_target_with_db(db_path: &Path, target: &Path) -> Result<()> {
    validate_safe_project_delete_target(target)?;
    if is_path_whitelisted(db_path, target) {
        return Err(AtlasError::InvalidArgument(format!(
            "白名单保护拒绝删除（含祖先目录穿透防护）：{}",
            target.display()
        )));
    }
    Ok(())
}

/// Directly delete a project (local directory -> Recycle Bin or permanent delete, optional attached
/// clones, optional linked AI conversations, Codex registration cleanup, and Atlas SQLite pruning).
/// NEVER creates unwanted backup archives.
pub async fn delete_project_workspace(
    db_path: &Path,
    writer: &DbWriter,
    project_id: &str,
    options: &DeleteProjectOptions,
    cancel: &CancellationToken,
) -> Result<DeleteProjectResult> {
    if !options.delete_directory && !options.delete_attached_clones && !options.delete_conversations
    {
        return Err(AtlasError::InvalidArgument(
            "请至少勾选一项要删除的目标。".to_string(),
        ));
    }

    let snap = {
        let dbp = db_path.to_path_buf();
        let cancel_c = cancel.clone();
        tokio::task::spawn_blocking(move || build_workspace_snapshot(&dbp, None, &cancel_c))
            .await
            .map_err(|e| AtlasError::Platform(format!("workspace snapshot panicked: {e}")))??
    };

    let summary = snap
        .projects
        .into_iter()
        .find(|p| p.project.id == project_id)
        .ok_or_else(|| {
            AtlasError::NotFound(format!("未找到该项目（id={project_id}），可能已被移除"))
        })?;

    let project_name = summary.project.name.clone();
    let project_dir = PathBuf::from(&summary.project.display_path);
    let permanent = options.permanent_delete;

    if options.delete_directory && !summary.project.display_path.is_empty() {
        validate_safe_project_delete_target_with_db(db_path, &project_dir)?;
    }

    let mut warnings: Vec<String> = Vec::new();
    let mut deleted_clones = 0usize;
    let mut ids_to_remove_from_db: Vec<String> = Vec::new();

    // 1. Delete attached ephemeral clones first (worktrees / swarm-work clones)
    if options.delete_attached_clones {
        for clone in &summary.attached_clones {
            if cancel.is_cancelled() {
                break;
            }
            if classify_ephemeral_path(&clone.display_path).is_none() {
                warnings.push(format!("跳过非临时副本路径：{}", clone.display_path));
                continue;
            }
            let cpath = PathBuf::from(&clone.display_path);
            let db_clone = db_path.to_path_buf();
            let res = tokio::task::spawn_blocking(move || {
                if probe_location(&cpath, false).state == LocationState::Present {
                    delete_path_guarded(Some(&db_clone), &cpath, permanent)
                } else {
                    Ok(())
                }
            })
            .await
            .map_err(|e| AtlasError::Platform(format!("clone delete task panicked: {e}")))?;
            match res {
                Ok(()) => {
                    deleted_clones += 1;
                    ids_to_remove_from_db.push(clone.project_row_id.clone());
                }
                Err(e) => {
                    warnings.push(format!("附属副本 {} 清理失败：{}", clone.name, e));
                }
            }
        }
    }

    // 2. Delete the local project directory (default -> Windows Recycle Bin; or permanent if configured)
    let mut deleted_dir = false;
    if options.delete_directory && !summary.project.display_path.is_empty() {
        let dir_c = project_dir.clone();
        let db_clone = db_path.to_path_buf();
        let fs_res = tokio::task::spawn_blocking(move || -> Result<bool> {
            let probe = probe_location(&dir_c, false);
            if probe.state == LocationState::Missing {
                return Ok(false);
            }
            delete_path_guarded(Some(&db_clone), &dir_c, permanent)?;
            Ok(true)
        })
        .await
        .map_err(|e| AtlasError::Platform(format!("project delete task panicked: {e}")))??;
        deleted_dir = fs_res;
    }

    // 3. Optional: delete linked AI conversations (skipping active conversations <120s)
    let mut deleted_conversations = 0usize;
    if options.delete_conversations && !summary.top_conversations.is_empty() {
        let mut refs = Vec::new();
        for c in &summary.top_conversations {
            if c.is_active_recent {
                warnings.push(format!("已跳过当前活跃对话：{}", c.title));
                continue;
            }
            refs.push(ConversationRef {
                source: c.source.clone(),
                id: c.id.clone(),
                title: c.title.clone(),
                workspace_path: c.workspace_path.clone(),
            });
        }
        if !refs.is_empty() {
            let count = refs.len();
            match exec_delete_conversations(db_path, &refs, permanent).await {
                Ok(_) => deleted_conversations = count,
                Err(e) => warnings.push(format!("关联对话清理失败：{e}")),
            }
        }
    }

    // 4. Remove Codex `local-projects` registration (best-effort so deleted project doesn't reappear)
    if options.delete_directory {
        let dir_norm = norm_win_path_key(&project_dir);
        let codex_pids = summary.codex_project_ids.clone();
        let _ = tokio::task::spawn_blocking(move || {
            cleanup_codex_local_project_entry(&dir_norm, &codex_pids);
        })
        .await;
    }

    // 5. Remove project (+ deleted clone rows) from Atlas SQLite atomically via DbWriter
    ids_to_remove_from_db.push(project_id.to_string());
    let (removed_rows, db_revision) = writer.delete_projects(ids_to_remove_from_db).await?;
    let removed_from_db = removed_rows > 0;
    invalidate_project_warmup(db_path, project_id);
    for clone in &summary.attached_clones {
        invalidate_clone_warmup(db_path, &clone.display_path);
    }

    let verb = if permanent { "已永久删除" } else { "已移入回收站并移除" };
    let mut parts = vec![format!("{verb}项目「{project_name}」")];
    if deleted_clones > 0 {
        parts.push(format!("清理 {deleted_clones} 个临时副本"));
    }
    if deleted_conversations > 0 {
        parts.push(format!("清理 {deleted_conversations} 条对话"));
    }

    Ok(DeleteProjectResult {
        ok: true,
        project_id: project_id.to_string(),
        project_name,
        deleted_dir,
        deleted_clones,
        deleted_conversations,
        removed_from_db,
        db_revision,
        message: parts.join("，"),
        warnings,
    })
}

fn cleanup_codex_local_project_entry(dir_norm: &str, codex_project_ids: &[String]) {
    let Some(cr) = default_codex_root() else {
        return;
    };
    let gs_p = cr.join(".codex-global-state.json");
    let Ok(bytes) = std::fs::read(&gs_p) else {
        return;
    };
    let Ok(mut val) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        return;
    };
    let mut changed = false;
    if let Some(obj) = val.as_object_mut() {
        if let Some(lp) = obj.get_mut("local-projects") {
            if let Some(map) = lp.as_object_mut() {
                let keys_to_drop: Vec<String> = map
                    .iter()
                    .filter(|(k, v)| {
                        codex_project_ids.iter().any(|id| id == *k)
                            || v.get("path")
                                .and_then(|p| p.as_str())
                                .is_some_and(|p| norm_win_path_key(Path::new(p)) == dir_norm)
                            || v.get("root")
                                .and_then(|p| p.as_str())
                                .is_some_and(|p| norm_win_path_key(Path::new(p)) == dir_norm)
                    })
                    .map(|(k, _)| k.clone())
                    .collect();
                for k in keys_to_drop {
                    map.remove(&k);
                    changed = true;
                }
            } else if let Some(arr) = lp.as_array_mut() {
                let before = arr.len();
                arr.retain(|item| {
                    let id_match = item
                        .get("id")
                        .and_then(|v| v.as_str())
                        .is_some_and(|id| codex_project_ids.iter().any(|c| c == id));
                    let path_match = item
                        .get("path")
                        .or_else(|| item.get("root"))
                        .and_then(|v| v.as_str())
                        .is_some_and(|p| norm_win_path_key(Path::new(p)) == dir_norm);
                    !id_match && !path_match
                });
                if arr.len() != before {
                    changed = true;
                }
            }
        }
    }
    if changed {
        if let Ok(new_bytes) = serde_json::to_vec_pretty(&val) {
            let _ = atomic_write_json_file(&gs_p, &new_bytes);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delete_target_guard_rejects_roots_and_user_core_dirs() {
        assert!(validate_safe_project_delete_target(Path::new("C:\\")).is_err());
        assert!(validate_safe_project_delete_target(Path::new("C:\\Windows")).is_err());
        if let Ok(home) = std::env::var("USERPROFILE") {
            let hp = PathBuf::from(home);
            assert!(validate_safe_project_delete_target(&hp).is_err());
            assert!(validate_safe_project_delete_target(&hp.join("Documents")).is_err());
            assert!(validate_safe_project_delete_target(&hp.join(".gemini")).is_err());
        }
        assert!(
            validate_safe_project_delete_target(Path::new(
                "C:\\Temp\\atlas-unit-test-disposable-project"
            ))
            .is_ok()
        );
    }
}
