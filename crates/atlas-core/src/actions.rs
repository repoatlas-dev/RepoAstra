use crate::error::{AtlasError, Result};
use crate::git::probe::push_safe_readonly_git_flags;
use crate::git::scheduler::{GitJobRequest, GitOpKey, GitScheduler};
use crate::maintenance::whitelist::{
    canonicalize_security_path, collect_security_path_candidates, is_hard_protected_path,
    lexical_normalize_windows_key, try_is_path_whitelisted,
};
use crate::model::LocationState;
use crate::platform::windows::recycle::delete_path_guarded;
use crate::platform::{
    CrossProcessQuota, ProcessSpec, QuotaPriority, QuotaWeight, probe_location, run_process_in_job,
    run_process_stdout_to_file_in_job,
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
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{BufRead, BufReader, Seek, SeekFrom};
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

/// Stream a potentially large NUL-delimited stdout payload (e.g. `git ls-files -z` / `git ls-tree -z`)
/// directly through a private temp file inside the Win32 JobObject so monorepos >64 KiB are NEVER
/// silently truncated (P1-04). Fails closed on any spawn/IO/non-zero exit error.
fn run_user_cmd_streaming_nul_entries<F>(
    exe: &Path,
    args: &[String],
    cwd: Option<&Path>,
    timeout: Duration,
    cancel: &CancellationToken,
    mut on_entry: F,
) -> Result<()>
where
    F: FnMut(&[u8]),
{
    struct TempFileGuard(PathBuf);
    impl Drop for TempFileGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    let tmp_path = std::env::temp_dir().join(format!(
        "repoastra-git-stream-{}-{}.tmp",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ));
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&tmp_path)
        .map_err(|e| AtlasError::Platform(format!("无法创建流式临时文件以扫描 Git 清单：{e}")))?;
    let _guard = TempFileGuard(tmp_path);

    let env: BTreeMap<String, String> = std::env::vars().collect();
    let spec = ProcessSpec {
        exe,
        args,
        cwd,
        env,
        timeout,
        max_stdout_bytes: 0,
        max_stderr_bytes: 64 * 1024,
    };
    let out = run_process_stdout_to_file_in_job(&spec, &file, cancel)?;
    if out.exit_code != 0 {
        return Err(AtlasError::Git(format!(
            "命令执行失败（exit={}）：{}",
            out.exit_code,
            redact_git_text(&String::from_utf8_lossy(&out.stderr))
        )));
    }

    let mut reader = BufReader::new(file);
    reader.seek(SeekFrom::Start(0))?;
    let mut entry = Vec::with_capacity(256);
    loop {
        entry.clear();
        let n = reader.read_until(0, &mut entry)?;
        if n == 0 {
            break;
        }
        if entry.last() == Some(&0) {
            entry.pop();
        }
        if !entry.is_empty() {
            on_entry(&entry);
        }
    }
    Ok(())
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

        if let (Some(outer_pid), Some(inner_pid)) = (project_id, item.project_id.as_deref()) {
            if outer_pid != inner_pid {
                outcomes.push(ActionItemOutcome {
                    id: item.id.clone(),
                    action_type: item.action_type.clone(),
                    title: item.title.clone(),
                    ok: false,
                    message: "安全拦截：操作条目所属项目与当前选定项目不一致，已拒绝执行".to_string(),
                    freed_bytes: 0,
                    url: None,
                    retry_permanent_eligible: false,
                });
                continue;
            }
        }
        let item_pid = project_id.or(item.project_id.as_deref());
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
                    item_pid,
                    &item.conversation_ids,
                    options.permanent_delete,
                    cancel,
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
    if try_is_path_whitelisted(db_path, &target)? {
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
    if try_is_path_whitelisted(db_path, &target)? {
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

    // For Git worktrees: verify worktree cleanliness FIRST and NEVER fall through to raw deletion
    // when Git refuses (dirty/untracked/locked/timeout)!
    // - Recycle Bin mode (`permanent == false`): verifies clean status via Git, moves the directory
    //   through the guarded Recycle Bin gate, then runs `git worktree prune`.
    // - Permanent mode (`permanent == true`): requires `git worktree remove` (NO `--force`!) to
    //   succeed; if Git rejects, abort immediately without deleting files.
    if eph == Some("worktree") {
        let (sched, root) = match (scheduler, project_root) {
            (Some(s), Some(r)) => (s, r),
            _ => {
                return Err(AtlasError::InvalidArgument(
                    "无法核验 Git worktree 归属关系（缺少父仓库或 Git 调度器），已拒绝清理"
                        .to_string(),
                ));
            }
        };

        // 1. Verify worktree has zero uncommitted/untracked changes before removing (P1-02: force `--untracked-files=all`!).
        let mut st_args = Vec::new();
        push_safe_readonly_git_flags(&mut st_args);
        st_args.extend([
            "-C".to_string(),
            target_s.clone(),
            "status".to_string(),
            "--porcelain".to_string(),
            "--untracked-files=all".to_string(),
        ]);
        let st_req = GitJobRequest::simple(
            GitOpKey {
                common_id: target_s.clone(),
                op: format!("worktree_status:{target_s}"),
                args: st_args.clone(),
            },
            st_args,
            CrossProcessQuota::volume_key_for_path(&target),
            QuotaPriority::Foreground,
            QuotaWeight::Light,
            Duration::from_secs(10),
            cancel.clone(),
        );
        let st_out = sched.execute(st_req).await.map_err(|e| {
            AtlasError::Git(format!(
                "无法确认 Git worktree 工作区是否干净，已拒绝删除（{e}）"
            ))
        })?;
        if st_out.exit_code != 0 {
            return Err(AtlasError::Git(format!(
                "无法读取 Git worktree 状态，已拒绝删除：{}",
                String::from_utf8_lossy(&st_out.stderr).trim()
            )));
        }
        if !String::from_utf8_lossy(&st_out.stdout).trim().is_empty() {
            return Err(AtlasError::InvalidArgument(format!(
                "安全拦截：Git worktree 存在未提交修改或未跟踪文件，已拒绝清理：{target_s}"
            )));
        }

        if permanent {
            // Enforce full recursive delete preflight BEFORE running `git worktree remove` (P1-02)!
            let t_preflight = target.clone();
            let db_preflight = db_path.to_path_buf();
            tokio::task::spawn_blocking(move || {
                crate::platform::validate_delete_gate(&t_preflight, Some(&db_preflight))
            })
            .await
            .map_err(|e| AtlasError::Platform(format!("worktree preflight task panicked: {e}")))??;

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
            let out = sched.execute(req).await.map_err(|e| {
                AtlasError::Git(format!(
                    "git worktree remove 执行失败或超时，已中止（绝不降级为强制目录删除）：{e}"
                ))
            })?;
            if out.exit_code == 0 {
                return Ok((format!("已安全移除 Git worktree：{target_s}"), est_bytes, None));
            }
            return Err(AtlasError::Git(format!(
                "Git 拒绝移除该 worktree（可能已被锁定或存在未提交改动），已中止且未删除文件：{}",
                String::from_utf8_lossy(&out.stderr).trim()
            )));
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
    let short_name = refname.trim_start_matches("refs/heads/").to_ascii_lowercase();
    if matches!(
        short_name.as_str(),
        "main" | "master" | "develop" | "dev" | "release" | "production" | "prod" | "trunk" | "head"
    ) {
        return Err(AtlasError::InvalidArgument(format!(
            "安全拒绝：不能删除受保护主干分支 {refname}"
        )));
    }
    let oid = branch_oid
        .ok_or_else(|| AtlasError::InvalidArgument("missing expected branch_oid for CAS delete".to_string()))?;

    // Guard 1: fail-closed HEAD & multi-worktree occupancy check before deleting ref
    let mut wt_args = Vec::new();
    push_safe_readonly_git_flags(&mut wt_args);
    wt_args.extend([
        "-C".to_string(),
        root.to_string_lossy().into_owned(),
        "worktree".to_string(),
        "list".to_string(),
        "--porcelain".to_string(),
    ]);
    let wt_req = GitJobRequest::simple(
        GitOpKey {
            common_id: root.to_string_lossy().into_owned(),
            op: "check_worktrees_before_branch_delete".to_string(),
            args: wt_args.clone(),
        },
        wt_args,
        CrossProcessQuota::volume_key_for_path(root),
        QuotaPriority::Foreground,
        QuotaWeight::Light,
        Duration::from_secs(6),
        cancel.clone(),
    );
    let wt_out = sched.execute(wt_req).await.map_err(|e| {
        AtlasError::Git(format!("无法校验 HEAD 与 worktree 分支占用状态，已拒绝删除：{e}"))
    })?;
    if wt_out.exit_code != 0 {
        return Err(AtlasError::Git(format!(
            "无法读取 worktree 列表，已拒绝删除分支：{}",
            String::from_utf8_lossy(&wt_out.stderr).trim()
        )));
    }
    let expected_branch_line = format!("branch {refname}");
    if String::from_utf8_lossy(&wt_out.stdout)
        .lines()
        .any(|line| line.trim() == expected_branch_line)
    {
        return Err(AtlasError::InvalidArgument(format!(
            "不能删除当前正在主仓库或关联 worktree 中检出的分支：{refname}"
        )));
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
    {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    #[cfg(windows)]
    {
        use windows::Win32::Storage::FileSystem::{
            MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
        };
        use windows::core::PCWSTR;
        let src_w: Vec<u16> = tmp.to_string_lossy().encode_utf16().chain(std::iter::once(0)).collect();
        let dst_w: Vec<u16> = path.to_string_lossy().encode_utf16().chain(std::iter::once(0)).collect();
        let mv = unsafe {
            MoveFileExW(
                PCWSTR(src_w.as_ptr()),
                PCWSTR(dst_w.as_ptr()),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if mv.is_ok() {
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        let _ = std::fs::remove_file(&tmp);
        return Err(err);
    }
    #[cfg(not(windows))]
    {
        if let Err(e) = std::fs::rename(&tmp, path) {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProbeDeleteNeed {
    Present,
    Missing,
    Error(LocationState),
}

fn check_target_presence(path: &Path) -> ProbeDeleteNeed {
    match probe_location(path, false).state {
        LocationState::Present => ProbeDeleteNeed::Present,
        LocationState::Missing => ProbeDeleteNeed::Missing,
        other => ProbeDeleteNeed::Error(other),
    }
}

/// Proves whether a `codex_chat_dir` (`Documents\Codex\YYYY-MM-DD\<slug>`) is EXCLUSIVELY owned
/// by the selected non-active conversation batch (NEW-P0-01).
/// Returns `true` ONLY when:
/// 1. Every conversation in the local snapshot referencing `wp_key` is in `valid_selected_keys`
///    (hence selected AND non-active), AND
/// 2. Every thread in `state_5.sqlite` (when present) referencing `wp_key` is also in `valid_selected_keys`.
/// Returns `false` (fail-closed, preserving the directory) on ANY shared session, active session,
/// or unreadable/unverifiable DB state!
fn is_codex_chat_dir_exclusive(
    wp_key: &str,
    valid_selected_keys: &HashSet<(String, String)>,
    all_snapshot_refs_by_wp: &HashMap<String, Vec<(String, String, bool)>>,
    codex_db_refs_by_wp: Option<&HashMap<String, Vec<String>>>,
) -> bool {
    if wp_key.is_empty() {
        return false;
    }
    let Some(snap_refs) = all_snapshot_refs_by_wp.get(wp_key) else {
        return false;
    };
    if snap_refs.is_empty() {
        return false;
    }
    for (src, id, is_active) in snap_refs {
        if *is_active || !valid_selected_keys.contains(&(src.clone(), id.clone())) {
            return false;
        }
    }
    let Some(db_map) = codex_db_refs_by_wp else {
        // state_5.sqlite probe/query failed -> fail closed and keep the directory!
        return false;
    };
    if let Some(db_tids) = db_map.get(wp_key) {
        for tid in db_tids {
            if !valid_selected_keys.contains(&("codex".to_string(), tid.clone())) {
                return false;
            }
        }
    }
    true
}

/// Validate that a Codex `rollout_path` from `state_5.sqlite` points strictly to a plain
/// regular `.jsonl`/`.json` file inside `<codex_root>/sessions` or `<codex_root>/archived_sessions`
/// with ZERO intermediate directory reparse/junction escapes (NEW-P0-01).
fn validate_codex_rollout_file(codex_root: &Path, rollout_path: &Path) -> Result<()> {
    if rollout_path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(AtlasError::InvalidArgument(format!(
            "安全拦截：rollout 路径包含非法父目录跳转，已拒绝删除 ({})",
            rollout_path.display()
        )));
    }
    let ext_ok = rollout_path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("jsonl") || e.eq_ignore_ascii_case("json"));
    if !ext_ok {
        return Err(AtlasError::InvalidArgument(format!(
            "安全拦截：rollout 文件扩展名异常（仅允许 .jsonl/.json），已拒绝删除 ({})",
            rollout_path.display()
        )));
    }

    let sessions_dir = codex_root.join("sessions");
    let archived_dir = codex_root.join("archived_sessions");
    let matched_root = if is_strict_lexical_descendant(rollout_path, &sessions_dir) {
        sessions_dir
    } else if is_strict_lexical_descendant(rollout_path, &archived_dir) {
        archived_dir
    } else {
        return Err(AtlasError::InvalidArgument(format!(
            "安全拦截：rollout 路径不在可信 Codex sessions 目录内，已拒绝删除 ({})",
            rollout_path.display()
        )));
    };

    // Walk EVERY intermediate component from `matched_root` down to `rollout_path` and reject
    // ANY directory junction / symlink / cloud placeholder along the path (NEW-P0-01)!
    let root_key = norm_win_path_key(&matched_root);
    let mut ancestors_to_check: Vec<PathBuf> = Vec::new();
    for anc in rollout_path.ancestors() {
        ancestors_to_check.push(anc.to_path_buf());
        if norm_win_path_key(anc) == root_key {
            break;
        }
    }
    for seg in ancestors_to_check.iter().rev() {
        let p = probe_location(seg, false);
        match p.state {
            LocationState::Missing => {
                // Once an ancestor (or the leaf itself) is missing after all existing prefix segments
                // passed reparse/cloud checks, confirm the leaf is also definitively Missing.
                return match probe_location(rollout_path, false).state {
                    LocationState::Missing => Ok(()),
                    other => Err(AtlasError::Platform(format!(
                        "rollout 路径状态异常（{other:?}），保留索引 ({})",
                        rollout_path.display()
                    ))),
                };
            }
            LocationState::Present => {
                if p.is_reparse_point || p.is_cloud_placeholder {
                    return Err(AtlasError::InvalidArgument(format!(
                        "安全拦截：rollout 路径存在重解析点或云端占位目录，已拒绝删除 ({})",
                        seg.display()
                    )));
                }
                if seg == rollout_path && p.is_dir {
                    return Err(AtlasError::InvalidArgument(format!(
                        "安全拦截：rollout 路径是目录而非普通文件，已拒绝删除 ({})",
                        rollout_path.display()
                    )));
                }
            }
            other => {
                return Err(AtlasError::Platform(format!(
                    "rollout 路径状态不可访问（{other:?}），保留索引 ({})",
                    seg.display()
                )));
            }
        }
    }

    // Also enforce strict CANONICAL containment between resolved `matched_root` and resolved target!
    let canon_root = std::fs::canonicalize(&matched_root).map_err(|e| {
        AtlasError::Platform(format!(
            "无法规范化核验可信 sessions 目录 ({}): {e}",
            matched_root.display()
        ))
    })?;
    let canon_target = std::fs::canonicalize(rollout_path).map_err(|e| {
        AtlasError::Platform(format!(
            "无法规范化核验 rollout 目标路径 ({}): {e}",
            rollout_path.display()
        ))
    })?;
    if !is_strict_lexical_descendant(&canon_target, &canon_root) {
        return Err(AtlasError::InvalidArgument(format!(
            "安全拦截：rollout 真实物理路径越出可信 Codex sessions 目录，已拒绝删除 ({})",
            rollout_path.display()
        )));
    }
    Ok(())
}

fn is_strict_lexical_descendant(child: &Path, parent: &Path) -> bool {
    let ck = norm_win_path_key(child).trim_end_matches('\\').to_string();
    let pk = norm_win_path_key(parent).trim_end_matches('\\').to_string();
    !ck.is_empty()
        && !pk.is_empty()
        && ck != pk
        && ck
            .strip_prefix(&pk)
            .is_some_and(|rest| rest.starts_with('\\'))
}

fn read_codex_db_refs_by_wp(db_p: &Path) -> Option<HashMap<String, Vec<String>>> {
    match check_target_presence(db_p) {
        ProbeDeleteNeed::Missing => Some(HashMap::new()),
        ProbeDeleteNeed::Error(_) => None,
        ProbeDeleteNeed::Present => {
            match Connection::open_with_flags(
                db_p,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
                    | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
            ) {
                Ok(conn) => {
                    let _ = conn.busy_timeout(Duration::from_millis(3000));
                    let mut map: HashMap<String, Vec<String>> = HashMap::new();
                    let q_res = (|| -> std::result::Result<(), rusqlite::Error> {
                        let mut stmt = conn.prepare("SELECT id, cwd FROM threads")?;
                        let rows = stmt.query_map([], |r| {
                            Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?))
                        })?;
                        for row in rows {
                            let (tid, cwd_opt) = row?;
                            if let Some(cwd) = cwd_opt
                                && !cwd.trim().is_empty()
                            {
                                map.entry(norm_win_path_key(Path::new(&cwd)))
                                    .or_default()
                                    .push(tid);
                            }
                        }
                        Ok(())
                    })();
                    if q_res.is_ok() { Some(map) } else { None }
                }
                Err(_) => None,
            }
        }
    }
}

/// Delete selected conversations (Agy `brain/<id>` + `.pb` + SQLite row; Codex `state_5.sqlite` + rollout + `.codex-global-state.json`).
/// Enforces local metadata re-resolution, fail-closed probe/query error handling, strict file-before-index
/// deletion ordering with full-batch barrier (P1-03), trusted regular-file rollout validation, and fresh
/// DB exclusive-ownership re-verification before deleting any `codex_chat_dir` (NEW-P0-01).
async fn exec_delete_conversations(
    db_path: &Path,
    project_id: Option<&str>,
    convs: &[ConversationRef],
    permanent: bool,
    cancel: &CancellationToken,
) -> Result<(String, u64, Option<String>)> {
    let (summary, freed, url, _deleted_count) =
        exec_delete_conversations_counted(db_path, project_id, convs, permanent, cancel).await?;
    Ok((summary, freed, url))
}

async fn exec_delete_conversations_counted(
    db_path: &Path,
    project_id: Option<&str>,
    convs: &[ConversationRef],
    permanent: bool,
    cancel: &CancellationToken,
) -> Result<(String, u64, Option<String>, usize)> {
    if convs.is_empty() {
        return Err(AtlasError::InvalidArgument("未提供待清理的对话 ID".to_string()));
    }
    let convs_owned = convs.to_vec();
    let db_owned = db_path.to_path_buf();
    let project_id_owned = project_id.map(str::to_string);
    let cancel_c = cancel.clone();
    tokio::task::spawn_blocking(move || -> Result<(String, u64, Option<String>, usize)> {
        // Re-resolve trusted conversation metadata from local snapshot for BOTH project-scoped
        // AND standalone conversations so unknown/cross-scope/active sessions are always blocked (P1-03),
        // AND index ALL workspace_path references across the ENTIRE snapshot for NEW-P0-01 exclusivity checks!
        let snap = build_workspace_snapshot(&db_owned, None, &cancel_c)?;
        let mut all_snapshot_refs_by_wp: HashMap<String, Vec<(String, String, bool)>> =
            HashMap::new();
        for proj in &snap.projects {
            for c in &proj.top_conversations {
                if let Some(ref wp) = c.workspace_path {
                    all_snapshot_refs_by_wp
                        .entry(norm_win_path_key(Path::new(wp)))
                        .or_default()
                        .push((c.source.clone(), c.id.clone(), c.is_active_recent));
                }
            }
        }
        for c in &snap.standalone_conversations {
            if let Some(ref wp) = c.workspace_path {
                all_snapshot_refs_by_wp
                    .entry(norm_win_path_key(Path::new(wp)))
                    .or_default()
                    .push((c.source.clone(), c.id.clone(), c.is_active_recent));
            }
        }

        let trusted_map: HashMap<(String, String), (Option<String>, bool)> = {
            let mut map = HashMap::new();
            if let Some(pid) = &project_id_owned {
                let proj = snap.projects.into_iter().find(|p| p.project.id == *pid);
                let Some(proj) = proj else {
                    return Err(AtlasError::NotFound(format!(
                        "无法核验目标项目（id={pid}）的本地会话归属，已拒绝清理"
                    )));
                };
                for c in proj.top_conversations {
                    map.insert((c.source, c.id), (c.workspace_path, c.is_active_recent));
                }
            } else {
                for c in snap.standalone_conversations {
                    map.insert((c.source, c.id), (c.workspace_path, c.is_active_recent));
                }
            }
            map
        };

        let mut deleted_count = 0usize;
        let mut notes: Vec<String> = Vec::new();

        let agy_root = default_agy_root();
        let codex_root = default_codex_root();

        // Pre-validate batch to build the exact set of eligible non-active `(source, id)` keys
        // for NEW-P0-01 shared workspace directory checks!
        struct ValidatedConv {
            source: String,
            id: String,
            verified_workspace_path: Option<String>,
        }
        let mut validated: Vec<ValidatedConv> = Vec::new();
        let mut valid_selected_keys: HashSet<(String, String)> = HashSet::new();
        for c in &convs_owned {
            if c.id.is_empty()
                || c.id.contains('/')
                || c.id.contains('\\')
                || c.id.contains("..")
                || c.id.contains('\0')
            {
                notes.push(format!("跳过非法会话 ID: {}", c.id));
                continue;
            }
            if c.source != "agy" && c.source != "codex" {
                notes.push(format!("跳过不支持的会话来源: {}", c.source));
                continue;
            }
            match trusted_map.get(&(c.source.clone(), c.id.clone())) {
                None => {
                    notes.push(format!("安全拦截：会话 {} 不属于当前范围或不存在", c.id));
                    continue;
                }
                Some((_, true)) => {
                    notes.push(format!("已跳过活跃中的会话: {}", c.id));
                    continue;
                }
                Some((wp, false)) => {
                    let key = (c.source.clone(), c.id.clone());
                    if valid_selected_keys.insert(key) {
                        validated.push(ValidatedConv {
                            source: c.source.clone(),
                            id: c.id.clone(),
                            verified_workspace_path: wp.clone(),
                        });
                    }
                }
            }
        }

        // Read Codex `state_5.sqlite` thread -> cwd map up front (read-only) so NEW-P0-01
        // can verify DB-level exclusivity (and re-verify live right before Phase 2b deletion!).
        let codex_db_refs_by_wp: Option<HashMap<String, Vec<String>>> = if let Some(cr) = &codex_root
        {
            read_codex_db_refs_by_wp(&cr.join("state_5.sqlite"))
        } else {
            Some(HashMap::new())
        };

        // 1. Handle Antigravity (`agy`) conversations: ALL files first, SQLite index ONLY if 0 file errors (P1-03).
        for c in validated.iter().filter(|v| v.source == "agy") {
            let Some(ar) = &agy_root else { continue };
            let mut item_ok = false;
            let mut had_fs_err = false;
            for target in [
                ar.join("brain").join(&c.id),
                ar.join("conversations").join(format!("{}.pb", c.id)),
                ar.join("worktrees").join(&c.id),
            ] {
                match check_target_presence(&target) {
                    ProbeDeleteNeed::Missing => {}
                    ProbeDeleteNeed::Error(st) => {
                        had_fs_err = true;
                        notes.push(format!(
                            "无法核验文件状态（{st:?}），保留索引以防孤儿文件 ({})",
                            target.display()
                        ));
                    }
                    ProbeDeleteNeed::Present => {
                        match delete_path_guarded(Some(&db_owned), &target, permanent) {
                            Ok(()) => item_ok = true,
                            Err(e) => {
                                had_fs_err = true;
                                notes.push(format!("文件删除警告 ({}): {e}", target.display()));
                            }
                        }
                    }
                }
            }
            if !had_fs_err {
                let db_p = ar.join("conversation_summaries.db");
                match check_target_presence(&db_p) {
                    ProbeDeleteNeed::Missing => {}
                    ProbeDeleteNeed::Error(st) => {
                        had_fs_err = true;
                        notes.push(format!(
                            "无法访问 conversation_summaries.db（{st:?}），索引行未删除"
                        ));
                    }
                    ProbeDeleteNeed::Present => match Connection::open(&db_p) {
                        Ok(conn) => {
                            let _ = conn.busy_timeout(Duration::from_millis(3000));
                            match conn.execute(
                                "DELETE FROM conversation_summaries WHERE conversation_id = ?1 OR parent_conversation_id = ?1",
                                params![&c.id],
                            ) {
                                Ok(n) if n > 0 => item_ok = true,
                                Ok(_) => {}
                                Err(e) => {
                                    had_fs_err = true;
                                    notes.push(format!(
                                        "conversation_summaries.db 索引删除失败: {e}"
                                    ));
                                }
                            }
                        }
                        Err(_) => {
                            had_fs_err = true;
                            notes.push(
                                "conversation_summaries.db 被占用，索引行未删除".to_string(),
                            );
                        }
                    },
                }
            }
            if item_ok && !had_fs_err {
                deleted_count += 1;
            }
        }

        // 2. Handle Codex (`codex`) conversations in strict 3-phase ordering (NEW-P0-01 & P1-03):
        //    Phase 2a: Query rollout paths (distinguishing QueryReturnedNoRows from errors) & delete rollout files FIRST.
        //    Phase 2b: Delete ONLY proven-exclusive `codex_chat_dir` directories whose member rollouts ALL succeeded.
        //    Phase 2c: Mutate `state_5.sqlite` rows & `.codex-global-state.json` ONLY for sessions with 0 prior errors!
        let codex_convs: Vec<&ValidatedConv> =
            validated.iter().filter(|v| v.source == "codex").collect();
        if !codex_convs.is_empty()
            && let Some(cr) = &codex_root
        {
            let db_p = cr.join("state_5.sqlite");
            let gs_p = cr.join(".codex-global-state.json");

            struct CodexPending<'a> {
                conv: &'a ValidatedConv,
                had_err: bool,
                file_cleaned: bool,
                index_cleaned: bool,
                exclusive_dir_key: Option<(String, PathBuf)>,
            }
            let mut pending: Vec<CodexPending<'_>> = codex_convs
                .iter()
                .map(|conv| {
                    let exclusive_dir_key = conv.verified_workspace_path.as_ref().and_then(|wp| {
                        if classify_ephemeral_path(wp) != Some("codex_chat_dir") {
                            return None;
                        }
                        let key = norm_win_path_key(Path::new(wp));
                        if is_codex_chat_dir_exclusive(
                            &key,
                            &valid_selected_keys,
                            &all_snapshot_refs_by_wp,
                            codex_db_refs_by_wp.as_ref(),
                        ) {
                            Some((key, PathBuf::from(wp)))
                        } else {
                            None
                        }
                    });
                    CodexPending {
                        conv,
                        had_err: false,
                        file_cleaned: false,
                        index_cleaned: false,
                        exclusive_dir_key,
                    }
                })
                .collect();

            // Phase 2a: Query rollout_path from state_5.sqlite (fail-closed on SQLite/probe error!) & delete rollout files FIRST.
            let db_presence = check_target_presence(&db_p);
            match db_presence {
                ProbeDeleteNeed::Error(st) => {
                    for p in &mut pending {
                        p.had_err = true;
                    }
                    notes.push(format!("无法访问 state_5.sqlite（{st:?}），已中止 Codex 会话清理"));
                }
                ProbeDeleteNeed::Missing => {}
                ProbeDeleteNeed::Present => match Connection::open(&db_p) {
                    Ok(conn) => {
                        let _ = conn.busy_timeout(Duration::from_millis(3000));
                        for p in &mut pending {
                            match conn
                                .query_row(
                                    "SELECT rollout_path FROM threads WHERE id = ?1",
                                    params![&p.conv.id],
                                    |r| r.get::<_, Option<String>>(0),
                                )
                                .optional()
                            {
                                Ok(Some(Some(rp))) if !rp.trim().is_empty() => {
                                    let rp_path = PathBuf::from(rp);
                                    // NEW-P0-01: Validate `rollout_path` is strictly a plain regular `.jsonl`/`.json`
                                    // file inside `<codex_root>/sessions` or `archived_sessions` before deletion!
                                    if let Err(ve) = validate_codex_rollout_file(cr, &rp_path) {
                                        p.had_err = true;
                                        notes.push(ve.to_string());
                                    } else {
                                        match check_target_presence(&rp_path) {
                                            ProbeDeleteNeed::Missing => {}
                                            ProbeDeleteNeed::Error(st) => {
                                                p.had_err = true;
                                                notes.push(format!(
                                                    "rollout 文件状态不可访问（{st:?}），保留索引 ({})",
                                                    rp_path.display()
                                                ));
                                            }
                                            ProbeDeleteNeed::Present => {
                                                match delete_path_guarded(
                                                    Some(&db_owned),
                                                    &rp_path,
                                                    permanent,
                                                ) {
                                                    Ok(()) => p.file_cleaned = true,
                                                    Err(e) => {
                                                        p.had_err = true;
                                                        notes.push(format!("rollout 删除失败: {e}"));
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                                Ok(_) => {}
                                Err(e) => {
                                    p.had_err = true;
                                    notes.push(format!(
                                        "state_5.sqlite 查询 rollout_path 失败，保留索引 ({}): {e}",
                                        p.conv.id
                                    ));
                                }
                            }
                        }
                    }
                    Err(e) => {
                        for p in &mut pending {
                            p.had_err = true;
                        }
                        notes.push(format!("state_5.sqlite 打开失败: {e}"));
                    }
                },
            }

            // Phase 2b: Delete proven-exclusive `codex_chat_dir` BEFORE deleting DB rows (NEW-P0-01 & P1-03)!
            // 1. Propagate any Phase 2a failure across ALL members of the same exclusive directory group (P1-03).
            // 2. Re-query `state_5.sqlite` LIVE INSIDE EACH directory branch immediately before deletion
            //    so subsequent directories never rely on a stale DB snapshot (NEW-P0-01); if the live DB
            //    re-check itself fails (`None`), mark ALL members of that group `had_err = true` so the
            //    full-batch barrier blocks Phase 2c index mutations (P1-03)!
            let mut dir_groups: HashMap<String, (PathBuf, Vec<usize>)> = HashMap::new();
            for (idx, p) in pending.iter().enumerate() {
                if let Some((ref key, ref path)) = p.exclusive_dir_key {
                    dir_groups
                        .entry(key.clone())
                        .or_insert_with(|| (path.clone(), Vec::new()))
                        .1
                        .push(idx);
                }
            }
            for (key, (dir_path, idxs)) in dir_groups {
                if idxs.iter().any(|&i| pending[i].had_err) {
                    // Propagate group failure to ALL members so siblings never drop index rows prematurely (P1-03)!
                    for &i in &idxs {
                        pending[i].had_err = true;
                    }
                    continue;
                }
                // Live DB re-verification PER DIRECTORY right before deleting the directory (NEW-P0-01 & P1-03)!
                let Some(fresh_db_refs_by_wp) = read_codex_db_refs_by_wp(&db_p) else {
                    for &i in &idxs {
                        pending[i].had_err = true;
                    }
                    notes.push(format!(
                        "无法复核 state_5.sqlite 会话目录引用，已中止删除并保留索引 ({})",
                        dir_path.display()
                    ));
                    continue;
                };
                if !is_codex_chat_dir_exclusive(
                    &key,
                    &valid_selected_keys,
                    &all_snapshot_refs_by_wp,
                    Some(&fresh_db_refs_by_wp),
                ) {
                    notes.push(format!(
                        "检测到新增或未选中会话引用该目录，已保留目录 ({})",
                        dir_path.display()
                    ));
                    continue;
                }
                match check_target_presence(&dir_path) {
                    ProbeDeleteNeed::Missing => {}
                    ProbeDeleteNeed::Error(st) => {
                        for &i in &idxs {
                            pending[i].had_err = true;
                        }
                        notes.push(format!(
                            "Codex 会话目录不可访问（{st:?}），保留索引 ({})",
                            dir_path.display()
                        ));
                    }
                    ProbeDeleteNeed::Present => {
                        match delete_path_guarded(Some(&db_owned), &dir_path, permanent) {
                            Ok(()) => {
                                for &i in &idxs {
                                    pending[i].file_cleaned = true;
                                }
                            }
                            Err(e) => {
                                for &i in &idxs {
                                    pending[i].had_err = true;
                                }
                                notes.push(format!("Codex 会话目录删除失败: {e}"));
                            }
                        }
                    }
                }
            }

            // Phase 2c (P1-03): Full-batch zero-error barrier BEFORE mutating `state_5.sqlite` or
            // `.codex-global-state.json`! If ANY file/directory/DB-recheck operation in Phase 2a/2b
            // failed, skip all Codex index mutations for this batch AND do NOT count skipped sessions
            // as deleted!
            let batch_file_ops_clean = pending.iter().all(|p| !p.had_err);
            if batch_file_ops_clean {
                match db_presence {
                    ProbeDeleteNeed::Missing => {
                        for p in &mut pending {
                            if p.file_cleaned {
                                p.index_cleaned = true;
                            }
                        }
                    }
                    ProbeDeleteNeed::Present => match Connection::open(&db_p) {
                        Ok(conn) => {
                            let _ = conn.busy_timeout(Duration::from_millis(3000));
                            for p in &mut pending {
                                match conn
                                    .execute("DELETE FROM threads WHERE id = ?1", params![&p.conv.id])
                                {
                                    Ok(n) if n > 0 => p.index_cleaned = true,
                                    Ok(_) => {
                                        if p.file_cleaned {
                                            p.index_cleaned = true;
                                        }
                                    }
                                    Err(e) => {
                                        p.had_err = true;
                                        notes.push(format!("state_5.sqlite 删除失败: {e}"));
                                    }
                                }
                            }
                        }
                        Err(e) => {
                            for p in &mut pending {
                                p.had_err = true;
                            }
                            notes.push(format!("state_5.sqlite 打开失败: {e}"));
                        }
                    },
                    ProbeDeleteNeed::Error(_) => {}
                }
            }

            // Clean `.codex-global-state.json` atomically ONLY when Phase 2a/2b passed AND DB deletes succeeded.
            let clean_ids: Vec<&str> = if batch_file_ops_clean {
                pending
                    .iter()
                    .filter(|p| !p.had_err)
                    .map(|p| p.conv.id.as_str())
                    .collect()
            } else {
                Vec::new()
            };
            if !clean_ids.is_empty() {
                match check_target_presence(&gs_p) {
                    ProbeDeleteNeed::Missing => {}
                    ProbeDeleteNeed::Error(st) => {
                        for p in &mut pending {
                            if !p.had_err {
                                p.had_err = true;
                            }
                        }
                        notes.push(format!(
                            "无法访问 .codex-global-state.json（{st:?}），全局索引未更新"
                        ));
                    }
                    ProbeDeleteNeed::Present => match std::fs::read(&gs_p) {
                        Ok(bytes) => match serde_json::from_slice::<serde_json::Value>(&bytes) {
                            Ok(mut val) => {
                                let mut changed = false;
                                if let Some(obj) = val.as_object_mut() {
                                    if let Some(assigns) = obj
                                        .get_mut("thread-project-assignments")
                                        .and_then(|v| v.as_object_mut())
                                    {
                                        for id in &clean_ids {
                                            if assigns.remove(*id).is_some() {
                                                changed = true;
                                            }
                                        }
                                    }
                                    if let Some(arr) = obj
                                        .get_mut("projectless-thread-ids")
                                        .and_then(|v| v.as_array_mut())
                                    {
                                        let before = arr.len();
                                        arr.retain(|x| {
                                            x.as_str()
                                                .map(|s| !clean_ids.contains(&s))
                                                .unwrap_or(true)
                                        });
                                        if arr.len() != before {
                                            changed = true;
                                        }
                                    }
                                }
                                if changed {
                                    match serde_json::to_vec_pretty(&val) {
                                        Ok(new_bytes) => {
                                            if let Err(e) = atomic_write_json_file(&gs_p, &new_bytes)
                                            {
                                                for p in &mut pending {
                                                    if !p.had_err {
                                                        p.had_err = true;
                                                    }
                                                }
                                                notes.push(format!(
                                                    ".codex-global-state.json 写入失败: {e}"
                                                ));
                                            } else {
                                                for p in &mut pending {
                                                    if !p.had_err {
                                                        p.index_cleaned = true;
                                                    }
                                                }
                                            }
                                        }
                                        Err(e) => {
                                            notes.push(format!(
                                                ".codex-global-state.json 序列化失败: {e}"
                                            ));
                                        }
                                    }
                                }
                            }
                            Err(e) => {
                                notes.push(format!(".codex-global-state.json 解析失败: {e}"));
                            }
                        },
                        Err(e) => {
                            notes.push(format!(".codex-global-state.json 读取失败: {e}"));
                        }
                    },
                }
            }

            // Count ONLY conversations whose index cleanup ALSO completed cleanly without error (P1-03)!
            for p in &pending {
                if p.index_cleaned && !p.had_err {
                    deleted_count += 1;
                }
            }
        }

        if deleted_count == 0 && !notes.is_empty() {
            return Err(AtlasError::InvalidArgument(format!(
                "未清理任何对话（{}）",
                notes.join("；")
            )));
        }

        let summary = if notes.is_empty() {
            format!("已清理 {deleted_count} 条对话记录及本地产物")
        } else {
            format!("已清理 {deleted_count} 条对话（提示：{}）", notes.join("；"))
        };
        Ok((summary, 0, None, deleted_count))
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

        // 3. Check Git's EXACT candidate file set (tracked + untracked non-ignored files AND committed
        //    HEAD tree) via full unbounded streaming (ZERO 64 KiB truncation!) failing closed on any
        //    Git error so `git add -A` / `git push` can NEVER upload secrets (P1-04)!
        if !allow_sensitive {
            let exposed = scan_git_sensitive_files(&git_exe, &dir, &cancel_c)?;
            if !exposed.is_empty() {
                let preview = if exposed.len() > 8 {
                    format!("{} 等 {} 项", exposed[..8].join(", "), exposed.len())
                } else {
                    exposed.join(", ")
                };
                return Err(AtlasError::InvalidArgument(format!(
                    "安全拦截：检测到未被 .gitignore 忽略或已在仓库中的敏感文件（{preview}），请先移除并加入 .gitignore 后再上传。"
                )));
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
            let add_out = run_user_cmd(
                &git_exe,
                &["add".to_string(), "-A".to_string()],
                Some(&dir),
                Duration::from_secs(30),
                &cancel_c,
            )?;
            if add_out.exit_code != 0 {
                return Err(AtlasError::Git(format!(
                    "git add -A 失败，已中止提交与推送：{}",
                    redact_git_text(&String::from_utf8_lossy(&add_out.stderr))
                )));
            }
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
                    redact_git_text(&String::from_utf8_lossy(&commit_out.stderr))
                )));
            }
        }

        // 5. Check if `origin` remote already exists using the ACTUAL push URL (`--push`, P1-05)!
        let remote_fetch_out = run_user_cmd(
            &git_exe,
            &["remote".to_string(), "get-url".to_string(), "origin".to_string()],
            Some(&dir),
            Duration::from_secs(8),
            &cancel_c,
        )?;

        if remote_fetch_out.exit_code == 0 {
            let remote_push_out = run_user_cmd(
                &git_exe,
                &[
                    "remote".to_string(),
                    "get-url".to_string(),
                    "--push".to_string(),
                    "--all".to_string(),
                    "origin".to_string(),
                ],
                Some(&dir),
                Duration::from_secs(8),
                &cancel_c,
            )?;
            if remote_push_out.exit_code != 0 || remote_push_out.stdout_truncated {
                return Err(AtlasError::Git(
                    "安全拦截：无法完整读取远端 origin 的全部 push URL，已中止推送。".to_string(),
                ));
            }
            let raw_push_url = collect_single_verified_push_url(&remote_push_out.stdout)?;
            let safe_origin_url = sanitize_git_remote_url(&raw_push_url);
            let parsed_push = parse_github_owner_repo(&safe_origin_url);

            // Guard against silent mismatch: verify custom target name against ACTUAL push URL slug (P1-05).
            if let Some(req_name) = custom_name.as_deref().map(str::trim).filter(|s| !s.is_empty())
            {
                let expected_slug = sanitize_gh_repo_name(req_name).to_ascii_lowercase();
                let existing_slug = parsed_push
                    .as_ref()
                    .map(|(_, _, repo)| repo.to_ascii_lowercase())
                    .unwrap_or_else(|| extract_remote_repo_slug(&safe_origin_url));
                if existing_slug.is_empty() || existing_slug != expected_slug {
                    return Err(AtlasError::InvalidArgument(format!(
                        "安全拦截：当前仓库已配置远端 origin 推送地址（{safe_origin_url}），与本次确认的新建目标名称「{req_name}」不一致，已拒绝静默推送。"
                    )));
                }
            }

            // When user did NOT explicitly approve a public push, explicitly query the EXACT parsed
            // `<owner>/<repo>` (or `<host>/<owner>/<repo>`) via `gh repo view <target>` and verify
            // returned `nameWithOwner`, `url`, AND `visibility` match the actual push target (P1-05)!
            if vis != "public" {
                let Some((ref push_host, ref push_owner, ref push_repo)) = parsed_push else {
                    return Err(AtlasError::InvalidArgument(format!(
                        "安全拦截：无法解析远端 origin 推送地址（{safe_origin_url}）的 GitHub 仓库身份，无法确认其为私有仓库，已中止推送。"
                    )));
                };
                let gh_target = if push_host == "github.com" {
                    format!("{push_owner}/{push_repo}")
                } else {
                    format!("{push_host}/{push_owner}/{push_repo}")
                };
                let view_out = run_user_cmd(
                    &gh_exe,
                    &[
                        "repo".to_string(),
                        "view".to_string(),
                        gh_target,
                        "--json".to_string(),
                        "visibility,url,nameWithOwner".to_string(),
                    ],
                    Some(&dir),
                    Duration::from_secs(12),
                    &cancel_c,
                )
                .map_err(|e| {
                    AtlasError::Platform(format!(
                        "安全拦截：无法通过 gh 核验现有远端 origin（{safe_origin_url}）的仓库身份与可见性，为防止误推公开仓库已中止：{e}"
                    ))
                })?;
                if view_out.exit_code != 0 || view_out.stdout_truncated {
                    return Err(AtlasError::Platform(format!(
                        "安全拦截：无法确认现有远端 origin（{safe_origin_url}）是否为私有仓库，请显式选择公开推送或先检查远端权限。"
                    )));
                }
                verify_gh_remote_identity_and_visibility(
                    &safe_origin_url,
                    &vis,
                    &view_out.stdout,
                )?;
            }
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
            let combined = redact_git_text(
                format!(
                    "{}\n{}",
                    String::from_utf8_lossy(&push_out.stdout),
                    String::from_utf8_lossy(&push_out.stderr)
                )
                .trim(),
            );
            if push_out.exit_code != 0 {
                return Err(AtlasError::Git(format!("git push 失败：{combined}")));
            }
            let public_https_url = safe_origin_url
                .starts_with("https://")
                .then(|| safe_origin_url.clone());
            return Ok(GhUploadResult {
                ok: true,
                repo_url: public_https_url,
                message: format!("已推送到远端仓库：{safe_origin_url}"),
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
        let combined = redact_git_text(format!("{stdout_s}\n{stderr_s}").trim());
        if create_out.exit_code != 0 {
            return Err(AtlasError::Platform(format!(
                "gh repo create 失败：{combined}"
            )));
        }
        let repo_url = combined
            .split_whitespace()
            .find(|w| w.starts_with("https://github.com/"))
            .map(|s| sanitize_git_remote_url(s.trim_end_matches('.')));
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

fn scan_git_sensitive_files(
    git_exe: &Path,
    dir: &Path,
    cancel: &CancellationToken,
) -> Result<Vec<String>> {
    let mut exposed: Vec<String> = Vec::new();
    let mut seen_exposed: HashSet<String> = HashSet::new();

    // 1. All non-ignored tracked & untracked working tree files via unbounded streaming `git ls-files -z` (P1-04).
    run_user_cmd_streaming_nul_entries(
        git_exe,
        &[
            "ls-files".to_string(),
            "-c".to_string(),
            "-o".to_string(),
            "--exclude-standard".to_string(),
            "-z".to_string(),
        ],
        Some(dir),
        Duration::from_secs(30),
        cancel,
        |raw_entry| {
            let rel = String::from_utf8_lossy(raw_entry).replace('\\', "/");
            let fname_lower = rel.rsplit('/').next().unwrap_or(&rel).to_ascii_lowercase();
            if is_sensitive_filename(&fname_lower) && seen_exposed.insert(rel.clone()) {
                exposed.push(rel);
            }
        },
    )
    .map_err(|e| {
        AtlasError::Git(format!(
            "无法完整枚举 Git 待提交文件清单以校验敏感文件，已按安全原则中止上传：{e}"
        ))
    })?;

    // 2. Check committed tree files in HEAD via unbounded streaming `git ls-tree -z HEAD` (P1-04).
    //    Skip ONLY when `HEAD` is explicitly proven to be a valid unborn branch (zero commits)!
    let head_check = run_user_cmd(
        git_exe,
        &[
            "rev-parse".to_string(),
            "--verify".to_string(),
            "--quiet".to_string(),
            "HEAD".to_string(),
        ],
        Some(dir),
        Duration::from_secs(8),
        cancel,
    )
    .map_err(|e| {
        AtlasError::Git(format!(
            "无法核验 Git HEAD 提交状态，已按安全原则中止上传：{e}"
        ))
    })?;

    if head_check.exit_code == 0 {
        run_user_cmd_streaming_nul_entries(
            git_exe,
            &[
                "ls-tree".to_string(),
                "-r".to_string(),
                "--name-only".to_string(),
                "-z".to_string(),
                "HEAD".to_string(),
            ],
            Some(dir),
            Duration::from_secs(30),
            cancel,
            |raw_entry| {
                let rel = String::from_utf8_lossy(raw_entry).replace('\\', "/");
                let fname_lower = rel.rsplit('/').next().unwrap_or(&rel).to_ascii_lowercase();
                if is_sensitive_filename(&fname_lower) && seen_exposed.insert(rel.clone()) {
                    exposed.push(rel);
                }
            },
        )
        .map_err(|e| {
            AtlasError::Git(format!(
                "git ls-tree HEAD 敏感文件扫描失败，已按安全原则中止上传：{e}"
            ))
        })?;
    } else {
        // Confirm HEAD is genuinely a healthy unborn branch (NOT corrupt HEAD / broken ref / broken repo! — P1-04).
        // Require ALL THREE:
        // 1. `git symbolic-ref --quiet HEAD` succeeds and resolves to a `refs/heads/...` branch ref;
        // 2. `git rev-parse --is-inside-work-tree` returns `true`;
        // 3. `git show-ref --exists <symref>` returns explicit exit code `2` (reference definitively absent;
        //    exit 0 means ref exists yet `rev-parse HEAD` failed -> corrupt ref; any other exit = Git error!).
        let sym_ref = run_user_cmd(
            git_exe,
            &[
                "symbolic-ref".to_string(),
                "--quiet".to_string(),
                "HEAD".to_string(),
            ],
            Some(dir),
            Duration::from_secs(8),
            cancel,
        )?;
        let sym_ref_name = String::from_utf8_lossy(&sym_ref.stdout).trim().to_string();
        let inside_wt = run_user_cmd(
            git_exe,
            &[
                "rev-parse".to_string(),
                "--is-inside-work-tree".to_string(),
            ],
            Some(dir),
            Duration::from_secs(8),
            cancel,
        )?;
        let ref_absent_confirmed = if sym_ref.exit_code == 0
            && sym_ref_name.starts_with("refs/heads/")
            && inside_wt.exit_code == 0
            && String::from_utf8_lossy(&inside_wt.stdout).trim() == "true"
        {
            let show_ref = run_user_cmd(
                git_exe,
                &[
                    "show-ref".to_string(),
                    "--exists".to_string(),
                    sym_ref_name.clone(),
                ],
                Some(dir),
                Duration::from_secs(8),
                cancel,
            )?;
            show_ref.exit_code == 2
        } else {
            false
        };
        if !ref_absent_confirmed {
            return Err(AtlasError::Git(
                "安全拦截：无法确认 Git HEAD 是否为真实未出生分支（引用可能损坏或存在异常），已中止上传以防漏检历史敏感文件。"
                    .to_string(),
            ));
        }
    }

    Ok(exposed)
}

/// Parse `git remote get-url --push --all origin` output strictly fail-closed (P1-05):
/// counts ALL raw lines first and requires EXACTLY ONE non-empty push URL record
/// (no filtering before counting, no deduplication; rejects empty, blank-mixed, duplicate,
/// and multi-pushurl configurations!).
fn collect_single_verified_push_url(raw_stdout: &[u8]) -> Result<String> {
    let text = String::from_utf8_lossy(raw_stdout);
    let raw_lines: Vec<&str> = text.lines().collect();
    match raw_lines.as_slice() {
        [] => Err(AtlasError::Git(
            "安全拦截：远端 origin 的 push URL 为空，已中止推送。".to_string(),
        )),
        [only] => {
            let trimmed = only.trim();
            if trimmed.is_empty() {
                Err(AtlasError::Git(
                    "安全拦截：远端 origin 的 push URL 为空，已中止推送。".to_string(),
                ))
            } else {
                Ok(trimmed.to_string())
            }
        }
        many => Err(AtlasError::InvalidArgument(format!(
            "安全拦截：远端 origin 返回了 {} 条原始推送地址记录（multi-pushurl），仅允许恰好 1 条非空记录，请先清理多余配置后再推送。",
            many.len()
        ))),
    }
}

/// Fail-closed gate ensuring `delete_project_workspace` NEVER deletes a parent `project_dir`
/// while cancelled, while any nested attached clone is unauthorized (`delete_attached_clones=false`),
/// or while any nested attached clone failed Git cleanliness/deletion checks (P1-02).
fn check_nested_clone_deletion_gate(
    delete_directory: bool,
    delete_attached_clones: bool,
    cancelled: bool,
    nested_clones_present: &[String],
    nested_clone_blockers: &[String],
) -> Result<()> {
    if !delete_directory {
        return Ok(());
    }
    if cancelled {
        return Err(AtlasError::Cancelled);
    }
    if !nested_clone_blockers.is_empty() {
        return Err(AtlasError::InvalidArgument(format!(
            "安全拦截：项目目录内存在未通过干净状态校验或清理失败的附属副本（{}），已中止删除父项目目录以防丢失未提交改动。",
            nested_clone_blockers.join("；")
        )));
    }
    if !nested_clones_present.is_empty() && !delete_attached_clones {
        return Err(AtlasError::InvalidArgument(format!(
            "安全拦截：项目目录内仍包含附属临时副本（{}），但未勾选清理附属副本，已中止删除父项目目录以防静默连带删除未核验工作树。",
            nested_clones_present.join("、")
        )));
    }
    Ok(())
}

/// Parse `(host_lower, owner, repo)` from HTTPS, `ssh://`, or SCP-like (`git@host:owner/repo.git`)
/// Git remote URLs (P1-05). Returns `None` for local paths, malformed URLs, or non-2-segment paths.
fn parse_github_owner_repo(raw_url: &str) -> Option<(String, String, String)> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_whitespace) {
        return None;
    }

    let (host, path_part) = if trimmed.contains("://") {
        let parsed = url::Url::parse(trimmed).ok()?;
        let scheme = parsed.scheme();
        if !matches!(scheme, "https" | "http" | "ssh" | "git") {
            return None;
        }
        let h = parsed.host_str()?.trim().to_ascii_lowercase();
        let p = parsed.path().trim_matches('/').to_string();
        (h, p)
    } else if let Some((left, right)) = trimmed.split_once(':') {
        // SCP-like syntax: `[user@]host:owner/repo[.git]` (reject Windows drive paths like `C:\foo`).
        if left.len() <= 1 || right.starts_with('\\') {
            return None;
        }
        let h = left
            .rsplit('@')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let p = right.trim_matches('/').to_string();
        (h, p)
    } else {
        return None;
    };

    if host.is_empty() || !host.contains('.') || path_part.contains("..") {
        return None;
    }
    let segs: Vec<&str> = path_part.split('/').filter(|s| !s.is_empty()).collect();
    if segs.len() != 2 {
        return None;
    }
    let owner = segs[0].trim();
    let repo_raw = segs[1].trim();
    let repo = repo_raw
        .strip_suffix(".git")
        .or_else(|| repo_raw.strip_suffix(".GIT"))
        .unwrap_or(repo_raw);
    if owner.is_empty() || repo.is_empty() {
        return None;
    }
    Some((host, owner.to_string(), repo.to_string()))
}

/// Fail-closed verification that `gh repo view` JSON matches BOTH the exact push target identity
/// (`host` + `owner/repo` via `nameWithOwner` AND `url`) AND the requested non-public visibility (P1-05).
fn verify_gh_remote_identity_and_visibility(
    safe_push_url: &str,
    requested_vis: &str,
    gh_view_json: &[u8],
) -> Result<()> {
    let Some((push_host, push_owner, push_repo)) = parse_github_owner_repo(safe_push_url) else {
        return Err(AtlasError::InvalidArgument(format!(
            "安全拦截：无法解析远端 origin 推送地址（{safe_push_url}）的仓库身份，已中止推送。"
        )));
    };
    let meta: serde_json::Value = serde_json::from_slice(gh_view_json).map_err(|e| {
        AtlasError::Platform(format!(
            "安全拦截：无法解析 gh repo view 返回的仓库元数据（{e}），已中止推送。"
        ))
    })?;

    let expected_nwo = format!("{push_owner}/{push_repo}").to_ascii_lowercase();
    let actual_nwo = meta
        .get("nameWithOwner")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    if actual_nwo.is_empty() || actual_nwo != expected_nwo {
        return Err(AtlasError::InvalidArgument(format!(
            "安全拦截：gh 核验到的仓库（{actual_nwo}）与远端 origin 实际推送目标（{expected_nwo}）不一致，已中止推送。"
        )));
    }

    let actual_url = meta
        .get("url")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("");
    let parsed_actual_url = parse_github_owner_repo(actual_url);
    let url_matches = parsed_actual_url.is_some_and(|(ah, ao, ar)| {
        ah == push_host
            && ao.eq_ignore_ascii_case(&push_owner)
            && ar.eq_ignore_ascii_case(&push_repo)
    });
    if !url_matches {
        return Err(AtlasError::InvalidArgument(format!(
            "安全拦截：gh 返回的仓库 URL（{actual_url}）与远端 origin 推送地址（{safe_push_url}）不匹配，已中止推送。"
        )));
    }

    if requested_vis != "public" {
        let remote_vis = meta
            .get("visibility")
            .and_then(|v| v.as_str())
            .unwrap_or("UNKNOWN")
            .to_ascii_uppercase();
        if remote_vis != "PRIVATE" && remote_vis != "INTERNAL" {
            return Err(AtlasError::InvalidArgument(format!(
                "安全拦截：现有远端 origin（{safe_push_url}）可见性为 {remote_vis}，与本次「私有」推送确认冲突，已中止推送。"
            )));
        }
    }
    Ok(())
}

/// Segment-boundary safe check whether `child` equals or resides inside `parent` (P1-02).
fn is_path_inside_or_equal(child: &Path, parent: &Path) -> bool {
    let check_key_pair = |ck_raw: &str, pk_raw: &str| -> bool {
        let ck = ck_raw.trim_end_matches('\\');
        let pk = pk_raw.trim_end_matches('\\');
        if ck.is_empty() || pk.is_empty() {
            return false;
        }
        ck == pk
            || ck
                .strip_prefix(pk)
                .is_some_and(|rest| rest.starts_with('\\'))
    };
    if check_key_pair(&norm_win_path_key(child), &norm_win_path_key(parent)) {
        return true;
    }
    let cc = canonicalize_security_path(child);
    let pc = canonicalize_security_path(parent);
    check_key_pair(&cc, &pc)
}

fn is_sensitive_filename(name_lower: &str) -> bool {
    name_lower == ".env"
        || (name_lower.starts_with(".env.")
            && !matches!(
                name_lower,
                ".env.example" | ".env.sample" | ".env.template" | ".env.dist"
            ))
        || name_lower.ends_with(".pem")
        || name_lower.ends_with(".key")
        || name_lower.ends_with(".p12")
        || name_lower.ends_with(".pfx")
        || matches!(
            name_lower,
            "id_rsa"
                | "id_ed25519"
                | "id_ecdsa"
                | "id_dsa"
                | ".npmrc"
                | ".pypirc"
                | ".netrc"
                | ".git-credentials"
                | "credentials.json"
                | "secrets.json"
                | "service-account.json"
                | "auth.json"
        )
}

fn sanitize_git_remote_url(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Ok(mut parsed) = url::Url::parse(trimmed) {
        if !parsed.username().is_empty() || parsed.password().is_some() {
            let _ = parsed.set_username("");
            let _ = parsed.set_password(None);
        }
        parsed.set_query(None);
        parsed.set_fragment(None);
        return parsed.to_string();
    }
    trimmed.to_string()
}

fn extract_remote_repo_slug(safe_url: &str) -> String {
    let tail = safe_url
        .trim_end_matches('/')
        .rsplit(['/', ':'])
        .next()
        .unwrap_or("");
    tail.strip_suffix(".git")
        .unwrap_or(tail)
        .to_ascii_lowercase()
}

fn redact_git_text(raw: &str) -> String {
    crate::maintenance::process_guard::redact_cmdline_secrets(raw)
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
    if try_is_path_whitelisted(db_path, target)? {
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
    let mut nested_clone_blockers: Vec<String> = Vec::new();
    let mut nested_clones_present: Vec<String> = Vec::new();

    // Pre-scan ALL nested attached clones unconditionally BEFORE deleting `project_dir` (P1-02):
    // even when `delete_attached_clones == false` or cancellation interrupts the loop, deleting
    // `project_dir` MUST be refused if ANY nested clone exists on disk without passing verification!
    if options.delete_directory && !summary.project.display_path.is_empty() {
        let project_dir_for_probe = project_dir.clone();
        let nested_candidates: Vec<(String, PathBuf)> = summary
            .attached_clones
            .iter()
            .filter_map(|clone| {
                let cpath = PathBuf::from(&clone.display_path);
                if is_path_inside_or_equal(&cpath, &project_dir_for_probe) {
                    Some((clone.name.clone(), cpath))
                } else {
                    None
                }
            })
            .collect();
        if !nested_candidates.is_empty() {
            let checked = tokio::task::spawn_blocking(move || -> (Vec<String>, Vec<String>) {
                let mut present = Vec::new();
                let mut err_blockers = Vec::new();
                for (name, cpath) in nested_candidates {
                    match check_target_presence(&cpath) {
                        ProbeDeleteNeed::Missing => {}
                        ProbeDeleteNeed::Present => present.push(name),
                        ProbeDeleteNeed::Error(st) => {
                            present.push(name.clone());
                            err_blockers.push(format!("{name}（路径不可访问：{st:?}）"));
                        }
                    }
                }
                (present, err_blockers)
            })
            .await
            .map_err(|e| AtlasError::Platform(format!("nested clone probe task panicked: {e}")))?;
            nested_clones_present = checked.0;
            nested_clone_blockers.extend(checked.1);
        }
        // Fail fast BEFORE deleting anything if nested clones exist while `delete_attached_clones == false`!
        if !options.delete_attached_clones {
            check_nested_clone_deletion_gate(
                options.delete_directory,
                options.delete_attached_clones,
                cancel.is_cancelled(),
                &nested_clones_present,
                &nested_clone_blockers,
            )?;
        }
    }

    // 1. Delete attached ephemeral clones first (worktrees / swarm-work clones)
    //    Re-verify Git cleanliness (`--untracked-files=all`) BEFORE deleting each clone so dirty/untracked
    //    clones are NEVER wiped, and NEVER delete `project_dir` if a nested clone failed checks or was
    //    skipped due to cancellation (P1-02)!
    let mut clone_loop_cancelled = false;
    if options.delete_attached_clones {
        let git_exe = which_in_path("git.exe");
        for clone in &summary.attached_clones {
            if cancel.is_cancelled() {
                clone_loop_cancelled = true;
                break;
            }
            let cpath = PathBuf::from(&clone.display_path);
            let nested_in_project = !summary.project.display_path.is_empty()
                && is_path_inside_or_equal(&cpath, &project_dir);
            if classify_ephemeral_path(&clone.display_path).is_none() {
                warnings.push(format!("跳过非临时副本路径：{}", clone.display_path));
                if nested_in_project {
                    nested_clone_blockers.push(format!("{}（非临时副本路径）", clone.name));
                }
                continue;
            }
            let cpath_task = cpath.clone();
            let db_clone = db_path.to_path_buf();
            let git_exe_c = git_exe.clone();
            let cancel_c = cancel.clone();
            let res = tokio::task::spawn_blocking(move || -> Result<()> {
                match check_target_presence(&cpath_task) {
                    ProbeDeleteNeed::Missing => return Ok(()),
                    ProbeDeleteNeed::Error(st) => {
                        return Err(AtlasError::Platform(format!(
                            "附属副本路径不可访问（{st:?}），已拒绝删除"
                        )));
                    }
                    ProbeDeleteNeed::Present => {}
                }
                let Some(ref gexe) = git_exe_c else {
                    return Err(AtlasError::Git(
                        "未检测到 git.exe，无法核验附属副本是否存在未提交修改，已拒绝删除".to_string(),
                    ));
                };
                let st = run_user_cmd(
                    gexe,
                    &[
                        "-c".to_string(),
                        "core.fsmonitor=false".to_string(),
                        "-C".to_string(),
                        cpath_task.to_string_lossy().into_owned(),
                        "status".to_string(),
                        "--porcelain".to_string(),
                        "--untracked-files=all".to_string(),
                    ],
                    None,
                    Duration::from_secs(10),
                    &cancel_c,
                )?;
                if st.exit_code != 0 || st.stdout_truncated {
                    return Err(AtlasError::Git(format!(
                        "无法完整核验附属副本 Git 状态（exit={}, truncated={}），已拒绝删除",
                        st.exit_code, st.stdout_truncated
                    )));
                }
                if !String::from_utf8_lossy(&st.stdout).trim().is_empty() {
                    return Err(AtlasError::InvalidArgument(
                        "附属副本存在未提交修改或未跟踪文件，已拒绝删除".to_string(),
                    ));
                }
                delete_path_guarded(Some(&db_clone), &cpath_task, permanent)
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
                    if nested_in_project {
                        nested_clone_blockers.push(format!("{}（{e}）", clone.name));
                    }
                }
            }
        }
    }

    // P1-02: Refuse deleting the parent `project_dir` if ANY nested clone failed checks, lacked
    // authorization (`delete_attached_clones=false`), or was skipped due to cancellation!
    check_nested_clone_deletion_gate(
        options.delete_directory,
        options.delete_attached_clones,
        clone_loop_cancelled || cancel.is_cancelled(),
        &nested_clones_present,
        &nested_clone_blockers,
    )?;

    // 2. Delete the local project directory (default -> Windows Recycle Bin; or permanent if configured)
    let mut deleted_dir = false;
    if options.delete_directory && !summary.project.display_path.is_empty() {
        if cancel.is_cancelled() {
            return Err(AtlasError::Cancelled);
        }
        let dir_c = project_dir.clone();
        let db_clone = db_path.to_path_buf();
        let cancel_c = cancel.clone();
        let fs_res = tokio::task::spawn_blocking(move || -> Result<bool> {
            if cancel_c.is_cancelled() {
                return Err(AtlasError::Cancelled);
            }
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
            match exec_delete_conversations_counted(
                db_path,
                Some(project_id),
                &refs,
                permanent,
                cancel,
            )
            .await
            {
                Ok((_, _, _, actual_deleted)) => deleted_conversations = actual_deleted,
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

    // 5. Remove project (+ deleted clone rows) from Atlas SQLite atomically via DbWriter.
    // Only remove the main project row when the user explicitly opted to delete the main directory!
    if options.delete_directory {
        ids_to_remove_from_db.push(project_id.to_string());
    }
    let (removed_rows, db_revision) = if ids_to_remove_from_db.is_empty() {
        (0, 0)
    } else {
        writer.delete_projects(ids_to_remove_from_db).await?
    };
    let removed_from_db = removed_rows > 0;
    invalidate_project_warmup(db_path, project_id);
    for clone in &summary.attached_clones {
        invalidate_clone_warmup(db_path, &clone.display_path);
    }

    let mut parts: Vec<String> = Vec::new();
    if deleted_dir {
        let verb = if permanent { "已永久删除" } else { "已移入回收站并移除" };
        parts.push(format!("{verb}项目「{project_name}」"));
    } else if options.delete_directory && removed_from_db {
        parts.push(format!("已移除项目记录「{project_name}」"));
    }
    if deleted_clones > 0 {
        parts.push(format!("清理 {deleted_clones} 个临时副本"));
    }
    if deleted_conversations > 0 {
        parts.push(format!("直接删除 {deleted_conversations} 条对话记录"));
    }
    if parts.is_empty() {
        parts.push(format!("项目「{project_name}」无可清理项"));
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

    #[test]
    fn new_p0_01_codex_chat_dir_exclusivity_protects_shared_and_active_workspaces() {
        let wp_key = norm_win_path_key(Path::new(r"C:\Users\Alice\Documents\Codex\2026-04-01\chat"));

        // 1. Single selected non-active thread across both snapshot & DB -> exclusive!
        let mut selected = HashSet::new();
        selected.insert(("codex".to_string(), "t1".to_string()));
        let mut snap_refs = HashMap::new();
        snap_refs.insert(
            wp_key.clone(),
            vec![("codex".to_string(), "t1".to_string(), false)],
        );
        let mut db_refs = HashMap::new();
        db_refs.insert(wp_key.clone(), vec!["t1".to_string()]);
        assert!(is_codex_chat_dir_exclusive(
            &wp_key,
            &selected,
            &snap_refs,
            Some(&db_refs)
        ));

        // 2. Shared workspace with an UNSELECTED second thread -> MUST preserve directory!
        let mut snap_shared = HashMap::new();
        snap_shared.insert(
            wp_key.clone(),
            vec![
                ("codex".to_string(), "t1".to_string(), false),
                ("codex".to_string(), "t2".to_string(), false),
            ],
        );
        assert!(!is_codex_chat_dir_exclusive(
            &wp_key,
            &selected,
            &snap_shared,
            Some(&db_refs)
        ));

        // 3. Shared workspace where second thread is ACTIVE -> MUST preserve directory!
        let mut selected_both = selected.clone();
        selected_both.insert(("codex".to_string(), "t2".to_string()));
        let mut snap_active = HashMap::new();
        snap_active.insert(
            wp_key.clone(),
            vec![
                ("codex".to_string(), "t1".to_string(), false),
                ("codex".to_string(), "t2".to_string(), true),
            ],
        );
        assert!(!is_codex_chat_dir_exclusive(
            &wp_key,
            &selected_both,
            &snap_active,
            Some(&db_refs)
        ));

        // 4. DB has an extra thread referencing the same cwd -> MUST preserve directory!
        let mut db_extra = HashMap::new();
        db_extra.insert(wp_key.clone(), vec!["t1".to_string(), "t_db_only".to_string()]);
        assert!(!is_codex_chat_dir_exclusive(
            &wp_key,
            &selected,
            &snap_refs,
            Some(&db_extra)
        ));

        // 5. DB unreadable (`None`) -> fail closed, MUST preserve directory!
        assert!(!is_codex_chat_dir_exclusive(
            &wp_key,
            &selected,
            &snap_refs,
            None
        ));
    }

    #[test]
    fn p1_02_nested_clone_path_containment_handles_boundaries_correctly() {
        assert!(is_path_inside_or_equal(
            Path::new(r"C:\Dev\Repo\.worktrees\feat-a"),
            Path::new(r"C:\Dev\Repo")
        ));
        assert!(is_path_inside_or_equal(
            Path::new(r"C:\Dev\Repo"),
            Path::new(r"C:\Dev\Repo\")
        ));
        // Sibling prefix trap must NOT match!
        assert!(!is_path_inside_or_equal(
            Path::new(r"C:\Dev\Repo-copy\.worktrees\feat-a"),
            Path::new(r"C:\Dev\Repo")
        ));
    }

    #[test]
    fn p1_05_github_remote_identity_and_visibility_verification() {
        // URL parser covers HTTPS, SCP SSH, ssh://, GHE, and rejects local paths.
        assert_eq!(
            parse_github_owner_repo("https://github.com/Acme/SecretRepo.git"),
            Some(("github.com".into(), "Acme".into(), "SecretRepo".into()))
        );
        assert_eq!(
            parse_github_owner_repo("git@github.com:Acme/SecretRepo.git"),
            Some(("github.com".into(), "Acme".into(), "SecretRepo".into()))
        );
        assert_eq!(
            parse_github_owner_repo("ssh://git@ghe.corp.internal:22/Team/App"),
            Some(("ghe.corp.internal".into(), "Team".into(), "App".into()))
        );
        assert_eq!(parse_github_owner_repo(r"C:\local\bare.git"), None);

        let matching_private = br#"{"visibility":"PRIVATE","url":"https://github.com/Acme/SecretRepo","nameWithOwner":"Acme/SecretRepo"}"#;
        assert!(
            verify_gh_remote_identity_and_visibility(
                "git@github.com:acme/secretrepo.git",
                "private",
                matching_private
            )
            .is_ok()
        );

        // Wrong repository identity (e.g. gh queried upstream fork instead of origin) -> REJECT!
        let wrong_repo = br#"{"visibility":"PRIVATE","url":"https://github.com/Other/Fork","nameWithOwner":"Other/Fork"}"#;
        assert!(
            verify_gh_remote_identity_and_visibility(
                "https://github.com/Acme/SecretRepo.git",
                "private",
                wrong_repo
            )
            .is_err()
        );

        // Matching nameWithOwner but mismatched host URL -> REJECT!
        let wrong_host = br#"{"visibility":"PRIVATE","url":"https://evil.example.com/Acme/SecretRepo","nameWithOwner":"Acme/SecretRepo"}"#;
        assert!(
            verify_gh_remote_identity_and_visibility(
                "https://github.com/Acme/SecretRepo.git",
                "private",
                wrong_host
            )
            .is_err()
        );

        // Public repository when private requested -> REJECT!
        let public_repo = br#"{"visibility":"PUBLIC","url":"https://github.com/Acme/SecretRepo","nameWithOwner":"Acme/SecretRepo"}"#;
        assert!(
            verify_gh_remote_identity_and_visibility(
                "https://github.com/Acme/SecretRepo.git",
                "private",
                public_repo
            )
            .is_err()
        );
    }

    #[test]
    fn p1_04_streaming_git_sensitive_scan_handles_output_over_64kib_without_truncation() {
        let Some(git_exe) = which_in_path("git.exe") else {
            return;
        };
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "repoastra-p1-04-git-stream-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let cancel = CancellationToken::new();
        let init = run_user_cmd(
            &git_exe,
            &["init".to_string()],
            Some(&dir),
            Duration::from_secs(10),
            &cancel,
        )
        .expect("git init");
        assert_eq!(init.exit_code, 0);

        // Create >1,800 nested files with long filenames (>90 KiB total stdout, strictly exceeding 64 KiB!)
        // plus a `.env` placed lexicographically at the very end (`zzz_tail/.env`)!
        let sub = dir.join("aaa_padding_directory_to_exceed_64kib_stdout_buffer");
        std::fs::create_dir_all(&sub).unwrap();
        for i in 0..1500 {
            let p = sub.join(format!("filler_file_with_long_name_segment_{i:04}.txt"));
            std::fs::write(&p, b"x").unwrap();
        }
        let tail = dir.join("zzz_tail");
        std::fs::create_dir_all(&tail).unwrap();
        std::fs::write(tail.join(".env"), b"SECRET=1").unwrap();

        let exposed =
            scan_git_sensitive_files(&git_exe, &dir, &cancel).expect("streaming scan succeeds");
        assert!(
            exposed.iter().any(|p| p.ends_with("zzz_tail/.env")),
            "streaming git scan MUST catch sensitive files beyond 64 KiB stdout (got {exposed:?})"
        );

        // Corrupt the branch ref file so `rev-parse --verify HEAD` fails even though ref exists -> MUST FAIL CLOSED!
        let sym_out = run_user_cmd(
            &git_exe,
            &["symbolic-ref".to_string(), "--quiet".to_string(), "HEAD".to_string()],
            Some(&dir),
            Duration::from_secs(8),
            &cancel,
        )
        .unwrap();
        let sym_ref = String::from_utf8_lossy(&sym_out.stdout).trim().to_string();
        let corrupt_ref_file = dir.join(".git").join(sym_ref.replace('/', "\\"));
        if let Some(p) = corrupt_ref_file.parent() {
            std::fs::create_dir_all(p).unwrap();
        }
        std::fs::write(&corrupt_ref_file, b"deadbeefdeadbeefdeadbeefdeadbeefdeadbeef\n").unwrap();
        assert!(
            scan_git_sensitive_files(&git_exe, &dir, &cancel).is_err(),
            "corrupt/dangling HEAD branch ref MUST fail closed instead of skipping git ls-tree HEAD"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn new_p0_01_rollout_path_validator_blocks_shared_dirs_and_non_session_files() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "repoastra-rollout-val-{}-{nanos}",
            std::process::id()
        ));
        let sessions = root.join("sessions").join("2026").join("04");
        let shared_dir = root.join("Documents").join("Codex").join("2026-04-01").join("chat");
        std::fs::create_dir_all(&sessions).unwrap();
        std::fs::create_dir_all(&shared_dir).unwrap();

        let valid_file = sessions.join("rollout-123.jsonl");
        std::fs::write(&valid_file, b"{}\n").unwrap();
        let dir_inside_sessions = sessions.join("fake-dir.jsonl");
        std::fs::create_dir_all(&dir_inside_sessions).unwrap();

        // 1. Plain regular `.jsonl` inside `<codex_root>/sessions` -> OK
        assert!(validate_codex_rollout_file(&root, &valid_file).is_ok());
        // 2. Shared chat directory outside sessions -> REJECTED!
        assert!(validate_codex_rollout_file(&root, &shared_dir).is_err());
        // 3. Directory masquerading as `.jsonl` inside sessions -> REJECTED!
        assert!(validate_codex_rollout_file(&root, &dir_inside_sessions).is_err());
        // 4. Parent-dir traversal escaping sessions -> REJECTED!
        assert!(
            validate_codex_rollout_file(&root, &sessions.join("..").join("..").join("state_5.sqlite"))
                .is_err()
        );
        // 5. Intermediate NTFS directory junction escaping sessions -> REJECTED (NEW-P0-01)!
        #[cfg(windows)]
        {
            let outside_file = shared_dir.join("escaped.jsonl");
            std::fs::write(&outside_file, b"{}\n").unwrap();
            let junc_dir = sessions.join("junc_escape");
            let mkj = std::process::Command::new("cmd.exe")
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    &junc_dir.to_string_lossy(),
                    &shared_dir.to_string_lossy(),
                ])
                .output();
            if let Ok(out) = mkj
                && out.status.success()
            {
                assert!(
                    validate_codex_rollout_file(&root, &junc_dir.join("escaped.jsonl")).is_err(),
                    "intermediate directory junction inside sessions MUST be rejected!"
                );
                let _ = std::fs::remove_dir(&junc_dir);
            }
        }

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn p1_02_nested_clone_gate_blocks_unauthorized_or_cancelled_parent_delete() {
        let nested = vec!["feat-a".to_string()];
        // 1. delete_attached_clones=false with nested clone present -> BLOCK!
        assert!(check_nested_clone_deletion_gate(true, false, false, &nested, &[]).is_err());
        // 2. Cancelled mid-loop with nested clone present -> BLOCK!
        assert!(check_nested_clone_deletion_gate(true, true, true, &nested, &[]).is_err());
        // 2b. Cancelled even with EMPTY nested clone list (e.g. external-only clones) -> BLOCK!
        assert!(check_nested_clone_deletion_gate(true, true, true, &[], &[]).is_err());
        // 3. Blocker present -> BLOCK!
        assert!(
            check_nested_clone_deletion_gate(true, true, false, &nested, &["dirty".to_string()])
                .is_err()
        );
        // 4. Authorized, not cancelled, 0 blockers -> ALLOW!
        assert!(check_nested_clone_deletion_gate(true, true, false, &nested, &[]).is_ok());
    }

    #[test]
    fn p1_05_multi_pushurl_remote_fails_closed() {
        assert_eq!(
            collect_single_verified_push_url(b"https://github.com/Acme/App.git\n").unwrap(),
            "https://github.com/Acme/App.git"
        );
        assert_eq!(
            collect_single_verified_push_url(b"https://github.com/Acme/App.git\r\n").unwrap(),
            "https://github.com/Acme/App.git"
        );
        // Valid URL mixed with a blank/whitespace extra record MUST fail closed!
        assert!(collect_single_verified_push_url(b"https://github.com/Acme/App.git\n   \n").is_err());
        assert!(collect_single_verified_push_url(b"https://github.com/Acme/App.git\n\n").is_err());
        assert!(collect_single_verified_push_url(b"\nhttps://github.com/Acme/App.git\n").is_err());
        // Duplicate identical pushurl lines MUST ALSO fail closed under strict single-pushurl rule!
        assert!(
            collect_single_verified_push_url(
                b"https://github.com/Acme/App.git\nhttps://github.com/Acme/App.git\n"
            )
            .is_err()
        );
        // Multiple distinct pushurls MUST fail closed!
        assert!(
            collect_single_verified_push_url(
                b"https://github.com/Acme/PrivateApp.git\nhttps://github.com/PublicOrg/Mirror.git\n"
            )
            .is_err()
        );
        // Empty output MUST fail closed!
        assert!(collect_single_verified_push_url(b"   \n").is_err());
        assert!(collect_single_verified_push_url(b"").is_err());
    }
}
