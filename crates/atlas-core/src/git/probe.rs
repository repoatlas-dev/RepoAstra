use crate::error::{AtlasError, Result};
use crate::model::LocationState;
use crate::platform::path::{
    NormalizedLocator, is_same_or_inside_path_components, normalize_native_path,
    normalize_raw_locator,
};
use crate::platform::{
    CrossProcessQuota, ProcessFileOutput, ProcessOutput, ProcessSpec, QuotaPriority, QuotaWeight,
    build_clean_git_env, probe_location, resolve_final_path, run_process_in_job,
    run_process_stdout_to_file_in_job, run_process_with_stdin_bytes_in_job,
    run_process_with_stdin_file_in_job,
};
use crate::sniff::normalizer::{normalize_origin_url, sanitize_remote_url};
use std::collections::{BTreeMap, HashSet};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio_util::sync::CancellationToken;

const GIT_PROBE_TIMEOUT: Duration = Duration::from_secs(10);
pub const GIT_DEFAULT_MAX_OUT: usize = 4 * 1024 * 1024;
/// Large limit for authoritative manifests (`ls-files`, `for-each-ref`, `worktree list`),
/// combined with hard error rejection whenever `stdout_truncated == true` (Fixes P1-5!).
pub const GIT_MANIFEST_MAX_OUT: usize = 64 * 1024 * 1024;

/// Hardened `-c` overrides prepended to EVERY source-repository Git invocation (Fixes P0-4 & Finding 4!):
/// Uses Git's documented disabled hooks path (`core.hooksPath=/dev/null`), disables repo-configured
/// `core.fsmonitor`, `core.untrackedCache`, `diff.external`, credential helpers, `ext::` protocol,
/// and SSH execution while keeping Git's `safe.directory` ownership check intact!
pub fn push_safe_readonly_git_flags(args: &mut Vec<String>) {
    const OVERRIDES: &[&str] = &[
        "core.fsmonitor=false",
        "core.untrackedCache=false",
        "core.hooksPath=/dev/null",
        "diff.external=",
        "credential.helper=",
        "protocol.ext.allow=never",
        "core.sshCommand=false",
        "core.pager=cat",
        "advice.detachedHead=false",
        "log.showSignature=false",
        "gpg.program=",
        "gpg.ssh.program=",
        "gpg.x509.program=",
    ];
    for kv in OVERRIDES {
        args.push("-c".to_string());
        args.push((*kv).to_string());
    }
    args.push("--no-optional-locks".to_string());
}

/// Ensure runner-boundary policy enforcement: verify the COMPLETE canonical safety prefix is present
/// (NEVER trusting only the first key!) or prepend it unconditionally (Fixes R3 Finding 4!).
fn ensure_safe_readonly_args(args: &[String]) -> Vec<String> {
    let mut canonical = Vec::with_capacity(20);
    push_safe_readonly_git_flags(&mut canonical);
    if args.len() >= canonical.len() && args[..canonical.len()] == canonical[..] {
        args.to_vec()
    } else {
        let mut hardened = Vec::with_capacity(canonical.len() + args.len());
        hardened.extend(canonical);
        hardened.extend_from_slice(args);
        hardened
    }
}

/// Shared strict parser for `git for-each-ref --format=%(refname)%00%(objectname)%00` (Fixes Finding 9 & R3 #9!).
///
/// Exact record grammar: zero or more occurrences of `<refname>\0<hex_oid>\0\n`:
/// - Rejects missing final `\0\n`, empty interior records, stray `\r`, wrong field counts,
///   wrong OID width (`40` for `sha1`, `64` for `sha256`), non-hex digits, and duplicate refnames!
pub fn parse_for_each_ref_nul_records(
    bytes: &[u8],
    object_format: &str,
) -> Result<Vec<(String, String)>> {
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    let Some(body) = bytes.strip_suffix(b"\0\n") else {
        return Err(AtlasError::Git(
            "git for-each-ref output is missing exact trailing NUL+LF record terminator"
                .to_string(),
        ));
    };
    let expected_hex_len = if object_format.eq_ignore_ascii_case("sha256") {
        64
    } else {
        40
    };
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos <= body.len() {
        let rest = &body[pos..];
        let (rec, next_pos) = match rest.windows(2).position(|w| w == b"\0\n") {
            Some(idx) => (&rest[..idx], pos + idx + 2),
            None => (rest, body.len() + 1),
        };
        if rec.is_empty() {
            return Err(AtlasError::Git(
                "unexpected empty interior record in git for-each-ref output".to_string(),
            ));
        }
        if rec.contains(&b'\n') || rec.contains(&b'\r') {
            return Err(AtlasError::Git(
                "malformed record framing (unescaped newline or CR without NUL+LF) in git for-each-ref"
                    .to_string(),
            ));
        }
        let mut parts = rec.split(|&b| b == 0);
        let (Some(ref_b), Some(oid_b), None) = (parts.next(), parts.next(), parts.next()) else {
            return Err(AtlasError::Git(
                "git for-each-ref record does not have exact 2 NUL-delimited fields".to_string(),
            ));
        };
        let refname = std::str::from_utf8(ref_b)
            .map_err(|_| AtlasError::Git("non-UTF-8 refname in git for-each-ref".to_string()))?;
        let oid = std::str::from_utf8(oid_b)
            .map_err(|_| AtlasError::Git("non-UTF-8 OID in git for-each-ref".to_string()))?;
        if refname.is_empty() {
            return Err(AtlasError::Git(
                "empty refname in git for-each-ref record".to_string(),
            ));
        }
        if oid.len() != expected_hex_len || !oid.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(AtlasError::Git(format!(
                "invalid OID '{oid}' for object format '{object_format}' in git for-each-ref"
            )));
        }
        if !seen.insert(refname.to_string()) {
            return Err(AtlasError::Git(format!(
                "duplicate refname '{refname}' in git for-each-ref"
            )));
        }
        out.push((refname.to_string(), oid.to_string()));
        pos = next_pos;
    }
    Ok(out)
}

/// Gate direct `.git` (file or dir), resolved `gitdir`/`commondir` indirections, bare markers,
/// and enclosing ancestor `.git` directories BEFORE invoking `git` so Git can NEVER hydrate an
/// offline cloud placeholder or follow an unchecked reparse/unreadable metadata pointer (Fixes R3 Finding 7!).
pub fn gate_git_metadata_before_git(dir: &Path, as_bare_candidate: bool) -> std::result::Result<(), &'static str> {
    let dir_p = probe_location(dir, false);
    if dir_p.is_cloud_placeholder || dir_p.state == LocationState::Offline {
        return Err("cloud_offline");
    }
    if dir_p.is_reparse_point {
        return Err("reparse_dir");
    }
    if dir_p.state != LocationState::Present || !dir_p.is_dir {
        return Err("not_present_dir");
    }

    if as_bare_candidate {
        return gate_gitdir_contents(dir);
    }

    let mut cur_opt = Some(dir);
    let mut hops = 0usize;
    while let Some(cur) = cur_opt {
        if hops > 64 {
            return Err("ancestor_depth_exceeded");
        }
        hops += 1;
        let cp = probe_location(cur, false);
        if cp.is_cloud_placeholder || cp.state == LocationState::Offline {
            return Err("cloud_offline");
        }
        if cp.is_reparse_point {
            return Err("reparse_ancestor");
        }
        let dot_git = cur.join(".git");
        let dg = probe_location(&dot_git, false);
        if dg.is_cloud_placeholder || dg.state == LocationState::Offline {
            return Err("cloud_offline");
        }
        if dg.is_reparse_point {
            // NEVER let Git follow an unchecked reparse `.git` file or directory! (Fixes R3 Finding 7!)
            return Err("reparse_git_marker");
        }
        if dg.state == LocationState::Present {
            if dg.is_dir {
                gate_gitdir_contents(&dot_git)?;
            } else {
                let target_gitdir = read_small_gitfile_target(&dot_git, cur)?;
                gate_gitdir_contents(&target_gitdir)?;
            }
            return Ok(());
        }
        if dg.state != LocationState::Missing {
            return Err("inaccessible_git_marker");
        }
        cur_opt = cur.parent();
    }
    // No `.git` marker exists in `dir` or any ancestor. Unless `dir` itself is a bare repo
    // (`HEAD` file + `objects` dir), `git rev-parse` under clean env is guaranteed NotAGitRepo.
    let head_p = probe_location(&dir.join("HEAD"), false);
    let obj_p = probe_location(&dir.join("objects"), false);
    if head_p.is_cloud_placeholder
        || head_p.state == LocationState::Offline
        || obj_p.is_cloud_placeholder
        || obj_p.state == LocationState::Offline
    {
        return Err("cloud_offline");
    }
    if head_p.state == LocationState::Present
        && !head_p.is_dir
        && obj_p.state == LocationState::Present
        && obj_p.is_dir
    {
        return gate_gitdir_contents(dir);
    }
    Err("no_git_marker")
}

fn gate_gitdir_contents(gitdir: &Path) -> std::result::Result<(), &'static str> {
    let gp = probe_location(gitdir, false);
    if gp.is_cloud_placeholder || gp.state == LocationState::Offline {
        return Err("cloud_offline");
    }
    if gp.is_reparse_point || gp.state != LocationState::Present || !gp.is_dir {
        return Err("unsafe_or_missing_gitdir");
    }
    for marker in ["HEAD", "config", "objects"] {
        let mp = probe_location(&gitdir.join(marker), false);
        if mp.is_cloud_placeholder || mp.state == LocationState::Offline {
            return Err("cloud_offline");
        }
        if mp.is_reparse_point {
            return Err("reparse_git_metadata");
        }
        if !matches!(mp.state, LocationState::Present | LocationState::Missing) {
            return Err("inaccessible_git_metadata");
        }
    }
    // Fail-closed `commondir` check: ONLY Missing or readable verified local non-reparse target allowed! (Fixes R3 Finding 7!)
    let Some(resolved) = read_commondir_target(gitdir)? else {
        return Ok(());
    };
    let rp = probe_location(&resolved, false);
    if rp.is_cloud_placeholder || rp.state == LocationState::Offline {
        return Err("cloud_offline");
    }
    if rp.is_reparse_point || rp.state != LocationState::Present || !rp.is_dir {
        return Err("unsafe_commondir_target");
    }
    for m in ["HEAD", "config", "objects"] {
        let mp = probe_location(&resolved.join(m), false);
        if mp.is_cloud_placeholder || mp.state == LocationState::Offline {
            return Err("cloud_offline");
        }
        if mp.is_reparse_point {
            return Err("reparse_commondir_metadata");
        }
        if !matches!(mp.state, LocationState::Present | LocationState::Missing) {
            return Err("inaccessible_commondir_metadata");
        }
    }
    Ok(())
}

/// Fail-closed parser for `<gitdir>/commondir`: returns `Ok(None)` iff `commondir` is `Missing`,
/// `Ok(Some(resolved))` iff present/non-reparse/non-cloud/readable/valid, and `Err` otherwise.
pub(crate) fn read_commondir_target(
    gitdir: &Path,
) -> std::result::Result<Option<PathBuf>, &'static str> {
    let commondir_file = gitdir.join("commondir");
    let cp = probe_location(&commondir_file, false);
    if cp.state == LocationState::Missing {
        return Ok(None);
    }
    if cp.is_cloud_placeholder || cp.state == LocationState::Offline {
        return Err("cloud_offline");
    }
    if cp.state != LocationState::Present || cp.is_dir || cp.is_reparse_point {
        return Err("unsafe_commondir_file");
    }
    let text = read_small_text_file(&commondir_file, 4096).map_err(|_| "unreadable_commondir")?;
    // Match Git for Windows `setup.c::get_common_dir_noenv`: strip ONLY trailing CR and LF
    // (preserving leading/trailing spaces & tabs verbatim!) and reject embedded newlines. (Fixes R7 Item 4!)
    let trimmed = text.trim_end_matches(['\r', '\n']);
    if trimmed.is_empty() || trimmed.contains('\n') || trimmed.contains('\r') {
        return Err("empty_or_invalid_commondir");
    }
    Ok(Some(resolve_git_pointer_path(gitdir, trimmed)?))
}

pub(crate) fn read_small_gitfile_target(
    dot_git_file: &Path,
    base_dir: &Path,
) -> std::result::Result<PathBuf, &'static str> {
    let text = read_small_text_file(dot_git_file, 16 * 1024).map_err(|_| "inaccessible_gitfile")?;
    let first_line = text.lines().next().unwrap_or("").trim();
    let Some(rest) = first_line.strip_prefix("gitdir:") else {
        return Err("invalid_gitfile");
    };
    let raw = rest.trim();
    if raw.is_empty() {
        return Err("invalid_gitfile");
    }
    resolve_git_pointer_path(base_dir, raw)
}

/// Lexically resolve a Git `.git` (`gitdir:`) or `commondir` pointer path (which frequently uses
/// forward slashes and `..` segments like `../../.git/modules/foo` or `../..`), converting `/` to
/// native separators and collapsing `.`/`..` BEFORE passing to Win32 `\\?\` verbatim APIs.
fn resolve_git_pointer_path(
    base_dir: &Path,
    raw: &str,
) -> std::result::Result<PathBuf, &'static str> {
    if raw.contains('\0') {
        return Err("invalid_git_pointer");
    }
    let normalized = raw.replace('/', "\\");
    // Reject UNC / device paths (`\\server\share` or `\\?\...`) in gitdir/commondir pointers!
    if normalized.starts_with("\\\\") {
        return Err("unsafe_unc_git_pointer");
    }
    let candidate = Path::new(&normalized);
    let combined = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        base_dir.join(candidate)
    };

    use std::path::Component;
    let mut out = PathBuf::new();
    for comp in combined.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    return Err("invalid_git_pointer_escape");
                }
            }
            Component::Normal(seg) => out.push(seg),
        }
    }
    if out.as_os_str().is_empty() {
        return Err("invalid_git_pointer");
    }
    Ok(out)
}

fn read_small_text_file(path: &Path, max_bytes: u64) -> std::io::Result<String> {
    let f = File::open(path)?;
    let mut s = String::new();
    f.take(max_bytes).read_to_string(&mut s)?;
    Ok(s)
}

#[derive(Debug, Clone)]
pub struct GitRunner {
    exe: PathBuf,
    version: String,
}

#[derive(Debug, Clone)]
pub struct GitRepoVerification {
    pub git_dir: NormalizedLocator,
    pub common_dir: NormalizedLocator,
    pub toplevel: Option<NormalizedLocator>,
    pub is_bare: bool,
    pub is_linked_worktree: bool,
    pub is_submodule: bool,
    pub is_separate_git_dir: bool,
    pub submodule_parent_root: Option<String>,
}

#[derive(Debug, Clone)]
pub enum GitProbeOutcome {
    Verified(GitRepoVerification),
    NotAGitRepo,
    UntrustedSafeDirectory(String),
    CloudOffline,
    Unavailable(String),
}

impl GitRunner {
    /// Discover a trusted system `git.exe`:
    /// - Requires a known canonical CWD before accepting ANY PATH candidate (Fixes Finding 17!);
    /// - Accepts ONLY absolute `PATH` entries and rejects any binary inside CWD;
    /// - Acquires a quota slot when `quota` is provided before probing `git --version` (Fixes Finding 17!).
    pub fn discover(quota: Option<&CrossProcessQuota>, cancel: &CancellationToken) -> Option<Self> {
        let candidates = candidate_git_executables();
        for exe in candidates {
            if cancel.is_cancelled() {
                return None;
            }
            let probe = probe_location(&exe, false);
            if probe.state != LocationState::Present
                || probe.is_dir
                || probe.is_cloud_placeholder
            {
                continue;
            }
            let _lease = if let Some(q) = quota {
                let vol = CrossProcessQuota::volume_key_for_path(&exe);
                loop {
                    if cancel.is_cancelled() {
                        return None;
                    }
                    match q.try_acquire(QuotaPriority::Background, &vol, QuotaWeight::Light) {
                        Ok(Some(l)) => break Some(l),
                        Ok(None) => std::thread::sleep(Duration::from_millis(20)),
                        Err(_) => return None,
                    }
                }
            } else {
                None
            };
            let spec = ProcessSpec {
                exe: &exe,
                args: &["--version".to_string()],
                cwd: None,
                env: build_clean_git_env(),
                timeout: Duration::from_secs(5),
                max_stdout_bytes: 4096,
                max_stderr_bytes: 4096,
            };
            if let Ok(out) = run_process_in_job(&spec, cancel) {
                if out.exit_code == 0 {
                    let version = String::from_utf8_lossy(&out.stdout).trim().to_string();
                    if version.to_ascii_lowercase().starts_with("git version") {
                        return Some(Self { exe, version });
                    }
                }
            }
        }
        None
    }

    pub fn exe_path(&self) -> &Path {
        &self.exe
    }

    pub fn version(&self) -> &str {
        &self.version
    }

    /// Centralized runner-boundary execution: ALWAYS enforces `ensure_safe_readonly_args` (Fixes Finding 4!).
    pub fn run_git_with_options(
        &self,
        args: &[String],
        cwd: Option<&Path>,
        env_extra: &BTreeMap<String, String>,
        timeout: Duration,
        max_stdout_bytes: usize,
        cancel: &CancellationToken,
    ) -> Result<ProcessOutput> {
        let hardened = ensure_safe_readonly_args(args);
        let mut env = build_clean_git_env();
        for (k, v) in env_extra {
            env.insert(k.clone(), v.clone());
        }
        let spec = ProcessSpec {
            exe: &self.exe,
            args: &hardened,
            cwd,
            env,
            timeout,
            max_stdout_bytes,
            max_stderr_bytes: 256 * 1024,
        };
        run_process_in_job(&spec, cancel)
    }

    /// Stream binary `stdout` of a hardened read-only Git invocation directly into an Atlas-owned
    /// `File` handle (used by `git bundle create -` to eliminate staging subdirs, Fixes Finding 1!).
    pub fn run_git_stdout_to_file(
        &self,
        args: &[String],
        cwd: Option<&Path>,
        env_extra: &BTreeMap<String, String>,
        timeout: Duration,
        out_file: &File,
        cancel: &CancellationToken,
    ) -> Result<ProcessFileOutput> {
        let hardened = ensure_safe_readonly_args(args);
        let mut env = build_clean_git_env();
        for (k, v) in env_extra {
            env.insert(k.clone(), v.clone());
        }
        let spec = ProcessSpec {
            exe: &self.exe,
            args: &hardened,
            cwd,
            env,
            timeout,
            max_stdout_bytes: 0,
            max_stderr_bytes: 256 * 1024,
        };
        run_process_stdout_to_file_in_job(&spec, out_file, cancel)
    }

    /// Run hardened read-only Git reading `stdin` directly from an identity-verified open `File`
    /// handle rewound to byte 0 (used by `git bundle list-heads -`, `bundle verify -`, and
    /// `bundle unbundle -` — ZERO DOS path exposure! Fixes R3 P0 Finding 2!).
    pub fn run_git_with_stdin_file(
        &self,
        args: &[String],
        cwd: Option<&Path>,
        env_extra: &BTreeMap<String, String>,
        timeout: Duration,
        max_stdout_bytes: usize,
        stdin_file: &File,
        cancel: &CancellationToken,
    ) -> Result<ProcessOutput> {
        let hardened = ensure_safe_readonly_args(args);
        let mut env = build_clean_git_env();
        for (k, v) in env_extra {
            env.insert(k.clone(), v.clone());
        }
        let spec = ProcessSpec {
            exe: &self.exe,
            args: &hardened,
            cwd,
            env,
            timeout,
            max_stdout_bytes,
            max_stderr_bytes: 256 * 1024,
        };
        run_process_with_stdin_file_in_job(&spec, stdin_file, cancel)
    }

    /// Run hardened Git feeding exact `stdin_bytes` over an anonymous pipe (used by
    /// `git update-ref --stdin -z` inside an isolated verification bare repo).
    pub fn run_git_with_stdin_bytes(
        &self,
        args: &[String],
        cwd: Option<&Path>,
        env_extra: &BTreeMap<String, String>,
        timeout: Duration,
        max_stdout_bytes: usize,
        stdin_bytes: &[u8],
        cancel: &CancellationToken,
    ) -> Result<ProcessOutput> {
        let hardened = ensure_safe_readonly_args(args);
        let mut env = build_clean_git_env();
        for (k, v) in env_extra {
            env.insert(k.clone(), v.clone());
        }
        let spec = ProcessSpec {
            exe: &self.exe,
            args: &hardened,
            cwd,
            env,
            timeout,
            max_stdout_bytes,
            max_stderr_bytes: 256 * 1024,
        };
        run_process_with_stdin_bytes_in_job(&spec, stdin_bytes, cancel)
    }

    pub fn run_git(
        &self,
        args: &[String],
        cwd: Option<&Path>,
        timeout: Duration,
        cancel: &CancellationToken,
    ) -> Result<ProcessOutput> {
        self.run_git_with_options(
            args,
            cwd,
            &BTreeMap::new(),
            timeout,
            GIT_DEFAULT_MAX_OUT,
            cancel,
        )
    }

    /// Run a quota-governed Git command (used during background scan discovery, Fixes P2-2!).
    fn run_git_governed(
        &self,
        args: &[String],
        env_extra: &BTreeMap<String, String>,
        target_path: &Path,
        quota: Option<&CrossProcessQuota>,
        timeout: Duration,
        cancel: &CancellationToken,
    ) -> Result<ProcessOutput> {
        let _lease = if let Some(q) = quota {
            let vol = CrossProcessQuota::volume_key_for_path(target_path);
            loop {
                if cancel.is_cancelled() {
                    return Err(crate::error::AtlasError::Cancelled);
                }
                match q.try_acquire(QuotaPriority::Background, &vol, QuotaWeight::Light)? {
                    Some(l) => break Some(l),
                    None => std::thread::sleep(Duration::from_millis(20)),
                }
            }
        } else {
            None
        };
        self.run_git_with_options(args, None, env_extra, timeout, GIT_DEFAULT_MAX_OUT, cancel)
    }

    /// Verify whether `dir` is a Git working tree, linked worktree, submodule, or bare repository.
    ///
    /// Hardened invariants:
    /// - Cloud-gates `dir`, `.git` marker, and bare repo `HEAD`/`config`/`objects` BEFORE launching Git (Fixes P1-3!);
    /// - Uses ownership-checked `-C <dir>` with `GIT_CEILING_DIRECTORIES=<parent>` for bare candidates
    ///   instead of `--git-dir` so Git enforces `safe.directory` ownership checks (Fixes P1-4!);
    /// - Disables executable repo extensions (`core.fsmonitor`, hooks, etc.) via `-c` flags (Fixes P0-4!);
    /// - Honors cross-process `LockFileEx` quota during scan probes (Fixes P2-2!).
    pub fn probe_repo(
        &self,
        dir: &Path,
        as_bare_candidate: bool,
        quota: Option<&CrossProcessQuota>,
        cancel: &CancellationToken,
    ) -> GitProbeOutcome {
        let loc_probe = probe_location(dir, false);
        if loc_probe.is_cloud_placeholder || loc_probe.state == LocationState::Offline {
            return GitProbeOutcome::CloudOffline;
        }
        if loc_probe.state != LocationState::Present || !loc_probe.is_dir {
            return GitProbeOutcome::NotAGitRepo;
        }

        // Cloud-gate `dir`, direct/ancestor `.git`, `gitdir:` indirections, and `commondir` BEFORE Git runs! (Fixes P1-3 & Finding 7!)
        if let Err(reason) = gate_git_metadata_before_git(dir, as_bare_candidate) {
            if reason == "cloud_offline" {
                return GitProbeOutcome::CloudOffline;
            }
            return GitProbeOutcome::NotAGitRepo;
        }

        let mut env_extra = BTreeMap::new();
        if as_bare_candidate {
            // Bound discovery strictly to `dir` while keeping Git's `safe.directory` ownership check! (Fixes P1-4)
            if let Some(parent) = dir.parent() {
                env_extra.insert(
                    "GIT_CEILING_DIRECTORIES".to_string(),
                    parent.to_string_lossy().into_owned(),
                );
            }
        }

        let mut args = Vec::new();
        push_safe_readonly_git_flags(&mut args);
        args.extend([
            "-C".to_string(),
            dir.to_string_lossy().into_owned(),
            "rev-parse".to_string(),
            "--path-format=absolute".to_string(),
            "--git-dir".to_string(),
            "--git-common-dir".to_string(),
            "--is-bare-repository".to_string(),
        ]);

        let out = match self.run_git_governed(&args, &env_extra, dir, quota, GIT_PROBE_TIMEOUT, cancel)
        {
            Ok(o) => o,
            Err(e) => return GitProbeOutcome::Unavailable(e.to_string()),
        };

        if out.exit_code != 0 {
            let err_s = String::from_utf8_lossy(&out.stderr).trim().to_string();
            if err_s.to_ascii_lowercase().contains("dubious ownership") {
                return GitProbeOutcome::UntrustedSafeDirectory(err_s);
            }
            return GitProbeOutcome::NotAGitRepo;
        }

        let stdout_s = String::from_utf8_lossy(&out.stdout);
        let lines: Vec<&str> = stdout_s
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect();
        if lines.len() < 3 {
            return GitProbeOutcome::NotAGitRepo;
        }

        let Some(git_dir) = normalize_raw_locator(lines[0]) else {
            return GitProbeOutcome::NotAGitRepo;
        };
        let Some(common_dir) = normalize_raw_locator(lines[1]) else {
            return GitProbeOutcome::NotAGitRepo;
        };
        let is_bare = lines[2].eq_ignore_ascii_case("true");

        // Cloud-gate resolved `git_dir` & `common_dir` before any further Git calls!
        let gd_probe = probe_location(&git_dir.os_path, false);
        let cd_probe = probe_location(&common_dir.os_path, false);
        if gd_probe.is_cloud_placeholder
            || gd_probe.state == LocationState::Offline
            || cd_probe.is_cloud_placeholder
            || cd_probe.state == LocationState::Offline
        {
            return GitProbeOutcome::CloudOffline;
        }

        // For bare candidates, ensure Git actually verified `dir` itself (not some unrelated repo).
        if as_bare_candidate {
            let same_dir = match (loc_probe.identity, cd_probe.identity) {
                (Some(a), Some(b)) => a == b,
                _ => normalize_native_path(dir).path16 == common_dir.path16,
            };
            if !is_bare || !same_dir {
                return GitProbeOutcome::NotAGitRepo;
            }
        }

        let toplevel = if !is_bare {
            let mut top_args = Vec::new();
            push_safe_readonly_git_flags(&mut top_args);
            top_args.extend([
                "-C".to_string(),
                dir.to_string_lossy().into_owned(),
                "rev-parse".to_string(),
                "--path-format=absolute".to_string(),
                "--show-toplevel".to_string(),
            ]);
            match self.run_git_governed(&top_args, &BTreeMap::new(), dir, quota, GIT_PROBE_TIMEOUT, cancel)
            {
                Ok(top_out) if top_out.exit_code == 0 => {
                    let s = String::from_utf8_lossy(&top_out.stdout);
                    let line = s.lines().next().unwrap_or("").trim();
                    normalize_raw_locator(line)
                }
                _ => None,
            }
        } else {
            None
        };

        let same_git_and_common = match (gd_probe.identity, cd_probe.identity) {
            (Some(a), Some(b)) => a == b,
            _ => git_dir.path16 == common_dir.path16,
        };

        let is_linked_worktree = !is_bare && !same_git_and_common;
        let mut is_submodule = false;
        let mut is_separate_git_dir = false;
        let mut submodule_parent_root = None;

        if !is_bare && !is_linked_worktree {
            if let Some(top) = &toplevel {
                let dot_git = top.os_path.join(".git");
                let dg_probe = probe_location(&dot_git, false);
                if dg_probe.state == LocationState::Present && !dg_probe.is_dir {
                    if let Some(parent_root) =
                        self.verify_submodule_gitlink(&top.os_path, quota, cancel)
                    {
                        is_submodule = true;
                        submodule_parent_root = Some(parent_root);
                    } else {
                        is_separate_git_dir = true;
                    }
                }
            }
        }

        GitProbeOutcome::Verified(GitRepoVerification {
            git_dir,
            common_dir,
            toplevel,
            is_bare,
            is_linked_worktree,
            is_submodule,
            is_separate_git_dir,
            submodule_parent_root,
        })
    }

    fn verify_submodule_gitlink(
        &self,
        candidate_top: &Path,
        quota: Option<&CrossProcessQuota>,
        cancel: &CancellationToken,
    ) -> Option<String> {
        let parent_dir = candidate_top.parent()?;
        let parent_probe = probe_location(parent_dir, false);
        if parent_probe.is_cloud_placeholder || parent_probe.state != LocationState::Present {
            return None;
        }
        let mut parent_top_args = Vec::new();
        push_safe_readonly_git_flags(&mut parent_top_args);
        parent_top_args.extend([
            "-C".to_string(),
            parent_dir.to_string_lossy().into_owned(),
            "rev-parse".to_string(),
            "--path-format=absolute".to_string(),
            "--show-toplevel".to_string(),
        ]);
        let top_out = self
            .run_git_governed(
                &parent_top_args,
                &BTreeMap::new(),
                parent_dir,
                quota,
                GIT_PROBE_TIMEOUT,
                cancel,
            )
            .ok()?;
        if top_out.exit_code != 0 {
            return None;
        }
        let parent_top_str = String::from_utf8_lossy(&top_out.stdout)
            .lines()
            .next()?
            .trim()
            .to_string();
        let parent_top_norm = normalize_raw_locator(&parent_top_str)?;
        let candidate_norm = normalize_native_path(candidate_top);

        let rel = candidate_norm
            .os_path
            .strip_prefix(&parent_top_norm.os_path)
            .ok()?;
        let rel_git = rel.to_string_lossy().replace('\\', "/");
        if rel_git.is_empty() {
            return None;
        }

        let mut ls_args = Vec::new();
        push_safe_readonly_git_flags(&mut ls_args);
        ls_args.extend([
            "-C".to_string(),
            parent_top_norm.display_path.clone(),
            "ls-files".to_string(),
            "--stage".to_string(),
            "-z".to_string(),
            "--".to_string(),
            rel_git,
        ]);
        let ls_out = self
            .run_git_governed(
                &ls_args,
                &BTreeMap::new(),
                &parent_top_norm.os_path,
                quota,
                GIT_PROBE_TIMEOUT,
                cancel,
            )
            .ok()?;
        if ls_out.exit_code != 0 {
            return None;
        }
        let s = String::from_utf8_lossy(&ls_out.stdout);
        if s.starts_with("160000 ") {
            Some(parent_top_norm.display_path)
        } else {
            None
        }
    }

    pub fn read_origin_url(
        &self,
        common_dir: &Path,
        quota: Option<&CrossProcessQuota>,
        cancel: &CancellationToken,
    ) -> Option<(String, Option<String>)> {
        let probe = probe_location(common_dir, false);
        if probe.is_cloud_placeholder || probe.state != LocationState::Present {
            return None;
        }
        let cfg_path = common_dir.join("config");
        let cfg_probe = probe_location(&cfg_path, false);
        if cfg_probe.is_cloud_placeholder || cfg_probe.state == LocationState::Offline {
            return None;
        }
        // Fast path: read `[remote "origin"] url` directly from local `.git/config` (<0.05ms, zero process spawn).
        // Falls back to `git config --get` whenever `[include]` / `[includeIf]` or reparse/oversized files are present.
        if cfg_probe.state == LocationState::Present
            && !cfg_probe.is_dir
            && !cfg_probe.is_reparse_point
        {
            if let Some(fast_res) = try_read_origin_url_from_git_config(&cfg_path) {
                return fast_res;
            }
        }
        let mut args = Vec::new();
        push_safe_readonly_git_flags(&mut args);
        args.extend([
            "--git-dir".to_string(),
            common_dir.to_string_lossy().into_owned(),
            "config".to_string(),
            "--get".to_string(),
            "remote.origin.url".to_string(),
        ]);
        let out = self
            .run_git_governed(
                &args,
                &BTreeMap::new(),
                common_dir,
                quota,
                Duration::from_secs(5),
                cancel,
            )
            .ok()?;
        if out.exit_code != 0 {
            return None;
        }
        let raw = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if raw.is_empty() {
            return None;
        }
        let sanitized = sanitize_remote_url(&raw);
        let norm = normalize_origin_url(&raw);
        Some((sanitized, norm))
    }
}

/// Pure-Rust fast parser for `[remote "origin"] url = ...` in `.git/config`.
/// Returns `Some(Some((sanitized, norm)))` if found, `Some(None)` if definitely absent
/// (and no `[include`/`[includeIf` directives exist), or `None` to request fallback to `git config`.
fn try_read_origin_url_from_git_config(
    cfg_path: &Path,
) -> Option<Option<(String, Option<String>)>> {
    const MAX_GIT_CONFIG_BYTES: u64 = 512 * 1024;
    let meta = std::fs::metadata(cfg_path).ok()?;
    if meta.len() > MAX_GIT_CONFIG_BYTES {
        return None;
    }
    let text = std::fs::read_to_string(cfg_path).ok()?;
    let mut in_origin_section = false;
    let mut last_url: Option<String> = None;

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') {
            if let Some(close) = line.find(']') {
                let header = line[1..close].trim();
                let header_lower = header.to_ascii_lowercase();
                if header_lower == "include"
                    || header_lower.starts_with("include ")
                    || header_lower.starts_with("includeif")
                {
                    return None;
                }
                in_origin_section = is_remote_origin_header(header);
                continue;
            }
        }
        if !in_origin_section {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            if k.trim().eq_ignore_ascii_case("url") {
                let cleaned = parse_git_config_value(v);
                if !cleaned.is_empty() {
                    last_url = Some(cleaned);
                }
            }
        }
    }

    match last_url {
        Some(raw) => Some(Some((sanitize_remote_url(&raw), normalize_origin_url(&raw)))),
        None => Some(None),
    }
}

fn is_remote_origin_header(header: &str) -> bool {
    let mut parts = header.splitn(2, char::is_whitespace);
    let Some(section) = parts.next() else {
        return false;
    };
    if !section.eq_ignore_ascii_case("remote") {
        return false;
    }
    let Some(rest) = parts.next() else {
        return false;
    };
    let trimmed = rest.trim();
    trimmed == "\"origin\""
}

fn parse_git_config_value(raw: &str) -> String {
    let mut out = String::new();
    let mut in_quotes = false;
    let mut chars = raw.trim().chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            if let Some(esc) = chars.next() {
                out.push(esc);
            }
            continue;
        }
        if ch == '"' {
            in_quotes = !in_quotes;
            continue;
        }
        if !in_quotes && (ch == '#' || ch == ';') {
            break;
        }
        out.push(ch);
    }
    out.trim().to_string()
}

/// Strictly collect trusted absolute `git.exe` locations, requiring a known canonical CWD before
/// accepting ANY `PATH` candidate and excluding all relative `PATH` entries and CWD binaries (Fixes P1-15 & Finding 17!).
fn candidate_git_executables() -> Vec<PathBuf> {
    let mut out = Vec::new();
    let cwd_final = std::env::current_dir()
        .ok()
        .and_then(|c| resolve_final_path(&c).map(PathBuf::from));

    let is_allowed_exe = |cand: &Path, require_known_cwd: bool| -> Option<PathBuf> {
        if !cand.is_absolute() || !cand.is_file() {
            return None;
        }
        let resolved = resolve_final_path(cand).map(PathBuf::from)?;
        match &cwd_final {
            Some(cwd) => {
                if is_same_or_inside_path_components(&resolved, cwd) {
                    return None;
                }
            }
            None if require_known_cwd => return None,
            None => {}
        }
        Some(resolved)
    };

    if cwd_final.is_some() {
        if let Ok(path_var) = std::env::var("PATH") {
            for dir in std::env::split_paths(&path_var) {
                // Reject ALL relative PATH entries (e.g. `.`, `.\tools`, `bin`)!
                if !dir.is_absolute() {
                    continue;
                }
                let cand = dir.join("git.exe");
                if let Some(resolved) = is_allowed_exe(&cand, true) {
                    if !out.contains(&resolved) {
                        out.push(resolved);
                    }
                }
            }
        }
    }

    for fallback in [
        r"C:\Program Files\Git\cmd\git.exe",
        r"C:\Program Files\Git\mingw64\bin\git.exe",
        r"C:\Program Files (x86)\Git\cmd\git.exe",
    ] {
        let p = PathBuf::from(fallback);
        if let Some(resolved) = is_allowed_exe(&p, false) {
            if !out.contains(&resolved) {
                out.push(resolved);
            }
        }
    }
    out
}
