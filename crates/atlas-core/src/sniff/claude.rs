use crate::model::LocationState;
use crate::platform::{enumerate_dir, probe_location};
use crate::sniff::agy::{CollectedEvidence, CollectorOutput};
use crate::sniff::normalizer::{clean_title_snippet, parse_datetime_to_unix_s};
use crate::state::db::now_unix_s;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};

/// Per-file streaming budgets for Claude Code `.jsonl` files (Spec §3.2; strictly bounded in bytes!).
const JSONL_MAX_BYTES: usize = 2 * 1024 * 1024;
const JSONL_MAX_LINES: usize = 512;

#[derive(Debug, Clone)]
pub struct ClaudeRoots {
    pub config_dirs: Vec<PathBuf>,
    pub claude_json_path: Option<PathBuf>,
}

pub fn default_claude_roots() -> ClaudeRoots {
    let mut config_dirs = Vec::new();
    if let Ok(custom) = std::env::var("CLAUDE_CONFIG_DIR") {
        let trimmed = custom.trim();
        if !trimmed.is_empty() {
            config_dirs.push(PathBuf::from(trimmed));
        }
    }
    let home = std::env::var("USERPROFILE")
        .or_else(|_| std::env::var("HOME"))
        .ok()
        .map(PathBuf::from);
    if let Some(h) = &home {
        let default_dir = h.join(".claude");
        if !config_dirs.contains(&default_dir) {
            config_dirs.push(default_dir);
        }
    }
    let claude_json_path = home.map(|h| h.join(".claude.json"));
    ClaudeRoots {
        config_dirs,
        claude_json_path,
    }
}

pub fn collect_claude(roots: Option<&ClaudeRoots>) -> CollectorOutput {
    let owned_default;
    let roots = match roots {
        Some(r) => r,
        None => {
            owned_default = default_claude_roots();
            &owned_default
        }
    };

    let now_s = now_unix_s();
    let mut evidences = Vec::new();
    let mut warnings = Vec::new();
    let mut unknown_count = 0usize;
    let mut any_source_present = false;

    // 1. `.claude.json` (cloud-gated; ONLY `projects` object keys).
    if let Some(json_path) = &roots.claude_json_path {
        let probe = probe_location(json_path, false);
        if probe.is_cloud_placeholder || probe.state == LocationState::Offline {
            any_source_present = true;
            warnings.push(format!(
                "skipped offline cloud placeholder {}",
                json_path.display()
            ));
        } else if probe.is_reparse_point
            || matches!(
                probe.state,
                LocationState::Inaccessible | LocationState::Unresolved
            )
        {
            any_source_present = true;
            warnings.push(format!(
                "inaccessible or reparse .claude.json ({:?}): {}",
                probe.state,
                json_path.display()
            ));
        } else if probe.state == LocationState::Present && !probe.is_dir {
            any_source_present = true;
            match read_claude_json_projects(json_path, now_s) {
                Ok(mut rows) => evidences.append(&mut rows),
                Err(err) => warnings.push(format!("failed to parse .claude.json: {err}")),
            }
        }
    }

    // 2. `<config_dir>/projects/<encoded>/*.jsonl` (Win32 attribute-gated; offline/error -> partial, Fixes P1-12 & Finding 14!).
    for dir in &roots.config_dirs {
        let projects_dir = dir.join("projects");
        let probe = probe_location(&projects_dir, false);
        if probe.is_cloud_placeholder || probe.state == LocationState::Offline {
            any_source_present = true;
            warnings.push(format!(
                "skipped offline cloud placeholder {}",
                projects_dir.display()
            ));
            continue;
        }
        if probe.is_reparse_point
            || matches!(
                probe.state,
                LocationState::Inaccessible | LocationState::Unresolved
            )
        {
            any_source_present = true;
            warnings.push(format!(
                "inaccessible or reparse claude projects dir ({:?}): {}",
                probe.state,
                projects_dir.display()
            ));
            continue;
        }
        if probe.state != LocationState::Present || !probe.is_dir {
            continue;
        }
        any_source_present = true;

        let encoded_dirs = match enumerate_dir(&projects_dir) {
            Ok(rd) => rd,
            Err(state) => {
                warnings.push(format!(
                    "failed to list {} (state={:?})",
                    projects_dir.display(),
                    state
                ));
                continue;
            }
        };

        for enc_ent in encoded_dirs {
            if !enc_ent.is_dir {
                continue;
            }
            let enc_path = projects_dir.join(&enc_ent.name);
            if enc_ent.is_cloud_placeholder {
                warnings.push(format!(
                    "skipped offline cloud directory {}",
                    enc_path.display()
                ));
                continue;
            }
            if enc_ent.is_symlink_or_junction {
                warnings.push(format!("skipped reparse point {}", enc_path.display()));
                continue;
            }
            let encoded_name = enc_ent.name.to_string_lossy().into_owned();

            let files = match enumerate_dir(&enc_path) {
                Ok(rd) => rd,
                Err(state) => {
                    warnings.push(format!(
                        "failed to list {} (state={:?})",
                        enc_path.display(),
                        state
                    ));
                    continue;
                }
            };

            for file_ent in files {
                if file_ent.is_dir {
                    continue;
                }
                let file_path = enc_path.join(&file_ent.name);
                if file_path.extension().and_then(|e| e.to_str()) != Some("jsonl") {
                    continue;
                }
                if file_ent.is_cloud_placeholder || file_ent.is_reparse_point {
                    warnings.push(format!(
                        "skipped offline/reparse jsonl {}",
                        file_path.display()
                    ));
                    continue;
                }

                match scan_claude_jsonl(&file_path, &encoded_name, now_s) {
                    Ok((ev, truncated_without_cwd)) => {
                        if ev.raw_locators.is_empty() {
                            unknown_count += 1;
                        }
                        if truncated_without_cwd {
                            warnings.push(format!(
                                "jsonl locator search budget exhausted without cwd in {}",
                                file_path.display()
                            ));
                        }
                        evidences.push(ev);
                    }
                    Err(err) => {
                        warnings.push(format!("failed to scan {}: {err}", file_path.display()));
                    }
                }
            }
        }
    }

    if !any_source_present {
        return CollectorOutput {
            source: "claude".to_string(),
            complete: false,
            status: "unavailable".to_string(),
            evidences: Vec::new(),
            extra_disk_roots: Vec::new(),
            unknown_count: 0,
            warnings,
        };
    }

    let complete = warnings.is_empty();
    CollectorOutput {
        source: "claude".to_string(),
        complete,
        status: if complete { "complete" } else { "partial" }.to_string(),
        evidences,
        extra_disk_roots: Vec::new(),
        unknown_count,
        warnings,
    }
}

fn read_claude_json_projects(
    path: &Path,
    now_s: i64,
) -> crate::error::Result<Vec<CollectedEvidence>> {
    let bytes = std::fs::read(path)?;
    let root: serde_json::Value = serde_json::from_slice(&bytes)?;
    let mut out = Vec::new();

    if let Some(projects) = root.get("projects").and_then(|v| v.as_object()) {
        for (proj_path, _val) in projects {
            let trimmed = proj_path.trim();
            if trimmed.is_empty() {
                continue;
            }
            let hash = short_sha256(trimmed.as_bytes());
            out.push(CollectedEvidence {
                source: "claude".to_string(),
                native_id: format!("claude_json:{hash}").into_bytes(),
                raw_locators: vec![trimmed.to_string()],
                seen_s: now_s,
                meta: json!({
                    "record_kind": "claude_json_project",
                }),
                hint_origin_url_norm: None,
            });
        }
    }
    Ok(out)
}

fn scan_claude_jsonl(
    path: &Path,
    encoded_dir: &str,
    now_s: i64,
) -> crate::error::Result<(CollectedEvidence, bool)> {
    let file = File::open(path)?;
    // Hard-cap total bytes read at the stream level so a newline-free giant record can NEVER
    // allocate past `JSONL_MAX_BYTES` (Fixes P2-9!).
    let mut reader = BufReader::new(file.take(JSONL_MAX_BYTES as u64));

    let mut bytes_read = 0usize;
    let mut lines_read = 0usize;
    let mut buf = Vec::new();

    let mut found_cwd: Option<String> = None;
    let mut found_session_id: Option<String> = None;
    let mut found_branch: Option<String> = None;
    let mut found_title: Option<String> = None;
    let mut found_ts: Option<i64> = None;
    let mut budget_exhausted = false;

    while lines_read < JSONL_MAX_LINES && bytes_read < JSONL_MAX_BYTES {
        buf.clear();
        let n = reader.read_until(b'\n', &mut buf)?;
        if n == 0 {
            break;
        }
        bytes_read += n;
        lines_read += 1;

        let ends_with_newline = buf.ends_with(b"\n");
        let line_str = match std::str::from_utf8(&buf) {
            Ok(s) => s.trim(),
            Err(_) => continue,
        };
        if line_str.is_empty() {
            continue;
        }
        let val: serde_json::Value = match serde_json::from_str(line_str) {
            Ok(v) => v,
            Err(_) if !ends_with_newline => {
                // Incomplete trailing line (active writer or byte cap reached).
                break;
            }
            Err(_) => continue,
        };

        if found_session_id.is_none() {
            if let Some(sid) = val.get("sessionId").and_then(|v| v.as_str()) {
                if !sid.trim().is_empty() {
                    found_session_id = Some(sid.trim().to_string());
                }
            }
        }
        if found_cwd.is_none() {
            if let Some(cwd) = val.get("cwd").and_then(|v| v.as_str()) {
                if !cwd.trim().is_empty() {
                    found_cwd = Some(cwd.trim().to_string());
                }
            }
        }
        if found_branch.is_none() {
            if let Some(b) = val.get("gitBranch").and_then(|v| v.as_str()) {
                if !b.trim().is_empty() {
                    found_branch = Some(b.trim().to_string());
                }
            }
        }
        if found_title.is_none() {
            if let Some(s) = val.get("summary").and_then(|v| v.as_str()) {
                if !s.trim().is_empty() {
                    found_title = Some(clean_title_snippet(s, 200));
                }
            } else if val.get("type").and_then(|v| v.as_str()) == Some("user") {
                if let Some(content) = val
                    .get("message")
                    .and_then(|m| m.get("content"))
                    .and_then(|c| c.as_str())
                {
                    let snippet = clean_title_snippet(content, 200);
                    if !snippet.is_empty() {
                        found_title = Some(snippet);
                    }
                }
            }
        }
        if let Some(ts_str) = val.get("timestamp").and_then(|v| v.as_str()) {
            if let Some(ts) = parse_datetime_to_unix_s(ts_str) {
                found_ts = Some(found_ts.map_or(ts, |prev| prev.max(ts)));
            }
        }

        if found_cwd.is_some() && found_session_id.is_some() && found_title.is_some() {
            break;
        }
    }

    if found_cwd.is_none() && (lines_read >= JSONL_MAX_LINES || bytes_read >= JSONL_MAX_BYTES) {
        budget_exhausted = true;
    }

    let file_stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("unknown");
    let session_key = found_session_id
        .clone()
        .unwrap_or_else(|| format!("{encoded_dir}/{file_stem}"));

    let seen_s = found_ts.unwrap_or_else(|| {
        std::fs::metadata(path)
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as i64)
            .unwrap_or(now_s)
    });

    let cwd_unknown = found_cwd.is_none();
    let raw_locators = found_cwd.into_iter().collect();
    let meta = json!({
        "record_kind": "session",
        "title": found_title.unwrap_or_default(),
        "git_branch": found_branch,
        "encoded_dir": encoded_dir,
        "cwd_unknown": cwd_unknown,
        "budget_exhausted": budget_exhausted,
    });

    Ok((
        CollectedEvidence {
            source: "claude".to_string(),
            native_id: format!("session:{session_key}").into_bytes(),
            raw_locators,
            seen_s,
            meta,
            hint_origin_url_norm: None,
        },
        budget_exhausted,
    ))
}

fn short_sha256(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut hex = String::with_capacity(16);
    for b in &digest[..8] {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}
