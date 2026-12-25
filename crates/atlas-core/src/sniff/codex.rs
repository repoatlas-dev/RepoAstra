use crate::error::AtlasError;
use crate::model::LocationState;
use crate::platform::{enumerate_dir, probe_location};
use crate::sniff::agy::{CollectedEvidence, CollectorOutput};
use crate::sniff::normalizer::{clean_title_snippet, normalize_origin_url, sanitize_remote_url};
use crate::sniff::sqlite_ro::{read_live_sqlite, table_columns};
use crate::state::db::now_unix_s;
use serde_json::json;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use tokio_util::sync::CancellationToken;

pub fn default_codex_root() -> Option<PathBuf> {
    if let Ok(codex_home) = std::env::var("CODEX_HOME") {
        if !codex_home.trim().is_empty() {
            return Some(PathBuf::from(codex_home));
        }
    }
    let home = std::env::var("USERPROFILE")
        .or_else(|_| std::env::var("HOME"))
        .ok()?;
    Some(PathBuf::from(home).join(".codex"))
}

pub fn collect_codex(codex_root: Option<&Path>, cancel: &CancellationToken) -> CollectorOutput {
    let root = match codex_root {
        Some(p) => p.to_path_buf(),
        None => match default_codex_root() {
            Some(p) => p,
            None => {
                return CollectorOutput {
                    source: "codex".to_string(),
                    complete: false,
                    status: "unavailable".to_string(),
                    evidences: Vec::new(),
                    extra_disk_roots: Vec::new(),
                    unknown_count: 0,
                    warnings: vec!["could not resolve Codex home".to_string()],
                };
            }
        },
    };

    let root_probe = probe_location(&root, false);
    if root_probe.is_cloud_placeholder || root_probe.state == LocationState::Offline {
        return CollectorOutput {
            source: "codex".to_string(),
            complete: false,
            status: "partial".to_string(),
            evidences: Vec::new(),
            extra_disk_roots: Vec::new(),
            unknown_count: 1,
            warnings: vec!["codex home is an offline cloud placeholder".to_string()],
        };
    }
    if root_probe.state != LocationState::Present || !root_probe.is_dir {
        return CollectorOutput {
            source: "codex".to_string(),
            complete: false,
            status: "unavailable".to_string(),
            evidences: Vec::new(),
            extra_disk_roots: Vec::new(),
            unknown_count: 0,
            warnings: Vec::new(),
        };
    }

    let now_s = now_unix_s();
    let mut evidences = Vec::new();
    let mut warnings = Vec::new();
    let mut db_ok = false;

    // 1. Read `.codex-global-state.json` first (cloud-gated! ONLY `local-projects`,
    //    `thread-project-assignments`, and `projectless-thread-ids` — NEVER tokens).
    let mut thread_assignments: HashMap<String, String> = HashMap::new();
    let mut projectless_threads: HashSet<String> = HashSet::new();
    let global_state_path = root.join(".codex-global-state.json");
    let gs_probe = probe_location(&global_state_path, false);
    if gs_probe.is_cloud_placeholder || gs_probe.state == LocationState::Offline {
        warnings.push(".codex-global-state.json is an offline cloud placeholder".to_string());
    } else if gs_probe.state == LocationState::Present {
        match read_codex_global_state(&global_state_path, now_s) {
            Ok((mut rows, assignments, projectless)) => {
                evidences.append(&mut rows);
                thread_assignments = assignments;
                projectless_threads = projectless;
            }
            Err(err) => warnings.push(format!("failed to parse .codex-global-state.json: {err}")),
        }
    }

    // 2. Find & cloud-gate `state_*.sqlite` strictly before opening (Fixes P1-3!).
    match find_codex_state_db_gated(&root) {
        StateDbLookup::Found(db_path) => match read_codex_sqlite(
            &db_path,
            now_s,
            &thread_assignments,
            &projectless_threads,
            cancel,
        ) {
            Ok(mut rows) => {
                evidences.append(&mut rows);
                db_ok = true;
            }
            Err(AtlasError::Cancelled) => {
                return CollectorOutput {
                    source: "codex".to_string(),
                    complete: false,
                    status: "cancelled".to_string(),
                    evidences: Vec::new(),
                    extra_disk_roots: Vec::new(),
                    unknown_count: 0,
                    warnings,
                };
            }
            Err(err) => {
                warnings.push(format!("failed to read {}: {err}", db_path.display()));
            }
        },
        StateDbLookup::CloudOffline(p) => {
            warnings.push(format!(
                "Codex state sqlite is an offline cloud placeholder: {}",
                p.display()
            ));
        }
        StateDbLookup::Missing => {
            warnings.push("Codex state sqlite not found".to_string());
        }
    }

    let complete = db_ok && warnings.is_empty();
    let status = if complete {
        "complete"
    } else if !evidences.is_empty() || db_ok {
        "partial"
    } else {
        "unavailable"
    };

    CollectorOutput {
        source: "codex".to_string(),
        complete,
        status: status.to_string(),
        evidences,
        extra_disk_roots: Vec::new(),
        unknown_count: 0,
        warnings,
    }
}

enum StateDbLookup {
    Found(PathBuf),
    CloudOffline(PathBuf),
    Missing,
}

fn find_codex_state_db_gated(root: &Path) -> StateDbLookup {
    let preferred = root.join("state_5.sqlite");
    let pref_probe = probe_location(&preferred, false);
    if pref_probe.is_cloud_placeholder || pref_probe.state == LocationState::Offline {
        return StateDbLookup::CloudOffline(preferred);
    }
    if pref_probe.state == LocationState::Present && !pref_probe.is_dir {
        return StateDbLookup::Found(preferred);
    }

    // Enumerate using Win32 FindFirstFileExW so cloud placeholders are caught WITHOUT opening! (Fixes P1-3)
    let Ok(entries) = enumerate_dir(root) else {
        return StateDbLookup::Missing;
    };
    let mut candidates: Vec<(u32, PathBuf, bool)> = Vec::new();
    for ent in entries {
        if ent.is_dir {
            continue;
        }
        let name = ent.name.to_string_lossy().into_owned();
        if let Some(rest) = name
            .strip_prefix("state_")
            .and_then(|s| s.strip_suffix(".sqlite"))
        {
            if let Ok(num) = rest.parse::<u32>() {
                candidates.push((num, root.join(&ent.name), ent.is_cloud_placeholder));
            }
        }
    }
    candidates.sort_by_key(|(n, _, _)| *n);
    if let Some((_, path, is_cloud)) = candidates.pop() {
        if is_cloud {
            return StateDbLookup::CloudOffline(path);
        }
        let p = probe_location(&path, false);
        if p.is_cloud_placeholder || p.state == LocationState::Offline {
            return StateDbLookup::CloudOffline(path);
        }
        if p.state == LocationState::Present && !p.is_dir {
            return StateDbLookup::Found(path);
        }
    }
    StateDbLookup::Missing
}

fn read_codex_sqlite(
    db_path: &Path,
    now_s: i64,
    thread_assignments: &HashMap<String, String>,
    projectless_threads: &HashSet<String>,
    cancel: &CancellationToken,
) -> crate::error::Result<Vec<CollectedEvidence>> {
    read_live_sqlite(db_path, cancel, |conn| {
        let mut out = Vec::new();

        let thread_cols = table_columns(conn, "threads")?;
        if !thread_cols.contains("id") || !thread_cols.contains("cwd") {
            return Err(AtlasError::Platform(
                "codex schema drift: threads table missing id or cwd".to_string(),
            ));
        }

        let title_expr = if thread_cols.contains("name") && thread_cols.contains("title") {
            "COALESCE(NULLIF(name, ''), title, '')"
        } else if thread_cols.contains("title") {
            "COALESCE(title, '')"
        } else {
            "''"
        };
        let updated_expr = if thread_cols.contains("updated_at") {
            "COALESCE(updated_at, 0)"
        } else {
            "0"
        };
        let updated_ms_expr = if thread_cols.contains("updated_at_ms") {
            "COALESCE(updated_at_ms, 0)"
        } else {
            "0"
        };
        let git_branch_expr = if thread_cols.contains("git_branch") {
            "git_branch"
        } else {
            "NULL"
        };
        let git_origin_expr = if thread_cols.contains("git_origin_url") {
            "git_origin_url"
        } else {
            "NULL"
        };
        let git_sha_expr = if thread_cols.contains("git_sha") {
            "git_sha"
        } else {
            "NULL"
        };
        let archived_expr = if thread_cols.contains("archived") {
            "COALESCE(archived, 0)"
        } else {
            "0"
        };

        let sql = format!(
            "SELECT id, cwd, {title_expr}, {updated_expr}, {updated_ms_expr}, {git_branch_expr}, {git_origin_expr}, {git_sha_expr}, {archived_expr}
             FROM threads"
        );
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2).unwrap_or_default(),
                r.get::<_, i64>(3).unwrap_or(0),
                r.get::<_, i64>(4).unwrap_or(0),
                r.get::<_, Option<String>>(5).unwrap_or(None),
                r.get::<_, Option<String>>(6).unwrap_or(None),
                r.get::<_, Option<String>>(7).unwrap_or(None),
                r.get::<_, i64>(8).unwrap_or(0),
            ))
        })?;

        for row in rows {
            let (
                id,
                cwd,
                title,
                updated_at,
                updated_at_ms,
                git_branch,
                git_origin,
                git_sha,
                archived,
            ) = row?;
            let cwd_trimmed = cwd.trim();
            if cwd_trimmed.is_empty() {
                continue;
            }
            let seen_s = if updated_at_ms > 0 {
                updated_at_ms / 1000
            } else if updated_at > 0 {
                updated_at
            } else {
                now_s
            };
            let sanitized_origin = git_origin
                .as_deref()
                .map(sanitize_remote_url)
                .filter(|s| !s.is_empty());
            let origin_norm = git_origin.as_deref().and_then(normalize_origin_url);
            let codex_project_id = thread_assignments.get(&id).cloned();
            let is_projectless = projectless_threads.contains(&id);
            let meta = json!({
                "record_kind": "thread",
                "title": clean_title_snippet(&title, 200),
                "codex_project_id": codex_project_id,
                "is_projectless": is_projectless,
                "git_branch": git_branch,
                "git_origin_url": sanitized_origin,
                "git_origin_url_norm": origin_norm,
                "git_sha": git_sha,
                "archived": archived != 0,
            });
            out.push(CollectedEvidence {
                source: "codex".to_string(),
                native_id: format!("thread:{id}").into_bytes(),
                raw_locators: vec![cwd_trimmed.to_string()],
                seen_s,
                meta,
                hint_origin_url_norm: origin_norm,
            });
        }

        let pr_cols = table_columns(conn, "project_roots").unwrap_or_default();
        if pr_cols.contains("project_id") && pr_cols.contains("path") {
            let p_cols = table_columns(conn, "projects").unwrap_or_default();
            let sql = if p_cols.contains("id") && p_cols.contains("name") {
                "SELECT pr.project_id, pr.position, pr.path, COALESCE(p.name, '')
                 FROM project_roots pr
                 LEFT JOIN projects p ON p.id = pr.project_id"
            } else {
                "SELECT project_id, position, path, '' FROM project_roots"
            };
            let mut stmt = conn.prepare(sql)?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1).unwrap_or(0),
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3).unwrap_or_default(),
                ))
            })?;
            for row in rows {
                let (pid, pos, path, pname) = row?;
                let trimmed = path.trim();
                if trimmed.is_empty() {
                    continue;
                }
                out.push(CollectedEvidence {
                    source: "codex".to_string(),
                    native_id: format!("project_root:{pid}:{pos}").into_bytes(),
                    raw_locators: vec![trimmed.to_string()],
                    seen_s: now_s,
                    meta: json!({
                        "record_kind": "project_root",
                        "project_name": pname,
                    }),
                    hint_origin_url_norm: None,
                });
            }
        }

        Ok(out)
    })
}

fn read_codex_global_state(
    path: &Path,
    now_s: i64,
) -> crate::error::Result<(
    Vec<CollectedEvidence>,
    HashMap<String, String>,
    HashSet<String>,
)> {
    let bytes = std::fs::read(path)?;
    let root_val: serde_json::Value = serde_json::from_slice(&bytes)?;
    let mut out = Vec::new();
    let mut thread_assignments: HashMap<String, String> = HashMap::new();
    let mut projectless_threads: HashSet<String> = HashSet::new();

    if let Some(assigns) = root_val
        .get("thread-project-assignments")
        .and_then(|v| v.as_object())
    {
        for (tid, entry) in assigns {
            if let Some(pid) = entry.get("projectId").and_then(|v| v.as_str()) {
                if !pid.trim().is_empty() {
                    thread_assignments.insert(tid.clone(), pid.to_string());
                }
            }
        }
    }

    if let Some(arr) = root_val
        .get("projectless-thread-ids")
        .and_then(|v| v.as_array())
    {
        for v in arr {
            if let Some(tid) = v.as_str() {
                if !tid.trim().is_empty() {
                    projectless_threads.insert(tid.to_string());
                }
            }
        }
    }

    if let Some(local_projects) = root_val.get("local-projects").and_then(|v| v.as_object()) {
        for (key, entry) in local_projects {
            let id = entry
                .get("id")
                .and_then(|v| v.as_str())
                .unwrap_or(key.as_str());
            let name = entry.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let updated_s = entry
                .get("updatedAt")
                .and_then(|v| v.as_i64())
                .map(|ms| if ms > 10_000_000_000 { ms / 1000 } else { ms })
                .unwrap_or(now_s);
            let roots: Vec<String> = entry
                .get("rootPaths")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToOwned::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            if roots.is_empty() {
                continue;
            }
            out.push(CollectedEvidence {
                source: "codex".to_string(),
                native_id: format!("local_project:{id}").into_bytes(),
                raw_locators: roots,
                seen_s: updated_s,
                meta: json!({
                    "record_kind": "local_project",
                    "codex_project_id": id,
                    "project_name": name,
                }),
                hint_origin_url_norm: None,
            });
        }
    }

    Ok((out, thread_assignments, projectless_threads))
}
