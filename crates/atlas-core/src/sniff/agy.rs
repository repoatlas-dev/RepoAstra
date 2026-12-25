use crate::error::AtlasError;
use crate::model::LocationState;
use crate::platform::probe_location;
use crate::sniff::disk::{DEFAULT_MAX_ENTRIES_PER_ROOT, DiskWalkRoot};
use crate::sniff::normalizer::{clean_title_snippet, parse_datetime_to_unix_s};
use crate::sniff::sqlite_ro::{read_live_sqlite, table_columns};
use crate::state::db::now_unix_s;
use serde_json::json;
use std::path::{Path, PathBuf};
use tokio_util::sync::CancellationToken;

#[derive(Debug, Clone)]
pub struct CollectedEvidence {
    pub source: String,
    pub native_id: Vec<u8>,
    pub raw_locators: Vec<String>,
    pub seen_s: i64,
    pub meta: serde_json::Value,
    pub hint_origin_url_norm: Option<String>,
}

#[derive(Debug, Clone)]
pub struct CollectorOutput {
    pub source: String,
    pub complete: bool,
    pub status: String,
    pub evidences: Vec<CollectedEvidence>,
    pub extra_disk_roots: Vec<DiskWalkRoot>,
    pub unknown_count: usize,
    pub warnings: Vec<String>,
}

pub fn default_agy_root() -> Option<PathBuf> {
    let home = std::env::var("USERPROFILE")
        .or_else(|_| std::env::var("HOME"))
        .ok()?;
    Some(PathBuf::from(home).join(".gemini").join("antigravity"))
}

pub fn collect_agy(agy_root: Option<&Path>, cancel: &CancellationToken) -> CollectorOutput {
    let root = match agy_root {
        Some(p) => p.to_path_buf(),
        None => match default_agy_root() {
            Some(p) => p,
            None => {
                return CollectorOutput {
                    source: "agy".to_string(),
                    complete: false,
                    status: "unavailable".to_string(),
                    evidences: Vec::new(),
                    extra_disk_roots: Vec::new(),
                    unknown_count: 0,
                    warnings: vec!["could not resolve USERPROFILE for agy".to_string()],
                };
            }
        },
    };

    let root_probe = probe_location(&root, false);
    if root_probe.is_cloud_placeholder || root_probe.state == LocationState::Offline {
        return CollectorOutput {
            source: "agy".to_string(),
            complete: false,
            status: "partial".to_string(),
            evidences: Vec::new(),
            extra_disk_roots: Vec::new(),
            unknown_count: 1,
            warnings: vec!["agy root is an offline cloud placeholder".to_string()],
        };
    }
    if root_probe.state != LocationState::Present || !root_probe.is_dir {
        return CollectorOutput {
            source: "agy".to_string(),
            complete: false,
            status: "unavailable".to_string(),
            evidences: Vec::new(),
            extra_disk_roots: Vec::new(),
            unknown_count: 0,
            warnings: Vec::new(),
        };
    }

    let mut extra_disk_roots = Vec::new();
    let scratch_dir = root.join("scratch");
    if probe_location(&scratch_dir, false).state == LocationState::Present {
        extra_disk_roots.push(DiskWalkRoot {
            path: scratch_dir,
            label: "agy:scratch".to_string(),
            follow_symlinks: false,
            max_depth: 4,
            max_entries: DEFAULT_MAX_ENTRIES_PER_ROOT,
            emit_leaf_containers: true,
            detect_manifest_projects: false,
            is_auto_root: false,
        });
    }
    let worktrees_dir = root.join("worktrees");
    if probe_location(&worktrees_dir, false).state == LocationState::Present {
        extra_disk_roots.push(DiskWalkRoot {
            path: worktrees_dir,
            label: "agy:worktrees".to_string(),
            follow_symlinks: false,
            max_depth: 2,
            max_entries: DEFAULT_MAX_ENTRIES_PER_ROOT,
            emit_leaf_containers: false,
            detect_manifest_projects: false,
            is_auto_root: false,
        });
    }

    let db_path = root.join("conversation_summaries.db");
    let db_probe = probe_location(&db_path, false);
    if db_probe.is_cloud_placeholder || db_probe.state == LocationState::Offline {
        return CollectorOutput {
            source: "agy".to_string(),
            complete: false,
            status: "partial".to_string(),
            evidences: Vec::new(),
            extra_disk_roots,
            unknown_count: 1,
            warnings: vec!["conversation_summaries.db is an offline cloud placeholder".to_string()],
        };
    }
    if db_probe.state != LocationState::Present {
        return CollectorOutput {
            source: "agy".to_string(),
            complete: false,
            status: "partial".to_string(),
            evidences: Vec::new(),
            extra_disk_roots,
            unknown_count: 0,
            warnings: vec![format!(
                "conversation_summaries.db not present at {}",
                db_path.display()
            )],
        };
    }

    let now_s = now_unix_s();
    let mut warnings = Vec::new();
    let read_res = read_live_sqlite(&db_path, cancel, |conn| {
        let cols = table_columns(conn, "conversation_summaries")?;
        // Missing required columns MUST fail as schema drift (Fixes P1-12: NEVER return complete empty!).
        if !cols.contains("conversation_id") || !cols.contains("workspace_uris") {
            return Err(AtlasError::Platform(
                "agy schema drift: conversation_summaries missing conversation_id or workspace_uris"
                    .to_string(),
            ));
        }

        let has_title = cols.contains("title");
        let has_preview = cols.contains("preview");
        let has_project_id = cols.contains("project_id");
        let has_mtime = cols.contains("last_modified_time");
        let has_parent = cols.contains("parent_conversation_id");
        let has_status = cols.contains("status");
        let has_steps = cols.contains("step_count");

        let sql = format!(
            "SELECT conversation_id, workspace_uris, {title}, {mtime}, {parent}, {status}, {steps}, {project_id}, {preview}
             FROM conversation_summaries",
            title = if has_title { "title" } else { "''" },
            mtime = if has_mtime { "last_modified_time" } else { "''" },
            parent = if has_parent { "parent_conversation_id" } else { "''" },
            status = if has_status { "status" } else { "''" },
            steps = if has_steps { "step_count" } else { "0" },
            project_id = if has_project_id { "project_id" } else { "''" },
            preview = if has_preview { "preview" } else { "''" },
        );

        let mut stmt = conn.prepare(&sql)?;
        let mut out = Vec::new();
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2).unwrap_or_default(),
                r.get::<_, String>(3).unwrap_or_default(),
                r.get::<_, String>(4).unwrap_or_default(),
                r.get::<_, String>(5).unwrap_or_default(),
                r.get::<_, i64>(6).unwrap_or(0),
                r.get::<_, String>(7).unwrap_or_default(),
                r.get::<_, String>(8).unwrap_or_default(),
            ))
        })?;

        for row in rows {
            let (conv_id, uris_raw, title, mtime, parent_id, status, step_count, project_id, preview) =
                row?;
            let locators = parse_workspace_uris(&uris_raw);
            if locators.is_empty() {
                continue;
            }
            let seen_s = parse_datetime_to_unix_s(&mtime).unwrap_or(now_s);
            let meta = json!({
                "record_kind": "conversation",
                "title": clean_title_snippet(&title, 200),
                "preview": clean_title_snippet(&preview, 400),
                "agy_project_id": if project_id.is_empty() { serde_json::Value::Null } else { json!(project_id) },
                "parent_conversation_id": if parent_id.is_empty() { serde_json::Value::Null } else { json!(parent_id) },
                "is_subagent": !parent_id.is_empty(),
                "status": status,
                "step_count": step_count,
                "workspace_uri_count": locators.len(),
            });
            out.push(CollectedEvidence {
                source: "agy".to_string(),
                native_id: conv_id.into_bytes(),
                raw_locators: locators,
                seen_s,
                meta,
                hint_origin_url_norm: None,
            });
        }
        Ok(out)
    });

    match read_res {
        Ok(evidences) => CollectorOutput {
            source: "agy".to_string(),
            complete: true,
            status: "complete".to_string(),
            evidences,
            extra_disk_roots,
            unknown_count: 0,
            warnings,
        },
        Err(AtlasError::Cancelled) => CollectorOutput {
            source: "agy".to_string(),
            complete: false,
            status: "cancelled".to_string(),
            evidences: Vec::new(),
            extra_disk_roots,
            unknown_count: 0,
            warnings,
        },
        Err(err) => {
            warnings.push(format!("failed to read agy conversation_summaries.db: {err}"));
            CollectorOutput {
                source: "agy".to_string(),
                complete: false,
                status: "partial".to_string(),
                evidences: Vec::new(),
                extra_disk_roots,
                unknown_count: 0,
                warnings,
            }
        }
    }
}

fn parse_workspace_uris(raw: &str) -> Vec<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "[]" {
        return Vec::new();
    }
    if trimmed.starts_with('[') {
        if let Ok(list) = serde_json::from_str::<Vec<String>>(trimmed) {
            return list
                .into_iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
        }
    }
    vec![trimmed.to_string()]
}

#[derive(Debug, Clone)]
pub struct AgyOutsideConversation {
    pub conversation_id: String,
    pub title: String,
    pub preview: String,
    pub seen_s: i64,
    pub step_count: i64,
    pub workspace_uri: Option<String>,
    pub subagent_count: usize,
}

/// Read top-level Antigravity conversations marked `outside-of-project` (including those with
/// empty `workspace_uris`) strictly read-only for the sidebar's standalone `Conversations` section.
pub fn read_agy_outside_conversations(
    agy_root: Option<&Path>,
    cancel: &CancellationToken,
) -> Vec<AgyOutsideConversation> {
    let root = match agy_root.map(Path::to_path_buf).or_else(default_agy_root) {
        Some(p) => p,
        None => return Vec::new(),
    };
    let db_path = root.join("conversation_summaries.db");
    let probe = probe_location(&db_path, false);
    if probe.is_cloud_placeholder || probe.state != LocationState::Present {
        return Vec::new();
    }
    let now_s = now_unix_s();
    let res = read_live_sqlite(&db_path, cancel, |conn| {
        let cols = table_columns(conn, "conversation_summaries")?;
        if !cols.contains("conversation_id") || !cols.contains("project_id") {
            return Ok(Vec::new());
        }
        let has_title = cols.contains("title");
        let has_preview = cols.contains("preview");
        let has_mtime = cols.contains("last_modified_time");
        let has_parent = cols.contains("parent_conversation_id");
        let has_steps = cols.contains("step_count");
        let has_ws = cols.contains("workspace_uris");

        // Count subagents per parent conversation id first
        let mut sub_counts: std::collections::HashMap<String, usize> =
            std::collections::HashMap::new();
        if has_parent {
            let mut s_stmt = conn.prepare(
                "SELECT parent_conversation_id, COUNT(*)
                 FROM conversation_summaries
                 WHERE parent_conversation_id <> ''
                 GROUP BY parent_conversation_id",
            )?;
            let s_rows = s_stmt.query_map([], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1).unwrap_or(0) as usize))
            })?;
            for row in s_rows.flatten() {
                sub_counts.insert(row.0, row.1);
            }
        }

        let sql = format!(
            "SELECT conversation_id, {title}, {preview}, {mtime}, {steps}, {ws}
             FROM conversation_summaries
             WHERE (project_id = 'outside-of-project' OR project_id = '')
               {parent_filter}
             ORDER BY {mtime_order} DESC
             LIMIT 120",
            title = if has_title { "title" } else { "''" },
            preview = if has_preview { "preview" } else { "''" },
            mtime = if has_mtime { "last_modified_time" } else { "''" },
            steps = if has_steps { "step_count" } else { "0" },
            ws = if has_ws { "workspace_uris" } else { "''" },
            parent_filter = if has_parent {
                "AND (parent_conversation_id = '' OR parent_conversation_id IS NULL)"
            } else {
                ""
            },
            mtime_order = if has_mtime { "last_modified_time" } else { "conversation_id" },
        );
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1).unwrap_or_default(),
                r.get::<_, String>(2).unwrap_or_default(),
                r.get::<_, String>(3).unwrap_or_default(),
                r.get::<_, i64>(4).unwrap_or(0),
                r.get::<_, String>(5).unwrap_or_default(),
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (cid, title, preview, mtime, steps, ws_raw) = row?;
            let seen_s = parse_datetime_to_unix_s(&mtime).unwrap_or(now_s);
            let uris = parse_workspace_uris(&ws_raw);
            let subagent_count = sub_counts.get(&cid).copied().unwrap_or(0);
            out.push(AgyOutsideConversation {
                conversation_id: cid,
                title: clean_title_snippet(&title, 180),
                preview: clean_title_snippet(&preview, 320),
                seen_s,
                step_count: steps,
                workspace_uri: uris.into_iter().next(),
                subagent_count,
            });
        }
        Ok(out)
    });
    res.unwrap_or_default()
}
