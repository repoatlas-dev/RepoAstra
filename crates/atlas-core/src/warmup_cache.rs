use crate::error::Result;
use crate::state::db::now_unix_s;
use crate::workspace::ActionItem;
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

/// Cached Stage-1 per-project warmup summary (persisted in `<db_dir>/warmup_cache.sqlite`
/// so cold start renders instantly at 0ms without touching Atlas's v2 `atlas.sqlite` schema).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectWarmupRecord {
    pub project_id: String,
    pub project_name: String,
    pub display_path: String,
    pub cache_bytes: u64,
    pub cache_capped: bool,
    pub branch_count: Option<usize>,
    pub dirty_count: Option<usize>,
    /// Safe actions directly on the project (verified caches + merged branches; attached clones live in `clone_warmup`).
    pub safe_actions: Vec<ActionItem>,
    pub updated_s: i64,
    /// Fast mtime fingerprint (`root` + `.git/HEAD|index|packed-refs` + cache dirs) for <1ms incremental skip.
    #[serde(default)]
    pub fingerprint: String,
}

/// Cached Stage-2 per-clone warmup summary (covers both attached project clones and orphan clones).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloneWarmupRecord {
    pub path_key: String,
    pub display_path: String,
    pub clone_kind: String,
    pub bytes: u64,
    pub capped: bool,
    pub is_clean_git: Option<bool>,
    pub dirty_count: usize,
    pub untracked_count: usize,
    pub safe_to_auto_select: bool,
    pub updated_s: i64,
}

/// User-configured protected path entry (Mole-style Whitelist).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WhitelistEntry {
    pub path_key: String,
    pub display_path: String,
    pub label: String,
    pub added_s: i64,
}

#[derive(Debug, Clone, Default)]
pub struct WarmupCacheData {
    pub projects: HashMap<String, ProjectWarmupRecord>,
    pub clones: HashMap<String, CloneWarmupRecord>,
}

pub fn warmup_db_path(atlas_db_path: &Path) -> PathBuf {
    atlas_db_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("warmup_cache.sqlite")
}

pub fn norm_cache_path_key(display_path: &str) -> String {
    let s = display_path
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase();
    s.strip_prefix(r"\\?\").unwrap_or(&s).to_string()
}

fn pool_map() -> &'static Mutex<HashMap<PathBuf, Connection>> {
    static POOL: OnceLock<Mutex<HashMap<PathBuf, Connection>>> = OnceLock::new();
    POOL.get_or_init(|| Mutex::new(HashMap::new()))
}

fn init_warmup_connection(db_path: &Path) -> Result<Connection> {
    if let Some(parent) = db_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let conn = Connection::open(db_path)?;
    conn.busy_timeout(Duration::from_millis(3000))?;
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         CREATE TABLE IF NOT EXISTS project_warmup (
             project_id TEXT PRIMARY KEY NOT NULL,
             payload_json TEXT NOT NULL,
             updated_s INTEGER NOT NULL
         );
         CREATE TABLE IF NOT EXISTS clone_warmup (
             path_key TEXT PRIMARY KEY NOT NULL,
             payload_json TEXT NOT NULL,
             updated_s INTEGER NOT NULL
         );
         CREATE TABLE IF NOT EXISTS whitelist (
             path_key TEXT PRIMARY KEY NOT NULL,
             display_path TEXT NOT NULL,
             label TEXT NOT NULL,
             added_s INTEGER NOT NULL
         );
         CREATE TABLE IF NOT EXISTS maintenance_cache (
             cache_key TEXT PRIMARY KEY NOT NULL,
             payload_json TEXT NOT NULL,
             updated_s INTEGER NOT NULL
         );",
    )?;
    Ok(conn)
}

/// Execute a closure against a persistent pooled SQLite connection for `<db_dir>/warmup_cache.sqlite`.
/// Eliminates per-row `Connection::open` + `PRAGMA journal_mode` + DDL churn (50x–100x faster).
pub fn with_cache_conn<T, F>(atlas_db_path: &Path, f: F) -> Result<T>
where
    F: FnOnce(&mut Connection) -> Result<T>,
{
    let p = warmup_db_path(atlas_db_path);
    let mut guard = pool_map().lock().unwrap_or_else(|e| e.into_inner());
    if !guard.contains_key(&p) {
        let conn = init_warmup_connection(&p)?;
        guard.insert(p.clone(), conn);
    }
    let conn = guard.get_mut(&p).expect("inserted above");
    let res = f(conn);
    // If the file was externally deleted/replaced (e.g. test tempdir cleanup), drop stale handle cleanly.
    if res.is_err() && !p.exists() {
        guard.remove(&p);
    }
    res
}

/// Evict a cached connection (useful for deterministic test cleanup on Windows where open handles lock tempdirs).
pub fn close_cache_conn(atlas_db_path: &Path) {
    let p = warmup_db_path(atlas_db_path);
    let mut guard = pool_map().lock().unwrap_or_else(|e| e.into_inner());
    guard.remove(&p);
}

/// Load all cached Stage-1 & Stage-2 records in a single fast pooled read (never fails snapshot build).
pub fn load_warmup_cache(atlas_db_path: &Path) -> WarmupCacheData {
    let p = warmup_db_path(atlas_db_path);
    if !p.exists() {
        return WarmupCacheData::default();
    }
    with_cache_conn(atlas_db_path, |conn| {
        let mut out = WarmupCacheData::default();

        if let Ok(mut stmt) = conn.prepare_cached("SELECT project_id, payload_json FROM project_warmup") {
            if let Ok(rows) = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))) {
                for row in rows.flatten() {
                    if let Ok(rec) = serde_json::from_str::<ProjectWarmupRecord>(&row.1) {
                        out.projects.insert(row.0, rec);
                    }
                }
            }
        }

        if let Ok(mut stmt) = conn.prepare_cached("SELECT path_key, payload_json FROM clone_warmup") {
            if let Ok(rows) = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))) {
                for row in rows.flatten() {
                    if let Ok(rec) = serde_json::from_str::<CloneWarmupRecord>(&row.1) {
                        out.clones.insert(row.0, rec);
                    }
                }
            }
        }

        Ok(out)
    })
    .unwrap_or_default()
}

pub fn save_project_warmup(atlas_db_path: &Path, rec: &ProjectWarmupRecord) {
    let Ok(json) = serde_json::to_string(rec) else {
        return;
    };
    let ts = rec.updated_s.max(now_unix_s());
    let _ = with_cache_conn(atlas_db_path, |conn| {
        let mut stmt = conn.prepare_cached(
            "INSERT OR REPLACE INTO project_warmup (project_id, payload_json, updated_s) VALUES (?1, ?2, ?3)",
        )?;
        stmt.execute(params![rec.project_id, json, ts])?;
        Ok(())
    });
}

pub fn save_project_warmups_batch(atlas_db_path: &Path, recs: &[ProjectWarmupRecord]) {
    if recs.is_empty() {
        return;
    }
    let _ = with_cache_conn(atlas_db_path, |conn| {
        let tx = conn.transaction()?;
        {
            let mut stmt = tx.prepare_cached(
                "INSERT OR REPLACE INTO project_warmup (project_id, payload_json, updated_s) VALUES (?1, ?2, ?3)",
            )?;
            let now = now_unix_s();
            for rec in recs {
                if let Ok(json) = serde_json::to_string(rec) {
                    let _ = stmt.execute(params![rec.project_id, json, rec.updated_s.max(now)]);
                }
            }
        }
        tx.commit()?;
        Ok(())
    });
}

pub fn save_clone_warmup(atlas_db_path: &Path, rec: &CloneWarmupRecord) {
    let Ok(json) = serde_json::to_string(rec) else {
        return;
    };
    let ts = rec.updated_s.max(now_unix_s());
    let _ = with_cache_conn(atlas_db_path, |conn| {
        let mut stmt = conn.prepare_cached(
            "INSERT OR REPLACE INTO clone_warmup (path_key, payload_json, updated_s) VALUES (?1, ?2, ?3)",
        )?;
        stmt.execute(params![rec.path_key, json, ts])?;
        Ok(())
    });
}

pub fn save_clone_warmups_batch(atlas_db_path: &Path, recs: &[CloneWarmupRecord]) {
    if recs.is_empty() {
        return;
    }
    let _ = with_cache_conn(atlas_db_path, |conn| {
        let tx = conn.transaction()?;
        {
            let mut stmt = tx.prepare_cached(
                "INSERT OR REPLACE INTO clone_warmup (path_key, payload_json, updated_s) VALUES (?1, ?2, ?3)",
            )?;
            let now = now_unix_s();
            for rec in recs {
                if let Ok(json) = serde_json::to_string(rec) {
                    let _ = stmt.execute(params![rec.path_key, json, rec.updated_s.max(now)]);
                }
            }
        }
        tx.commit()?;
        Ok(())
    });
}

pub fn invalidate_project_warmup(atlas_db_path: &Path, project_id: &str) {
    let _ = with_cache_conn(atlas_db_path, |conn| {
        let mut stmt = conn.prepare_cached("DELETE FROM project_warmup WHERE project_id = ?1")?;
        stmt.execute(params![project_id])?;
        Ok(())
    });
}

pub fn invalidate_clone_warmup(atlas_db_path: &Path, display_path: &str) {
    let key = norm_cache_path_key(display_path);
    let _ = with_cache_conn(atlas_db_path, |conn| {
        let mut stmt = conn.prepare_cached("DELETE FROM clone_warmup WHERE path_key = ?1")?;
        stmt.execute(params![key])?;
        Ok(())
    });
}

pub fn load_maintenance_cache_json(atlas_db_path: &Path, cache_key: &str) -> Option<(String, i64)> {
    let p = warmup_db_path(atlas_db_path);
    if !p.exists() {
        return None;
    }
    with_cache_conn(atlas_db_path, |conn| {
        let mut stmt = conn.prepare_cached(
            "SELECT payload_json, updated_s FROM maintenance_cache WHERE cache_key = ?1",
        )?;
        let res = stmt.query_row(params![cache_key], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
        });
        match res {
            Ok(pair) => Ok(Some(pair)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(e.into()),
        }
    })
    .ok()
    .flatten()
}

pub fn save_maintenance_cache_json(atlas_db_path: &Path, cache_key: &str, payload_json: &str) {
    let now = now_unix_s();
    let _ = with_cache_conn(atlas_db_path, |conn| {
        let mut stmt = conn.prepare_cached(
            "INSERT OR REPLACE INTO maintenance_cache (cache_key, payload_json, updated_s) VALUES (?1, ?2, ?3)",
        )?;
        stmt.execute(params![cache_key, payload_json, now])?;
        Ok(())
    });
}

pub fn try_list_whitelist_entries(atlas_db_path: &Path) -> Result<Vec<WhitelistEntry>> {
    let p = warmup_db_path(atlas_db_path);
    if !p.try_exists()? {
        return Ok(Vec::new());
    }
    with_cache_conn(atlas_db_path, |conn| {
        let mut stmt = conn.prepare_cached(
            "SELECT path_key, display_path, label, added_s FROM whitelist ORDER BY added_s DESC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(WhitelistEntry {
                path_key: r.get(0)?,
                display_path: r.get(1)?,
                label: r.get(2)?,
                added_s: r.get(3)?,
            })
        })?;
        let mut entries = Vec::new();
        for row in rows {
            entries.push(row?);
        }
        Ok(entries)
    })
}

pub fn list_whitelist_entries(atlas_db_path: &Path) -> Vec<WhitelistEntry> {
    try_list_whitelist_entries(atlas_db_path).unwrap_or_default()
}

pub fn try_upsert_whitelist_entry(
    atlas_db_path: &Path,
    display_path: &str,
    label: &str,
) -> Result<WhitelistEntry> {
    let key = norm_cache_path_key(display_path);
    let entry = WhitelistEntry {
        path_key: key.clone(),
        display_path: display_path.to_string(),
        label: if label.trim().is_empty() {
            Path::new(display_path)
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| display_path.to_string())
        } else {
            label.trim().to_string()
        },
        added_s: now_unix_s(),
    };
    with_cache_conn(atlas_db_path, |conn| {
        let mut stmt = conn.prepare_cached(
            "INSERT OR REPLACE INTO whitelist (path_key, display_path, label, added_s) VALUES (?1, ?2, ?3, ?4)",
        )?;
        stmt.execute(params![
            entry.path_key,
            entry.display_path,
            entry.label,
            entry.added_s
        ])?;
        Ok(())
    })?;
    Ok(entry)
}

pub fn upsert_whitelist_entry(atlas_db_path: &Path, display_path: &str, label: &str) -> WhitelistEntry {
    try_upsert_whitelist_entry(atlas_db_path, display_path, label).unwrap_or_else(|_| WhitelistEntry {
        path_key: norm_cache_path_key(display_path),
        display_path: display_path.to_string(),
        label: label.trim().to_string(),
        added_s: now_unix_s(),
    })
}

pub fn try_delete_whitelist_entry(atlas_db_path: &Path, path_key_or_display: &str) -> Result<()> {
    let key = norm_cache_path_key(path_key_or_display);
    with_cache_conn(atlas_db_path, |conn| {
        let mut stmt = conn.prepare_cached("DELETE FROM whitelist WHERE path_key = ?1")?;
        stmt.execute(params![key])?;
        Ok(())
    })
}

pub fn delete_whitelist_entry(atlas_db_path: &Path, path_key_or_display: &str) {
    let _ = try_delete_whitelist_entry(atlas_db_path, path_key_or_display);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn warmup_cache_roundtrip_and_invalidate() {
        let dir = tempfile::tempdir().unwrap();
        let fake_atlas_db = dir.path().join("atlas.sqlite");

        let prec = ProjectWarmupRecord {
            project_id: "p1".to_string(),
            project_name: "Demo".to_string(),
            display_path: "C:\\Demo".to_string(),
            cache_bytes: 1_048_576,
            cache_capped: true,
            branch_count: Some(3),
            dirty_count: Some(1),
            safe_actions: Vec::new(),
            updated_s: 1_700_000_000,
            fingerprint: "r:123".to_string(),
        };
        let crec = CloneWarmupRecord {
            path_key: norm_cache_path_key("C:\\Temp\\swarm-work\\c1"),
            display_path: "C:\\Temp\\swarm-work\\c1".to_string(),
            clone_kind: "swarm_clone".to_string(),
            bytes: 4096,
            capped: false,
            is_clean_git: Some(true),
            dirty_count: 0,
            untracked_count: 0,
            safe_to_auto_select: true,
            updated_s: 1_700_000_000,
        };

        save_project_warmup(&fake_atlas_db, &prec);
        save_clone_warmup(&fake_atlas_db, &crec);

        let loaded = load_warmup_cache(&fake_atlas_db);
        assert_eq!(loaded.projects.get("p1").unwrap().cache_bytes, 1_048_576);
        assert!(loaded.projects.get("p1").unwrap().cache_capped);
        assert_eq!(loaded.projects.get("p1").unwrap().fingerprint, "r:123");
        assert_eq!(loaded.clones.get(&crec.path_key).unwrap().bytes, 4096);
        assert!(loaded.clones.get(&crec.path_key).unwrap().safe_to_auto_select);

        let wl = upsert_whitelist_entry(&fake_atlas_db, "C:\\Demo\\target", "Demo target");
        assert_eq!(list_whitelist_entries(&fake_atlas_db).len(), 1);
        delete_whitelist_entry(&fake_atlas_db, &wl.path_key);
        assert!(list_whitelist_entries(&fake_atlas_db).is_empty());

        invalidate_project_warmup(&fake_atlas_db, "p1");
        invalidate_clone_warmup(&fake_atlas_db, "C:\\Temp\\swarm-work\\c1");
        let after = load_warmup_cache(&fake_atlas_db);
        assert!(after.projects.is_empty());
        assert!(after.clones.is_empty());

        close_cache_conn(&fake_atlas_db);
    }
}
