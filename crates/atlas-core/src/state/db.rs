use crate::error::{AtlasError, Result};
use rusqlite::{Connection, OpenFlags};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const CURRENT_SCHEMA_VERSION: i64 = 2;
/// SQLite `PRAGMA application_id` identifying an Atlas database (`0x41544C53` = ASCII `"ATLS"`).
pub const ATLAS_APPLICATION_ID: i64 = 0x4154_4C53;
/// Minimum safe SQLite runtime version free of the cross-connection WAL-reset defect (3.51.3).
pub const MIN_SAFE_SQLITE_VERSION_NUMBER: i32 = 3_051_003;

const MIGRATION_0001: &str = include_str!("../../migrations/0001_init.sql");

/// Verify that the linked bundled SQLite runtime is at or above the fixed release (3.51.3+).
pub fn assert_safe_sqlite_version() -> Result<()> {
    let ver = rusqlite::version_number();
    if ver < MIN_SAFE_SQLITE_VERSION_NUMBER {
        return Err(AtlasError::Platform(format!(
            "bundled SQLite runtime {} (version_number={}) is below minimum safe version 3.51.3 ({})",
            rusqlite::version(),
            ver,
            MIN_SAFE_SQLITE_VERSION_NUMBER
        )));
    }
    Ok(())
}

/// Returns the default non-synced local app data DB path: `%LOCALAPPDATA%\Atlas\atlas.sqlite`.
pub fn default_db_path() -> PathBuf {
    #[cfg(windows)]
    {
        if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
            return PathBuf::from(local_app_data)
                .join("Atlas")
                .join("atlas.sqlite");
        }
    }
    if let Ok(home) = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")) {
        return PathBuf::from(home).join(".atlas").join("atlas.sqlite");
    }
    PathBuf::from("atlas.sqlite")
}

pub fn now_unix_s() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DbIdentityStatus {
    NewOrEmpty,
    AtlasRecognized {
        needs_app_id_stamp: bool,
        user_version: i64,
    },
}

/// Inspect an ALREADY-OPEN SQLite connection strictly read-only (using ONLY read PRAGMAs &
/// `sqlite_master`) BEFORE any `journal_mode=WAL` or DDL ever runs on that connection! (Fixes Finding 12!)
///
/// Eliminates any close-and-reopen TOCTOU gap between identity verification and WAL activation.
fn inspect_open_conn_identity(conn: &Connection, path: &Path) -> Result<DbIdentityStatus> {
    let app_id: i64 = conn.query_row("PRAGMA application_id;", [], |r| r.get(0))?;
    let user_ver: i64 = conn.query_row("PRAGMA user_version;", [], |r| r.get(0))?;

    if user_ver > CURRENT_SCHEMA_VERSION {
        return Err(AtlasError::UnsupportedSchemaVersion {
            found: user_ver,
            supported: CURRENT_SCHEMA_VERSION,
        });
    }

    let mut stmt = conn.prepare("SELECT name FROM sqlite_master WHERE type = 'table'")?;
    let tables: HashSet<String> = stmt
        .query_map([], |r| r.get::<_, String>(0))?
        .collect::<std::result::Result<HashSet<_>, _>>()?;

    // Complete list of required Atlas tables verified strictly read-only BEFORE WAL or migration (Fixes R3 Finding 12!).
    const REQUIRED_ALL_ATLAS_TABLES: &[&str] = &[
        "meta",
        "scan_roots",
        "scans",
        "scan_leases",
        "locations",
        "location_paths",
        "repositories",
        "checkouts",
        "projects",
        "evidence",
        "evidence_project",
        "project_edges",
        "checkout_obs",
        "repo_obs",
        "triage",
        "tags",
        "plans",
        "action_runs",
        "action_items",
    ];

    let all_tables_present = REQUIRED_ALL_ATLAS_TABLES
        .iter()
        .all(|t| tables.contains(*t));

    // Empty initialized SQLite container (0 tables, user_version=0, app_id=0).
    if app_id == 0 && user_ver == 0 && tables.is_empty() {
        return Ok(DbIdentityStatus::NewOrEmpty);
    }

    if all_tables_present {
        // Verify ALL base columns across ALL 19 Atlas tables strictly read-only BEFORE WAL or migration!
        // (Fixes R4 Finding 12: no partial/incomplete 19-table schema can ever be admitted or stamped v2!)
        const REQUIRED_BASE_COLUMNS: &[(&str, &[&str])] = &[
            ("meta", &["k", "db_revision"]),
            (
                "scan_roots",
                &["id", "path16", "label", "enabled", "follow_symlinks", "max_depth"],
            ),
            ("scans", &["id", "state", "cancel", "scope", "coverage"]),
            ("scan_leases", &["k", "epoch", "owner", "scan_id", "until_s"]),
            (
                "locations",
                &["id", "state", "volume", "fid", "display_path", "observed_s"],
            ),
            ("location_paths", &["path16", "loc"]),
            ("repositories", &["id", "common_loc"]),
            ("checkouts", &["id", "repo", "gitdir", "root"]),
            ("projects", &["id", "name", "kind", "root", "repo", "co"]),
            (
                "evidence",
                &[
                    "id",
                    "source",
                    "native_id",
                    "raw_locator",
                    "loc",
                    "seen_s",
                    "last_scan",
                    "absent_since_s",
                    "meta",
                ],
            ),
            (
                "evidence_project",
                &["e", "p", "basis", "raw_locator", "loc", "last_scan", "absent_since_s"],
            ),
            ("project_edges", &["src", "dst", "kind", "decision"]),
            ("checkout_obs", &["co", "scan", "facts"]),
            ("repo_obs", &["repo", "scan", "facts"]),
            ("triage", &["p", "bucket", "note", "user_revision"]),
            ("tags", &["p", "tag"]),
            ("plans", &["id", "kind", "at_revision", "created_s", "spec"]),
            ("action_runs", &["id", "plan", "state", "created_s"]),
            ("action_items", &["run", "n", "state", "intent", "receipt"]),
        ];

        for &(tbl, cols) in REQUIRED_BASE_COLUMNS {
            let existing = table_columns(conn, tbl)?;
            for &col in cols {
                if !existing.contains(col) {
                    return Err(AtlasError::InvalidArgument(format!(
                        "refusing to open incompatible/incomplete SQLite schema at {} (missing required column {tbl}.{col})",
                        path.display()
                    )));
                }
            }
        }

        if app_id == ATLAS_APPLICATION_ID && user_ver == CURRENT_SCHEMA_VERSION {
            let proj_cols = table_columns(conn, "projects")?;
            let ep_cols = table_columns(conn, "evidence_project")?;
            let v2_cols_ok = proj_cols.contains("git_detected")
                && proj_cols.contains("git_trust")
                && ep_cols.contains("raw_locator_key");
            if !v2_cols_ok {
                return Err(AtlasError::InvalidArgument(format!(
                    "refusing to open corrupt v2 Atlas database at {} (missing v2 columns)",
                    path.display()
                )));
            }
            return Ok(DbIdentityStatus::AtlasRecognized {
                needs_app_id_stamp: false,
                user_version: user_ver,
            });
        }

        if (app_id == ATLAS_APPLICATION_ID || app_id == 0) && user_ver == 1 {
            return Ok(DbIdentityStatus::AtlasRecognized {
                needs_app_id_stamp: app_id == 0,
                user_version: 1,
            });
        }
    }

    Err(AtlasError::InvalidArgument(format!(
        "refusing to open or migrate foreign/incomplete SQLite database at {} (application_id={:#x}, user_version={}, tables={})",
        path.display(),
        app_id,
        user_ver,
        tables.len()
    )))
}

/// Open a read-write SQLite connection configured per Spec §5.2 (WAL, foreign_keys=ON,
/// busy_timeout=3000, synchronous=FULL) validating DB identity ON THE EXACT SAME OPEN CONNECTION
/// BEFORE changing `journal_mode=WAL` or running any migration! (Fixes P1-8 & Finding 12!)
pub fn open_writer_db(path: &Path) -> Result<Connection> {
    assert_safe_sqlite_version()?;
    if let Ok(meta) = std::fs::metadata(path) {
        if meta.is_dir() {
            return Err(AtlasError::InvalidArgument(format!(
                "database path is a directory: {}",
                path.display()
            )));
        }
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }

    let existed = path.exists();
    let flags = if existed {
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX
    } else {
        OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
    };
    let conn = Connection::open_with_flags(path, flags)?;
    conn.busy_timeout(Duration::from_millis(3000))?;

    // CRITICAL: Inspect DB identity strictly read-only on THIS exact open connection BEFORE WAL!
    let status = inspect_open_conn_identity(&conn, path)?;

    configure_connection(&conn, true)?;
    ensure_migrated(&conn, status)?;
    Ok(conn)
}

/// Open a strictly read-only connection to an existing recognized Atlas database.
/// Never creates files, never sets WAL, and never migrates foreign databases.
pub fn open_reader_db(path: &Path) -> Result<Connection> {
    assert_safe_sqlite_version()?;
    let meta = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(AtlasError::NotFound(format!(
                "Atlas database not initialized at {}",
                path.display()
            )));
        }
        Err(e) => return Err(AtlasError::Io(e)),
    };
    if meta.is_dir() {
        return Err(AtlasError::InvalidArgument(format!(
            "database path is a directory: {}",
            path.display()
        )));
    }
    if meta.len() == 0 {
        return Err(AtlasError::NotFound(format!(
            "Atlas database is empty at {}",
            path.display()
        )));
    }

    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.busy_timeout(Duration::from_millis(3000))?;

    // Validate identity ON THIS EXACT OPEN READ-ONLY CONNECTION (ZERO close-and-reopen race!).
    let status = inspect_open_conn_identity(&conn, path)?;
    match status {
        DbIdentityStatus::NewOrEmpty => {
            return Err(AtlasError::NotFound(format!(
                "Atlas database not initialized at {}",
                path.display()
            )));
        }
        DbIdentityStatus::AtlasRecognized { user_version, .. } => {
            if user_version < CURRENT_SCHEMA_VERSION {
                return Err(AtlasError::InvalidArgument(format!(
                    "Atlas database at {} is legacy schema v{user_version} (current v{CURRENT_SCHEMA_VERSION}); run a write command (e.g. `atlas scan`) to migrate it before read-only queries",
                    path.display()
                )));
            }
        }
    }

    configure_connection(&conn, false)?;
    Ok(conn)
}

/// Open an in-memory SQLite database initialized with the current schema (for tests).
pub fn open_memory_db() -> Result<Connection> {
    assert_safe_sqlite_version()?;
    let conn = Connection::open_in_memory()?;
    configure_connection(&conn, true)?;
    ensure_migrated(&conn, DbIdentityStatus::NewOrEmpty)?;
    Ok(conn)
}

pub fn configure_connection(conn: &Connection, is_writer: bool) -> Result<()> {
    conn.busy_timeout(Duration::from_millis(3000))?;
    conn.execute_batch("PRAGMA foreign_keys = ON;")?;
    if is_writer {
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;",
        )?;
    }
    Ok(())
}

fn table_columns(conn: &Connection, table: &str) -> Result<HashSet<String>> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
    let cols: HashSet<String> = stmt
        .query_map([], |r| r.get::<_, String>(1))?
        .collect::<std::result::Result<HashSet<_>, _>>()?;
    Ok(cols)
}

fn table_has_column(conn: &Connection, table: &str, col: &str) -> Result<bool> {
    Ok(table_columns(conn, table)?.contains(col))
}

/// Transactional upgrade from genuine legacy Atlas v1 DB -> v2 schema (Fixes Finding 12!).
fn migrate_v1_to_v2(conn: &Connection) -> Result<()> {
    if !table_has_column(conn, "projects", "git_detected")? {
        conn.execute_batch(
            "ALTER TABLE projects ADD COLUMN git_detected INTEGER NOT NULL DEFAULT 0;",
        )?;
    }
    if !table_has_column(conn, "projects", "git_trust")? {
        conn.execute_batch(
            "ALTER TABLE projects ADD COLUMN git_trust TEXT NOT NULL DEFAULT 'na' CHECK(git_trust IN ('verified','untrusted','unavailable','cloud_offline','na'));",
        )?;
    }
    // Backfill `git_detected`/`git_trust` for existing git/bare projects.
    conn.execute_batch(
        "UPDATE projects SET git_detected = 1, git_trust = 'verified'
         WHERE kind IN ('git','bare') AND git_trust = 'na';",
    )?;

    // Rebuild `evidence_project` with `raw_locator_key` in PRIMARY KEY(e, p, raw_locator_key)
    // and backfill per-binding provenance from `evidence` when migrating from v1!
    let has_rk = table_has_column(conn, "evidence_project", "raw_locator_key")?;
    if !has_rk {
        let has_ep_raw = table_has_column(conn, "evidence_project", "raw_locator")?;
        conn.execute_batch(
            "CREATE TABLE evidence_project_v2(
               e INTEGER NOT NULL REFERENCES evidence,
               p TEXT NOT NULL REFERENCES projects,
               raw_locator_key BLOB NOT NULL DEFAULT X'',
               basis TEXT NOT NULL,
               raw_locator BLOB,
               loc INTEGER REFERENCES locations,
               last_scan TEXT REFERENCES scans,
               absent_since_s INTEGER,
               PRIMARY KEY(e, p, raw_locator_key)
             );",
        )?;
        if has_ep_raw {
            conn.execute_batch(
                "INSERT OR IGNORE INTO evidence_project_v2(e, p, raw_locator_key, basis, raw_locator, loc, last_scan, absent_since_s)
                 SELECT ep.e, ep.p, COALESCE(ep.raw_locator, ev.raw_locator, X''), ep.basis,
                        COALESCE(ep.raw_locator, ev.raw_locator), COALESCE(ep.loc, ev.loc),
                        COALESCE(ep.last_scan, ev.last_scan), COALESCE(ep.absent_since_s, ev.absent_since_s)
                 FROM evidence_project ep
                 LEFT JOIN evidence ev ON ev.id = ep.e;",
            )?;
        } else {
            conn.execute_batch(
                "INSERT OR IGNORE INTO evidence_project_v2(e, p, raw_locator_key, basis, raw_locator, loc, last_scan, absent_since_s)
                 SELECT ep.e, ep.p, COALESCE(ev.raw_locator, X''), ep.basis,
                        ev.raw_locator, ev.loc, ev.last_scan, ev.absent_since_s
                 FROM evidence_project ep
                 LEFT JOIN evidence ev ON ev.id = ep.e;",
            )?;
        }
        conn.execute_batch(
            "DROP TABLE evidence_project;
             ALTER TABLE evidence_project_v2 RENAME TO evidence_project;
             CREATE INDEX IF NOT EXISTS evidence_by_project ON evidence_project(p, e);",
        )?;
    }

    conn.execute_batch(&format!(
        "PRAGMA application_id = {ATLAS_APPLICATION_ID};
         PRAGMA user_version = {CURRENT_SCHEMA_VERSION};"
    ))?;
    Ok(())
}

/// Run schema migrations safely under `BEGIN IMMEDIATE` (re-checking `PRAGMA user_version` inside the write lock).
pub fn ensure_migrated(conn: &Connection, _status: DbIdentityStatus) -> Result<()> {
    conn.execute_batch("BEGIN IMMEDIATE;")?;
    let res = (|| -> Result<()> {
        let ver: i64 = conn.query_row("PRAGMA user_version;", [], |row| row.get(0))?;
        let app_id: i64 = conn.query_row("PRAGMA application_id;", [], |row| row.get(0))?;
        if ver == 0 {
            let table_count: i64 = conn.query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table'",
                [],
                |r| r.get(0),
            )?;
            if table_count != 0 || (app_id != 0 && app_id != ATLAS_APPLICATION_ID) {
                return Err(AtlasError::InvalidArgument(
                    "refusing to migrate non-empty foreign SQLite database".to_string(),
                ));
            }
            conn.execute_batch(MIGRATION_0001)?;
        } else if ver == 1 {
            migrate_v1_to_v2(conn)?;
        } else if ver > CURRENT_SCHEMA_VERSION {
            return Err(AtlasError::UnsupportedSchemaVersion {
                found: ver,
                supported: CURRENT_SCHEMA_VERSION,
            });
        } else if app_id == 0 {
            conn.execute_batch(&format!("PRAGMA application_id = {ATLAS_APPLICATION_ID};"))?;
        }
        Ok(())
    })();

    match res {
        Ok(()) => {
            conn.execute_batch("COMMIT;")?;
            Ok(())
        }
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK;");
            Err(e)
        }
    }
}
