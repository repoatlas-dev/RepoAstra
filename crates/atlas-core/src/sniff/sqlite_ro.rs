use crate::error::{AtlasError, Result};
use crate::model::LocationState;
use crate::platform::probe_location;
use rusqlite::{Connection, OpenFlags};
use std::collections::HashSet;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;

const BUSY_TIMEOUT_MS: u64 = 3000;
const MAX_ATTEMPTS: usize = 3;
const BACKUP_DEADLINE: Duration = Duration::from_secs(5);

/// Gate a SQLite database file AND its `-wal` / `-shm` / `-journal` sidecar files against OneDrive
/// cloud recall and reparse points BEFORE SQLite ever opens them.
pub fn ensure_sqlite_and_sidecars_not_cloud_offline(db_path: &Path) -> Result<()> {
    let main_probe = probe_location(db_path, false);
    if main_probe.is_cloud_placeholder || main_probe.state == LocationState::Offline {
        return Err(AtlasError::Platform(format!(
            "cloud_placeholder: {}",
            db_path.display()
        )));
    }
    if main_probe.is_reparse_point || main_probe.is_symlink_or_junction {
        return Err(AtlasError::InvalidArgument(format!(
            "reparse_point sqlite db refused: {}",
            db_path.display()
        )));
    }
    if main_probe.state != LocationState::Present || main_probe.is_dir {
        return Err(AtlasError::NotFound(format!(
            "sqlite file not present: {}",
            db_path.display()
        )));
    }

    for suffix in ["-wal", "-shm", "-journal"] {
        let sidecar = append_os_suffix(db_path, suffix);
        let sp = probe_location(&sidecar, false);
        if sp.state == LocationState::Missing {
            continue;
        }
        if sp.is_cloud_placeholder || sp.state == LocationState::Offline {
            return Err(AtlasError::Platform(format!(
                "cloud_placeholder sidecar: {}",
                sidecar.display()
            )));
        }
        // Fail closed on inaccessible/unresolved/reparse/directory sidecars.
        if sp.state != LocationState::Present || sp.is_dir || sp.is_reparse_point {
            return Err(AtlasError::Platform(format!(
                "unsafe or inconclusive sqlite sidecar state ({:?}, reparse={}): {}",
                sp.state,
                sp.is_reparse_point,
                sidecar.display()
            )));
        }
    }
    Ok(())
}

fn append_os_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut os = OsString::from(path.as_os_str());
    os.push(suffix);
    PathBuf::from(os)
}

/// Open a live external SQLite database (e.g. `agy` or `Codex`) strictly read-only,
/// respecting WAL (NEVER `immutable=1`, NEVER manually copying `.db/-wal/-shm`, Spec §3.2),
/// gating the DB and `-wal`/`-shm` sidecars against cloud recall (Fixes P1-3!),
/// and stepping Online Backup fallback under a hard wall-clock deadline + `CancellationToken` (Fixes P1-18!).
pub fn read_live_sqlite<T, F>(
    db_path: &Path,
    cancel: &CancellationToken,
    mut query_fn: F,
) -> Result<T>
where
    F: FnMut(&Connection) -> Result<T>,
{
    ensure_sqlite_and_sidecars_not_cloud_offline(db_path)?;

    let mut last_err: Option<AtlasError> = None;

    for attempt in 0..MAX_ATTEMPTS {
        if cancel.is_cancelled() {
            return Err(AtlasError::Cancelled);
        }
        match try_short_read(db_path, &mut query_fn) {
            Ok(val) => return Ok(val),
            Err(err) if is_busy_or_locked(&err) => {
                last_err = Some(err);
                let backoff = Duration::from_millis(50 * (attempt as u64 + 1));
                thread::sleep(backoff);
            }
            Err(err) => return Err(err),
        }
    }

    if cancel.is_cancelled() {
        return Err(AtlasError::Cancelled);
    }

    // Bounded SQLite Online Backup API snapshot under hard wall-clock deadline + cancellation (Fixes P1-18 & Finding 19!).
    tracing::debug!(path = %db_path.display(), "live sqlite busy; attempting bounded SQLite Online Backup snapshot");
    match snapshot_via_bounded_online_backup(db_path, cancel) {
        Ok(mem_conn) => query_fn(&mem_conn),
        Err(AtlasError::Cancelled) => Err(AtlasError::Cancelled),
        Err(backup_err) => {
            if let Some(prev_busy) = last_err {
                Err(AtlasError::Platform(format!(
                    "{backup_err} (after prior busy error: {prev_busy})"
                )))
            } else {
                Err(backup_err)
            }
        }
    }
}

fn try_short_read<T, F>(db_path: &Path, query_fn: &mut F) -> Result<T>
where
    F: FnMut(&Connection) -> Result<T>,
{
    let conn = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.busy_timeout(Duration::from_millis(BUSY_TIMEOUT_MS))?;
    conn.execute_batch("BEGIN DEFERRED;")?;
    let res = query_fn(&conn);
    let _ = conn.execute_batch("COMMIT;");
    res
}

fn snapshot_via_bounded_online_backup(
    db_path: &Path,
    cancel: &CancellationToken,
) -> Result<Connection> {
    let src = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    src.busy_timeout(Duration::from_millis(250))?;
    let mut dst = Connection::open_in_memory()?;
    let deadline = Instant::now() + BACKUP_DEADLINE;

    {
        let backup = rusqlite::backup::Backup::new(&src, &mut dst)?;
        loop {
            if cancel.is_cancelled() {
                return Err(AtlasError::Cancelled);
            }
            if Instant::now() >= deadline {
                return Err(AtlasError::Platform(format!(
                    "live sqlite online backup timed out after {:?} for {}",
                    BACKUP_DEADLINE,
                    db_path.display()
                )));
            }
            match backup.step(100) {
                Ok(rusqlite::backup::StepResult::Done) => break,
                Ok(rusqlite::backup::StepResult::More)
                | Ok(rusqlite::backup::StepResult::Busy)
                | Ok(rusqlite::backup::StepResult::Locked) => {
                    thread::sleep(Duration::from_millis(20));
                }
                Ok(_) => {
                    thread::sleep(Duration::from_millis(20));
                }
                Err(e) => return Err(AtlasError::Sqlite(e)),
            }
        }
    }
    Ok(dst)
}

fn is_busy_or_locked(err: &AtlasError) -> bool {
    matches!(
        err,
        AtlasError::Sqlite(rusqlite::Error::SqliteFailure(e, _))
            if matches!(
                e.code,
                rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked
            )
    )
}

pub fn table_columns(conn: &Connection, table: &str) -> Result<HashSet<String>> {
    if !table.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return Err(AtlasError::InvalidArgument(format!(
            "invalid table name: {table}"
        )));
    }
    let sql = format!("PRAGMA table_info({table})");
    let mut stmt = conn.prepare(&sql)?;
    let cols = stmt
        .query_map([], |r| r.get::<_, String>(1))?
        .collect::<std::result::Result<HashSet<_>, _>>()?;
    Ok(cols)
}
