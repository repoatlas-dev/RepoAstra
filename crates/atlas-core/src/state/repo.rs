use crate::error::{AtlasError, Result};
use crate::model::{
    EdgeDetail, EvidenceDetail, FileIdentity, LocationState, ProjectDetail, ProjectFilter,
    ProjectKind, ProjectListResponse, ProjectRow, ScanRoot, TriagePatch, TriageState,
};
use crate::platform::path::utf16le_bytes_to_string;
use crate::state::lease::get_active_scan_id;
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct LocationInput {
    pub path16: Vec<u8>,
    pub display_path: String,
    pub state: LocationState,
    pub identity: Option<FileIdentity>,
    pub observed_s: i64,
}

#[derive(Debug, Clone)]
pub struct ProjectUpsert {
    pub name: String,
    pub kind: ProjectKind,
    pub git_detected: bool,
    pub git_trust: String,
    pub root_loc: Option<i64>,
    pub repo_id: Option<i64>,
    pub co_id: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct EvidenceUpsert {
    pub source: String,
    pub native_id: Vec<u8>,
    pub raw_locator: Option<Vec<u8>>,
    pub loc_id: Option<i64>,
    pub seen_s: i64,
    pub last_scan: String,
    pub meta_json: String,
}

#[derive(Debug, Clone)]
pub enum TriageUpdateOutcome {
    Updated {
        triage: TriageState,
        db_revision: i64,
    },
    Conflict {
        current: TriageState,
    },
}

#[derive(Debug, Clone)]
pub struct ProjectPlanRow {
    pub project_id: String,
    pub name: String,
    pub kind: ProjectKind,
    pub git_detected: bool,
    pub git_trust: String,
    pub display_path: String,
    pub location_state: Option<LocationState>,
    /// Persisted Win32 `(volume, fid)` recorded at scan time (Fixes Finding 8 & R3 #8!).
    pub persisted_root_identity: Option<FileIdentity>,
    pub persisted_common_identity: Option<FileIdentity>,
    pub persisted_gitdir_identity: Option<FileIdentity>,
    pub repo_id: Option<i64>,
    pub checkout_id: Option<i64>,
    pub common_dir_path: Option<String>,
    pub gitdir_path: Option<String>,
    pub is_worktree: bool,
    pub is_submodule: bool,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PlanRecord {
    pub id: String,
    pub kind: String,
    pub at_revision: i64,
    pub created_s: i64,
    pub spec: String,
    pub run_state: Option<String>,
    pub run_id: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ActionRunRecord {
    pub id: String,
    pub plan: String,
    pub state: String,
    pub created_s: i64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ActionItemRecord {
    pub run: String,
    pub n: i64,
    pub state: String,
    pub intent: serde_json::Value,
    pub receipt: Option<serde_json::Value>,
}

pub fn get_db_revision(conn: &Connection) -> Result<i64> {
    let rev: i64 = conn.query_row("SELECT db_revision FROM meta WHERE k = 1", [], |r| r.get(0))?;
    Ok(rev)
}

pub fn bump_db_revision(tx: &Transaction<'_>) -> Result<i64> {
    let rev: i64 = tx.query_row(
        "UPDATE meta SET db_revision = db_revision + 1 WHERE k = 1 RETURNING db_revision",
        [],
        |r| r.get(0),
    )?;
    Ok(rev)
}

pub fn add_scan_root(
    tx: &Transaction<'_>,
    path16: &[u8],
    label: &str,
    follow_symlinks: bool,
    max_depth: i64,
) -> Result<(i64, bool)> {
    let existing: Option<i64> = tx
        .query_row(
            "SELECT id FROM scan_roots WHERE path16 = ?1",
            params![path16],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(id) = existing {
        tx.execute(
            "UPDATE scan_roots SET label = ?1, enabled = 1, follow_symlinks = ?2, max_depth = ?3 WHERE id = ?4",
            params![label, i64::from(follow_symlinks), max_depth, id],
        )?;
        return Ok((id, true));
    }
    tx.execute(
        "INSERT INTO scan_roots(path16, label, enabled, follow_symlinks, max_depth) VALUES(?1, ?2, 1, ?3, ?4)",
        params![path16, label, i64::from(follow_symlinks), max_depth],
    )?;
    Ok((tx.last_insert_rowid(), true))
}

pub fn remove_scan_root(tx: &Transaction<'_>, id: i64) -> Result<bool> {
    let changed = tx.execute("DELETE FROM scan_roots WHERE id = ?1", params![id])?;
    Ok(changed > 0)
}

pub fn list_scan_roots(conn: &Connection) -> Result<Vec<ScanRoot>> {
    let mut stmt = conn.prepare(
        "SELECT id, path16, label, enabled, follow_symlinks, max_depth FROM scan_roots ORDER BY id ASC",
    )?;
    let rows = stmt
        .query_map([], |r| {
            let path16: Vec<u8> = r.get(1)?;
            let path_display = utf16le_bytes_to_string(&path16);
            Ok(ScanRoot {
                id: r.get(0)?,
                path_display,
                path16,
                label: r.get(2)?,
                enabled: r.get::<_, i64>(3)? != 0,
                follow_symlinks: r.get::<_, i64>(4)? != 0,
                max_depth: r.get(5)?,
            })
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    Ok(rows)
}

/// Upsert a physical `locations` row and bind `location_paths(path16 -> loc)`.
///
/// Identity invariant (Spec §3.3):
/// - Present locations are deduplicated by `(volume[8], fid[16])`.
/// - If `path16` previously pointed to a different physical `(volume, fid)`, a new `locations` row
///   is created and `location_paths` is rebound to the new row, while historical `evidence` rows
///   preserve their original `loc` foreign key.
/// - Returns `(location_id, mutated)` where `mutated` is false for pure timestamp refreshes.
pub fn upsert_location(tx: &Transaction<'_>, input: &LocationInput) -> Result<(i64, bool)> {
    let path_existing_loc: Option<i64> = tx
        .query_row(
            "SELECT loc FROM location_paths WHERE path16 = ?1",
            params![input.path16],
            |r| r.get(0),
        )
        .optional()?;

    if let Some(identity) = input.identity {
        // Look up existing location by physical (volume, fid).
        let by_id: Option<(i64, String, String)> = tx
            .query_row(
                "SELECT id, state, display_path FROM locations WHERE volume = ?1 AND fid = ?2",
                params![identity.volume.as_slice(), identity.fid.as_slice()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;

        let (loc_id, mut mutated) = if let Some((id, prev_state, prev_display)) = by_id {
            let new_state = input.state.as_str();
            let state_changed = prev_state != new_state
                || (prev_display.is_empty() && !input.display_path.is_empty());
            let next_display = if prev_display.is_empty() {
                input.display_path.as_str()
            } else {
                prev_display.as_str()
            };
            tx.execute(
                "UPDATE locations SET state = ?1, display_path = ?2, observed_s = ?3 WHERE id = ?4",
                params![new_state, next_display, input.observed_s, id],
            )?;
            (id, state_changed)
        } else {
            tx.execute(
                "INSERT INTO locations(state, volume, fid, display_path, observed_s)
                 VALUES(?1, ?2, ?3, ?4, ?5)",
                params![
                    input.state.as_str(),
                    identity.volume.as_slice(),
                    identity.fid.as_slice(),
                    input.display_path,
                    input.observed_s
                ],
            )?;
            (tx.last_insert_rowid(), true)
        };

        if path_existing_loc != Some(loc_id) {
            tx.execute(
                "INSERT INTO location_paths(path16, loc) VALUES(?1, ?2)
                 ON CONFLICT(path16) DO UPDATE SET loc = excluded.loc",
                params![input.path16, loc_id],
            )?;
            mutated = true;
        }
        return Ok((loc_id, mutated));
    }

    // No physical identity (missing / offline / inaccessible / unresolved).
    if let Some(existing_id) = path_existing_loc {
        let (prev_state, prev_display): (String, String) = tx.query_row(
            "SELECT state, display_path FROM locations WHERE id = ?1",
            params![existing_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let new_state = input.state.as_str();
        let mutated = prev_state != new_state
            || (prev_display.is_empty() && !input.display_path.is_empty());
        let next_display = if prev_display.is_empty() {
            input.display_path.as_str()
        } else {
            prev_display.as_str()
        };
        tx.execute(
            "UPDATE locations SET state = ?1, display_path = ?2, observed_s = ?3 WHERE id = ?4",
            params![new_state, next_display, input.observed_s, existing_id],
        )?;
        return Ok((existing_id, mutated));
    }

    tx.execute(
        "INSERT INTO locations(state, volume, fid, display_path, observed_s)
         VALUES(?1, NULL, NULL, ?2, ?3)",
        params![input.state.as_str(), input.display_path, input.observed_s],
    )?;
    let loc_id = tx.last_insert_rowid();
    tx.execute(
        "INSERT INTO location_paths(path16, loc) VALUES(?1, ?2)",
        params![input.path16, loc_id],
    )?;
    Ok((loc_id, true))
}

pub fn upsert_repository(tx: &Transaction<'_>, common_loc: i64) -> Result<(i64, bool)> {
    if let Some(id) = tx
        .query_row(
            "SELECT id FROM repositories WHERE common_loc = ?1",
            params![common_loc],
            |r| r.get(0),
        )
        .optional()?
    {
        return Ok((id, false));
    }
    tx.execute(
        "INSERT INTO repositories(common_loc) VALUES(?1)",
        params![common_loc],
    )?;
    Ok((tx.last_insert_rowid(), true))
}

pub fn upsert_checkout(
    tx: &Transaction<'_>,
    repo_id: i64,
    gitdir_loc: i64,
    root_loc: i64,
) -> Result<(i64, bool)> {
    if let Some((id, prev_repo, prev_root)) = tx
        .query_row(
            "SELECT id, repo, root FROM checkouts WHERE gitdir = ?1",
            params![gitdir_loc],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?)),
        )
        .optional()?
    {
        if prev_repo != repo_id || prev_root != root_loc {
            tx.execute(
                "UPDATE checkouts SET repo = ?1, root = ?2 WHERE id = ?3",
                params![repo_id, root_loc, id],
            )?;
            return Ok((id, true));
        }
        return Ok((id, false));
    }
    tx.execute(
        "INSERT INTO checkouts(repo, gitdir, root) VALUES(?1, ?2, ?3)",
        params![repo_id, gitdir_loc, root_loc],
    )?;
    Ok((tx.last_insert_rowid(), true))
}

/// Idempotently upsert a `projects` row, preserving existing UUID across re-scans.
/// Also handles promotion of an existing non-git/ghost row at the same `root_loc` if it is now
/// verified as a git checkout (preserving user `triage`, `tags`, and `evidence_project` links).
pub fn upsert_project(tx: &Transaction<'_>, input: &ProjectUpsert) -> Result<(String, bool)> {
    let git_det_i = i64::from(input.git_detected);

    // 1. Exact lookup by checkout id
    if let Some(co_id) = input.co_id {
        if let Some((id, prev_name, prev_kind, prev_gd, prev_gt, prev_root, prev_repo)) = tx
            .query_row(
                "SELECT id, name, kind, git_detected, git_trust, root, repo FROM projects WHERE co = ?1",
                params![co_id],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, i64>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, Option<i64>>(5)?,
                        r.get::<_, Option<i64>>(6)?,
                    ))
                },
            )
            .optional()?
        {
            let changed = prev_name != input.name
                || prev_kind != input.kind.as_str()
                || prev_gd != git_det_i
                || prev_gt != input.git_trust
                || prev_root != input.root_loc
                || prev_repo != input.repo_id;
            if changed {
                tx.execute(
                    "UPDATE projects SET name = ?1, kind = ?2, git_detected = ?3, git_trust = ?4, root = ?5, repo = ?6 WHERE id = ?7",
                    params![input.name, input.kind.as_str(), git_det_i, input.git_trust, input.root_loc, input.repo_id, id],
                )?;
            }
            return Ok((id, changed));
        }

        // Promote an existing unverified non-git project at the same `root_loc` in place.
        if let Some(root_loc) = input.root_loc {
            if let Some(existing_id) = tx
                .query_row(
                    "SELECT id FROM projects WHERE root = ?1 AND repo IS NULL AND co IS NULL",
                    params![root_loc],
                    |r| r.get::<_, String>(0),
                )
                .optional()?
            {
                tx.execute(
                    "UPDATE projects SET name = ?1, kind = ?2, git_detected = ?3, git_trust = ?4, repo = ?5, co = ?6 WHERE id = ?7",
                    params![
                        input.name,
                        input.kind.as_str(),
                        git_det_i,
                        input.git_trust,
                        input.repo_id,
                        co_id,
                        existing_id
                    ],
                )?;
                return Ok((existing_id, true));
            }
        }
    } else if let Some(repo_id) = input.repo_id {
        // 2. Bare repo lookup
        if let Some((id, prev_name, prev_kind, prev_gd, prev_gt, prev_root)) = tx
            .query_row(
                "SELECT id, name, kind, git_detected, git_trust, root FROM projects WHERE repo = ?1 AND co IS NULL",
                params![repo_id],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, i64>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, Option<i64>>(5)?,
                    ))
                },
            )
            .optional()?
        {
            let changed = prev_name != input.name
                || prev_kind != input.kind.as_str()
                || prev_gd != git_det_i
                || prev_gt != input.git_trust
                || prev_root != input.root_loc;
            if changed {
                tx.execute(
                    "UPDATE projects SET name = ?1, kind = ?2, git_detected = ?3, git_trust = ?4, root = ?5 WHERE id = ?6",
                    params![input.name, input.kind.as_str(), git_det_i, input.git_trust, input.root_loc, id],
                )?;
            }
            return Ok((id, changed));
        }
    } else if let Some(root_loc) = input.root_loc {
        // 3. Non-git directory or ghost lookup by root location
        if let Some((id, prev_name, prev_kind, prev_gd, prev_gt)) = tx
            .query_row(
                "SELECT id, name, kind, git_detected, git_trust FROM projects WHERE root = ?1 AND repo IS NULL AND co IS NULL",
                params![root_loc],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, i64>(3)?,
                        r.get::<_, String>(4)?,
                    ))
                },
            )
            .optional()?
        {
            let changed = prev_name != input.name
                || prev_kind != input.kind.as_str()
                || prev_gd != git_det_i
                || prev_gt != input.git_trust;
            if changed {
                tx.execute(
                    "UPDATE projects SET name = ?1, kind = ?2, git_detected = ?3, git_trust = ?4 WHERE id = ?5",
                    params![input.name, input.kind.as_str(), git_det_i, input.git_trust, id],
                )?;
            }
            return Ok((id, changed));
        }
        // Check if an existing project occupies this exact root location; ALWAYS persist trust
        // downgrades (e.g. `verified` -> `untrusted` / `unavailable` / `cloud_offline`, Fixes Finding 8!).
        if let Some((existing_id, prev_name, prev_kind, prev_gd, prev_gt, prev_repo, prev_co)) = tx
            .query_row(
                "SELECT id, name, kind, git_detected, git_trust, repo, co FROM projects WHERE root = ?1 LIMIT 1",
                params![root_loc],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, i64>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, Option<i64>>(5)?,
                        r.get::<_, Option<i64>>(6)?,
                    ))
                },
            )
            .optional()?
        {
            let trust_downgrade = input.git_trust != "na" && prev_gt != input.git_trust;
            let changed = prev_name != input.name
                || prev_kind != input.kind.as_str()
                || prev_gd != git_det_i
                || trust_downgrade
                || prev_repo != input.repo_id
                || prev_co != input.co_id;
            if changed {
                tx.execute(
                    "UPDATE projects
                     SET name = ?1, kind = ?2, git_detected = ?3, git_trust = ?4, repo = ?5, co = ?6
                     WHERE id = ?7",
                    params![
                        input.name,
                        input.kind.as_str(),
                        git_det_i,
                        input.git_trust,
                        input.repo_id,
                        input.co_id,
                        existing_id
                    ],
                )?;
            }
            return Ok((existing_id, changed));
        }
    }

    let id = Uuid::new_v4().to_string();
    tx.execute(
        "INSERT INTO projects(id, name, kind, git_detected, git_trust, root, repo, co) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            id,
            input.name,
            input.kind.as_str(),
            git_det_i,
            input.git_trust,
            input.root_loc,
            input.repo_id,
            input.co_id
        ],
    )?;
    Ok((id, true))
}

/// Upsert the source-level `evidence` record once per `(source, native_id)` (Fixes P1-13).
/// Per-project locator & physical location provenance lives in `evidence_project` so multi-workspace
/// conversations NEVER overwrite their own `raw_locator`/`loc` or spuriously bump `db_revision`!
pub fn upsert_evidence(tx: &Transaction<'_>, input: &EvidenceUpsert) -> Result<(i64, bool)> {
    let existing: Option<(i64, Option<i64>, String)> = tx
        .query_row(
            "SELECT id, absent_since_s, meta FROM evidence WHERE source = ?1 AND native_id = ?2",
            params![input.source, input.native_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;

    if let Some((id, prev_absent, prev_meta)) = existing {
        // Keep historical `raw_locator` / `loc` stable on `evidence` if already populated;
        // per-project binding lives in `evidence_project`!
        let changed = prev_absent.is_some() || prev_meta != input.meta_json;
        tx.execute(
            "UPDATE evidence
             SET seen_s = MAX(seen_s, ?1), last_scan = ?2, absent_since_s = NULL, meta = ?3
             WHERE id = ?4",
            params![input.seen_s, input.last_scan, input.meta_json, id],
        )?;
        return Ok((id, changed));
    }

    tx.execute(
        "INSERT INTO evidence(source, native_id, raw_locator, loc, seen_s, last_scan, absent_since_s, meta)
         VALUES(?1, ?2, ?3, ?4, ?5, ?6, NULL, ?7)",
        params![
            input.source,
            input.native_id,
            input.raw_locator,
            input.loc_id,
            input.seen_s,
            input.last_scan,
            input.meta_json
        ],
    )?;
    Ok((tx.last_insert_rowid(), true))
}

/// Link an `evidence` record to a `project` storing per-binding `(raw_locator_key, basis, raw_locator, loc, last_scan)`
/// so multi-workspace sessions AND distinct subdirectory locators in the same checkout preserve
/// independent provenance without overwriting each other or churning `db_revision` (Fixes P1-13 & Finding 15!).
pub fn link_evidence_project(
    tx: &Transaction<'_>,
    evidence_id: i64,
    project_id: &str,
    basis: &str,
    raw_locator: Option<&[u8]>,
    loc_id: Option<i64>,
    scan_id: &str,
) -> Result<bool> {
    let raw_key: &[u8] = raw_locator.unwrap_or(&[]);
    let prev: Option<(String, Option<Vec<u8>>, Option<i64>, Option<i64>)> = tx
        .query_row(
            "SELECT basis, raw_locator, loc, absent_since_s
             FROM evidence_project
             WHERE e = ?1 AND p = ?2 AND raw_locator_key = ?3",
            params![evidence_id, project_id, raw_key],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?;

    if let Some((pb, pr, pl, pa)) = prev {
        let changed = pb != basis
            || pr.as_deref() != raw_locator
            || pl != loc_id
            || pa.is_some();
        tx.execute(
            "UPDATE evidence_project
             SET basis = ?1, raw_locator = ?2, loc = ?3, last_scan = ?4, absent_since_s = NULL
             WHERE e = ?5 AND p = ?6 AND raw_locator_key = ?7",
            params![basis, raw_locator, loc_id, scan_id, evidence_id, project_id, raw_key],
        )?;
        return Ok(changed);
    }

    tx.execute(
        "INSERT INTO evidence_project(e, p, raw_locator_key, basis, raw_locator, loc, last_scan, absent_since_s)
         VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL)",
        params![evidence_id, project_id, raw_key, basis, raw_locator, loc_id, scan_id],
    )?;
    Ok(true)
}

/// Mark previously observed evidence & bindings from `source` as absent ONLY when:
/// 1. `scans.cancel == 0` is rechecked inside this write transaction (Fixes P1-12);
/// 2. `source` positively completed full enumeration for the matching scope.
///
/// When `scoped_root_path16s` is `Some(roots)` (used for `disk`), ONLY evidence whose location
/// `path16` matches or lies strictly inside a positively completed root using **exact-case native
/// UTF-16 components** is eligible (preserves case-sensitive sibling dirs, Fixes Finding 14!).
/// Counts BOTH `evidence` AND `evidence_project` absence mutations so binding-only removals always
/// advance `meta.db_revision` (Fixes Finding 15!).
pub fn mark_source_absent_evidence(
    tx: &Transaction<'_>,
    source: &str,
    scan_id: &str,
    now_s: i64,
    scoped_root_path16s: Option<&[Vec<u8>]>,
) -> Result<usize> {
    let cancelled: i64 = tx
        .query_row(
            "SELECT cancel FROM scans WHERE id = ?1",
            params![scan_id],
            |r| r.get(0),
        )
        .optional()?
        .unwrap_or(1);
    if cancelled != 0 {
        return Ok(0);
    }

    if let Some(root_p16s) = scoped_root_path16s {
        if root_p16s.is_empty() {
            return Ok(0);
        }
        // Scope disk absence strictly to each evidence record's OWN native_id (exact UTF-16LE `path16`
        // recorded by DiskWalker — NEVER joining `location_paths` aliases and NEVER decoding UTF-16LE as UTF-8!
        // Fixes R4 Finding 14 regression!).
        let mut stmt = tx.prepare(
            "SELECT e.id, e.native_id
             FROM evidence e
             WHERE e.source = ?1 AND (e.last_scan IS NULL OR e.last_scan <> ?2) AND e.absent_since_s IS NULL",
        )?;
        let candidates: Vec<(i64, Vec<u8>)> = stmt
            .query_map(params![source, scan_id], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        drop(stmt);

        let mut total = 0usize;
        for (eid, cand_p16) in candidates {
            let under_complete_root = root_p16s.iter().any(|rp16| {
                crate::platform::path::is_same_or_inside_exact_case_u16(&cand_p16, rp16)
            });
            if under_complete_root {
                total += tx.execute(
                    "UPDATE evidence SET absent_since_s = ?1 WHERE id = ?2 AND absent_since_s IS NULL",
                    params![now_s, eid],
                )?;
                total += tx.execute(
                    "UPDATE evidence_project SET absent_since_s = ?1 WHERE e = ?2 AND absent_since_s IS NULL",
                    params![now_s, eid],
                )?;
            }
        }
        return Ok(total);
    }

    let changed_ev = tx.execute(
        "UPDATE evidence
         SET absent_since_s = ?1
         WHERE source = ?2 AND (last_scan IS NULL OR last_scan <> ?3) AND absent_since_s IS NULL",
        params![now_s, source, scan_id],
    )?;
    let changed_ep = tx.execute(
        "UPDATE evidence_project
         SET absent_since_s = ?1
         WHERE e IN (SELECT id FROM evidence WHERE source = ?2)
           AND (last_scan IS NULL OR last_scan <> ?3)
           AND absent_since_s IS NULL",
        params![now_s, source, scan_id],
    )?;
    Ok(changed_ev + changed_ep)
}

pub fn upsert_repo_obs(
    tx: &Transaction<'_>,
    repo_id: i64,
    scan_id: &str,
    facts_json: &str,
) -> Result<bool> {
    let prev: Option<String> = tx
        .query_row(
            "SELECT facts FROM repo_obs WHERE repo = ?1",
            params![repo_id],
            |r| r.get(0),
        )
        .optional()?;
    let changed = prev.as_deref() != Some(facts_json);
    tx.execute(
        "INSERT INTO repo_obs(repo, scan, facts) VALUES(?1, ?2, ?3)
         ON CONFLICT(repo) DO UPDATE SET scan = excluded.scan, facts = excluded.facts",
        params![repo_id, scan_id, facts_json],
    )?;
    Ok(changed)
}

pub fn upsert_checkout_obs(
    tx: &Transaction<'_>,
    co_id: i64,
    scan_id: &str,
    facts_json: &str,
) -> Result<bool> {
    let prev: Option<String> = tx
        .query_row(
            "SELECT facts FROM checkout_obs WHERE co = ?1",
            params![co_id],
            |r| r.get(0),
        )
        .optional()?;
    let changed = prev.as_deref() != Some(facts_json);
    tx.execute(
        "INSERT INTO checkout_obs(co, scan, facts) VALUES(?1, ?2, ?3)
         ON CONFLICT(co) DO UPDATE SET scan = excluded.scan, facts = excluded.facts",
        params![co_id, scan_id, facts_json],
    )?;
    Ok(changed)
}

pub fn upsert_project_edge(
    tx: &Transaction<'_>,
    src: &str,
    dst: &str,
    kind: &str,
) -> Result<bool> {
    if src == dst {
        return Ok(false);
    }
    let changed = tx.execute(
        "INSERT OR IGNORE INTO project_edges(src, dst, kind, decision) VALUES(?1, ?2, ?3, 'candidate')",
        params![src, dst, kind],
    )?;
    Ok(changed > 0)
}

/// CAS update of a project's triage state (`bucket`, `note`, `tags`) guarded by `expected_user_revision`.
/// Never overwritten by background scans (Spec §5.1).
pub fn update_triage(
    conn: &mut Connection,
    project_id: &str,
    expected_user_revision: i64,
    patch: &TriagePatch,
) -> Result<TriageUpdateOutcome> {
    if let Some(Some(b)) = patch.bucket {
        if !(1..=6).contains(&b) {
            return Err(AtlasError::InvalidArgument(format!(
                "bucket must be between 1 and 6, got {b}"
            )));
        }
    }

    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;

    let exists: Option<i64> = tx
        .query_row(
            "SELECT 1 FROM projects WHERE id = ?1",
            params![project_id],
            |r| r.get(0),
        )
        .optional()?;
    if exists.is_none() {
        tx.rollback()?;
        return Err(AtlasError::NotFound(format!("project {project_id}")));
    }

    let current_row: Option<(Option<i64>, String, i64)> = tx
        .query_row(
            "SELECT bucket, note, user_revision FROM triage WHERE p = ?1",
            params![project_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;

    let existed = current_row.is_some();
    let (curr_bucket, curr_note, curr_rev) = match current_row {
        Some(row) => row,
        None => (None, String::new(), 0),
    };

    if curr_rev != expected_user_revision {
        let tags = load_tags(&tx, project_id)?;
        tx.rollback()?;
        return Ok(TriageUpdateOutcome::Conflict {
            current: TriageState {
                bucket: curr_bucket,
                note: curr_note,
                tags,
                user_revision: curr_rev,
            },
        });
    }

    let next_bucket = match patch.bucket {
        Some(b) => b,
        None => curr_bucket,
    };
    let next_note = match &patch.note {
        Some(n) => n.clone(),
        None => curr_note.clone(),
    };
    let next_rev = curr_rev + 1;

    if !existed {
        tx.execute(
            "INSERT INTO triage(p, bucket, note, user_revision) VALUES(?1, ?2, ?3, ?4)",
            params![project_id, next_bucket, next_note, next_rev],
        )?;
    } else {
        let changed = tx.execute(
            "UPDATE triage
             SET bucket = ?1, note = ?2, user_revision = user_revision + 1
             WHERE p = ?3 AND user_revision = ?4",
            params![next_bucket, next_note, project_id, expected_user_revision],
        )?;
        if changed == 0 {
            let tags = load_tags(&tx, project_id)?;
            tx.rollback()?;
            return Ok(TriageUpdateOutcome::Conflict {
                current: TriageState {
                    bucket: curr_bucket,
                    note: curr_note,
                    tags,
                    user_revision: curr_rev,
                },
            });
        }
    }

    for tag in &patch.add_tags {
        let trimmed = tag.trim();
        if !trimmed.is_empty() {
            tx.execute(
                "INSERT OR IGNORE INTO tags(p, tag) VALUES(?1, ?2)",
                params![project_id, trimmed],
            )?;
        }
    }
    for tag in &patch.remove_tags {
        tx.execute(
            "DELETE FROM tags WHERE p = ?1 AND tag = ?2",
            params![project_id, tag.trim()],
        )?;
    }

    let tags = load_tags(&tx, project_id)?;
    let db_revision = bump_db_revision(&tx)?;
    tx.commit()?;

    Ok(TriageUpdateOutcome::Updated {
        triage: TriageState {
            bucket: next_bucket,
            note: next_note,
            tags,
            user_revision: next_rev,
        },
        db_revision,
    })
}

fn load_tags(conn: &Connection, project_id: &str) -> Result<Vec<String>> {
    let mut stmt = conn.prepare("SELECT tag FROM tags WHERE p = ?1 ORDER BY tag ASC")?;
    let rows = stmt
        .query_map(params![project_id], |r| r.get::<_, String>(0))?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    Ok(rows)
}

/// Read project list in a single consistent read snapshot (`db_revision` + rows).
pub fn list_projects(conn: &Connection, filter: &ProjectFilter) -> Result<ProjectListResponse> {
    conn.execute_batch("BEGIN DEFERRED;")?;
    let res = (|| -> Result<ProjectListResponse> {
        let db_revision = get_db_revision(conn)?;
        let active_scan = get_active_scan_id(conn)?;

        let mut stmt = conn.prepare(
            "SELECT
                p.id, p.name, p.kind, p.git_detected, p.git_trust, p.root, p.repo, p.co,
                l.state, l.display_path,
                t.bucket, t.note, t.user_revision,
                ro.facts, co_obs.facts
             FROM projects p
             LEFT JOIN locations l ON l.id = p.root
             LEFT JOIN triage t ON t.p = p.id
             LEFT JOIN repo_obs ro ON ro.repo = p.repo
             LEFT JOIN checkout_obs co_obs ON co_obs.co = p.co
             ORDER BY p.name COLLATE NOCASE ASC, p.id ASC",
        )?;

        // Preload evidence counts, sources, and last_seen per project using COUNT(DISTINCT e).
        let mut ev_map: BTreeMap<String, (i64, BTreeSet<String>, Option<i64>)> = BTreeMap::new();
        {
            let mut ev_stmt = conn.prepare(
                "SELECT ep.p, e.id, e.source, e.seen_s
                 FROM evidence_project ep
                 JOIN evidence e ON e.id = ep.e
                 WHERE e.absent_since_s IS NULL AND ep.absent_since_s IS NULL",
            )?;
            let mut seen_ids: BTreeMap<String, BTreeSet<i64>> = BTreeMap::new();
            let ev_rows = ev_stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, i64>(3)?,
                ))
            })?;
            for row in ev_rows {
                let (pid, eid, src, seen_s) = row?;
                let id_set = seen_ids.entry(pid.clone()).or_default();
                let is_new = id_set.insert(eid);
                let entry = ev_map.entry(pid).or_insert((0, BTreeSet::new(), None));
                if is_new {
                    entry.0 += 1;
                }
                entry.1.insert(src);
                entry.2 = Some(entry.2.map_or(seen_s, |prev| prev.max(seen_s)));
            }
        }

        // Preload tags per project.
        let mut tags_map: BTreeMap<String, Vec<String>> = BTreeMap::new();
        {
            let mut t_stmt = conn.prepare("SELECT p, tag FROM tags ORDER BY tag ASC")?;
            let t_rows = t_stmt.query_map([], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })?;
            for row in t_rows {
                let (pid, tag) = row?;
                tags_map.entry(pid).or_default().push(tag);
            }
        }

        // Preload candidate edge counts per project.
        let mut edge_counts: BTreeMap<String, i64> = BTreeMap::new();
        {
            let mut e_stmt = conn.prepare(
                "SELECT src, dst FROM project_edges WHERE decision = 'candidate'",
            )?;
            let e_rows = e_stmt.query_map([], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })?;
            for row in e_rows {
                let (src, dst) = row?;
                *edge_counts.entry(src).or_insert(0) += 1;
                *edge_counts.entry(dst).or_insert(0) += 1;
            }
        }

        let mut all_rows = Vec::new();
        let raw_rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, Option<i64>>(5)?,
                r.get::<_, Option<i64>>(6)?,
                r.get::<_, Option<i64>>(7)?,
                r.get::<_, Option<String>>(8)?,
                r.get::<_, Option<String>>(9)?,
                r.get::<_, Option<i64>>(10)?,
                r.get::<_, Option<String>>(11)?,
                r.get::<_, Option<i64>>(12)?,
                r.get::<_, Option<String>>(13)?,
                r.get::<_, Option<String>>(14)?,
            ))
        })?;

        for row in raw_rows {
            let (
                id,
                name,
                kind_s,
                git_detected_i,
                git_trust,
                root_id,
                repo_id,
                co_id,
                loc_state,
                display_path,
                bucket,
                note,
                user_rev,
                repo_facts_s,
                co_facts_s,
            ) = row?;
            let kind = ProjectKind::from_db(&kind_s);
            let repo_facts: Option<serde_json::Value> = repo_facts_s
                .as_deref()
                .and_then(|s| serde_json::from_str(s).ok());
            let co_facts: Option<serde_json::Value> = co_facts_s
                .as_deref()
                .and_then(|s| serde_json::from_str(s).ok());

            let origin_url_norm = repo_facts
                .as_ref()
                .and_then(|v| v.get("origin_url_norm"))
                .and_then(|v| v.as_str())
                .map(ToOwned::to_owned);
            let is_worktree = co_facts
                .as_ref()
                .and_then(|v| v.get("is_linked_worktree"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let is_submodule = co_facts
                .as_ref()
                .and_then(|v| v.get("is_submodule"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false);

            let (ev_count, sources_set, last_seen_s) = ev_map
                .remove(&id)
                .unwrap_or((0, BTreeSet::new(), None));
            let sources: Vec<String> = sources_set.into_iter().collect();
            let tags = tags_map.remove(&id).unwrap_or_default();
            let candidate_edge_count = edge_counts.get(&id).copied().unwrap_or(0);

            let proj_row = ProjectRow {
                id,
                name,
                kind,
                git_detected: git_detected_i != 0,
                git_trust,
                location_id: root_id,
                location_state: loc_state.as_deref().map(LocationState::from_db),
                display_path: display_path.unwrap_or_default(),
                repo_id,
                checkout_id: co_id,
                is_worktree,
                is_submodule,
                origin_url_norm,
                sources,
                distinct_evidence_count: ev_count,
                last_seen_s,
                triage: TriageState {
                    bucket,
                    note: note.unwrap_or_default(),
                    tags,
                    user_revision: user_rev.unwrap_or(0),
                },
                candidate_edge_count,
            };

            if matches_filter(&proj_row, filter) {
                all_rows.push(proj_row);
            }
        }

        let total = all_rows.len();
        let offset = filter.offset.unwrap_or(0);
        let rows: Vec<ProjectRow> = match filter.limit {
            Some(lim) => all_rows.into_iter().skip(offset).take(lim).collect(),
            None => all_rows.into_iter().skip(offset).collect(),
        };

        Ok(ProjectListResponse {
            rows,
            db_revision: db_revision.to_string(),
            active_scan,
            total,
        })
    })();
    let _ = conn.execute_batch("COMMIT;");
    res
}

fn matches_filter(row: &ProjectRow, filter: &ProjectFilter) -> bool {
    if let Some(k) = filter.kind {
        if row.kind != k {
            return false;
        }
    }
    if let Some(src) = &filter.source {
        if !row.sources.iter().any(|s| s == src) {
            return false;
        }
    }
    if let Some(b_filter) = filter.bucket {
        if row.triage.bucket != b_filter {
            return false;
        }
    }
    if let Some(q) = &filter.search {
        let q_low = q.to_lowercase();
        if !row.name.to_lowercase().contains(&q_low)
            && !row.display_path.to_lowercase().contains(&q_low)
            && !row.triage.note.to_lowercase().contains(&q_low)
            && !row
                .triage
                .tags
                .iter()
                .any(|t| t.to_lowercase().contains(&q_low))
        {
            return false;
        }
    }
    true
}

/// Fetch full detail for a single project (provenance, edges, repo/checkout facts, unknowns)
/// inside a fresh read snapshot transaction.
pub fn get_project_detail(conn: &Connection, project_id: &str) -> Result<ProjectDetail> {
    conn.execute_batch("BEGIN DEFERRED;")?;
    let res = get_project_detail_in_conn(conn, project_id);
    let _ = conn.execute_batch("COMMIT;");
    res
}

/// Read full detail for a single project using an ALREADY-OPEN read snapshot/transaction on `conn`
/// (Fixes Finding 22: avoids nested `BEGIN DEFERRED` error when called from `build_project_digest`!).
pub fn get_project_detail_in_conn(conn: &Connection, project_id: &str) -> Result<ProjectDetail> {
    let db_revision = get_db_revision(conn)?;

    let list = list_projects_inner_single(conn, project_id)?;
    let Some(project) = list else {
        return Err(AtlasError::NotFound(format!("project {project_id}")));
    };

    let mut all_paths = Vec::new();
    if let Some(loc_id) = project.location_id {
        let mut p_stmt =
            conn.prepare("SELECT path16 FROM location_paths WHERE loc = ?1 ORDER BY path16 ASC")?;
        let paths = p_stmt.query_map(params![loc_id], |r| r.get::<_, Vec<u8>>(0))?;
        for p in paths {
            all_paths.push(utf16le_bytes_to_string(&p?));
        }
    }

    let mut evidence = Vec::new();
    {
        let mut e_stmt = conn.prepare(
            "SELECT e.id, e.source, e.native_id, COALESCE(ep.raw_locator, e.raw_locator), ep.basis, e.seen_s, COALESCE(ep.absent_since_s, e.absent_since_s), e.meta
             FROM evidence_project ep
             JOIN evidence e ON e.id = ep.e
             WHERE ep.p = ?1
             ORDER BY e.seen_s DESC, e.id DESC",
        )?;
        let rows = e_stmt.query_map(params![project_id], |r| {
            let native_id_b: Vec<u8> = r.get(2)?;
            let raw_loc_b: Option<Vec<u8>> = r.get(3)?;
            let meta_s: String = r.get(7)?;
            Ok(EvidenceDetail {
                id: r.get(0)?,
                source: r.get(1)?,
                native_id: String::from_utf8_lossy(&native_id_b).into_owned(),
                raw_locator: raw_loc_b
                    .map(|b| String::from_utf8_lossy(&b).into_owned())
                    .unwrap_or_default(),
                basis: r.get(4)?,
                seen_s: r.get(5)?,
                absent_since_s: r.get(6)?,
                meta: serde_json::from_str(&meta_s).unwrap_or(serde_json::Value::Null),
            })
        })?;
        for row in rows {
            evidence.push(row?);
        }
    }

    let mut edges = Vec::new();
    {
        let mut ed_stmt = conn.prepare(
            "SELECT pe.src, pe.dst, pe.kind, pe.decision,
                    CASE WHEN pe.src = ?1 THEN pe.dst ELSE pe.src END AS other_id,
                    p.name, COALESCE(l.display_path, '')
             FROM project_edges pe
             JOIN projects p ON p.id = (CASE WHEN pe.src = ?1 THEN pe.dst ELSE pe.src END)
             LEFT JOIN locations l ON l.id = p.root
             WHERE pe.src = ?1 OR pe.dst = ?1
             ORDER BY pe.kind ASC, p.name ASC",
        )?;
        let rows = ed_stmt.query_map(params![project_id], |r| {
            Ok(EdgeDetail {
                src: r.get(0)?,
                dst: r.get(1)?,
                kind: r.get(2)?,
                decision: r.get(3)?,
                other_project_id: r.get(4)?,
                other_project_name: r.get(5)?,
                other_display_path: r.get(6)?,
            })
        })?;
        for row in rows {
            edges.push(row?);
        }
    }

    let repo_facts: Option<serde_json::Value> = match project.repo_id {
        Some(rid) => conn
            .query_row(
                "SELECT facts FROM repo_obs WHERE repo = ?1",
                params![rid],
                |r| r.get::<_, String>(0),
            )
            .optional()?
            .and_then(|s| serde_json::from_str(&s).ok()),
        None => None,
    };
    let checkout_facts: Option<serde_json::Value> = match project.checkout_id {
        Some(cid) => conn
            .query_row(
                "SELECT facts FROM checkout_obs WHERE co = ?1",
                params![cid],
                |r| r.get::<_, String>(0),
            )
            .optional()?
            .and_then(|s| serde_json::from_str(&s).ok()),
        None => None,
    };

    let mut unknowns = Vec::new();
    if project.location_state == Some(LocationState::Missing) {
        unknowns.push("directory_missing_on_disk".to_string());
    } else if project.location_state == Some(LocationState::Offline) {
        unknowns.push("cloud_placeholder_not_hydrated".to_string());
    } else if project.location_state == Some(LocationState::Inaccessible) {
        unknowns.push("directory_inaccessible".to_string());
    } else if project.location_state == Some(LocationState::Unresolved) {
        unknowns.push("location_unresolved_or_wsl_not_woken".to_string());
    }
    if let Some(cf) = &checkout_facts {
        if cf.get("git_status").and_then(|v| v.as_str()) == Some("unavailable") {
            unknowns.push("git_unavailable_or_untrusted".to_string());
        }
    } else if project.kind == ProjectKind::Git {
        unknowns.push("git_health_not_inspected_yet".to_string());
    }

    let user_revision = project.triage.user_revision.to_string();
    Ok(ProjectDetail {
        project,
        all_paths,
        evidence,
        edges,
        repo_facts,
        checkout_facts,
        unknowns,
        db_revision: db_revision.to_string(),
        user_revision,
    })
}

fn list_projects_inner_single(conn: &Connection, project_id: &str) -> Result<Option<ProjectRow>> {
    let row = conn
        .query_row(
            "SELECT
                p.id, p.name, p.kind, p.git_detected, p.git_trust, p.root, p.repo, p.co,
                l.state, l.display_path,
                t.bucket, t.note, t.user_revision,
                ro.facts, co_obs.facts
             FROM projects p
             LEFT JOIN locations l ON l.id = p.root
             LEFT JOIN triage t ON t.p = p.id
             LEFT JOIN repo_obs ro ON ro.repo = p.repo
             LEFT JOIN checkout_obs co_obs ON co_obs.co = p.co
             WHERE p.id = ?1",
            params![project_id],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, Option<i64>>(5)?,
                    r.get::<_, Option<i64>>(6)?,
                    r.get::<_, Option<i64>>(7)?,
                    r.get::<_, Option<String>>(8)?,
                    r.get::<_, Option<String>>(9)?,
                    r.get::<_, Option<i64>>(10)?,
                    r.get::<_, Option<String>>(11)?,
                    r.get::<_, Option<i64>>(12)?,
                    r.get::<_, Option<String>>(13)?,
                    r.get::<_, Option<String>>(14)?,
                ))
            },
        )
        .optional()?;

    let Some((
        id,
        name,
        kind_s,
        git_detected_i,
        git_trust,
        root_id,
        repo_id,
        co_id,
        loc_state,
        display_path,
        bucket,
        note,
        user_rev,
        repo_facts_s,
        co_facts_s,
    )) = row
    else {
        return Ok(None);
    };

    let mut ev_stmt = conn.prepare(
        "SELECT DISTINCT e.id, e.source, e.seen_s
         FROM evidence_project ep
         JOIN evidence e ON e.id = ep.e
         WHERE ep.p = ?1 AND e.absent_since_s IS NULL AND ep.absent_since_s IS NULL",
    )?;
    let mut ev_count = 0i64;
    let mut sources_set = BTreeSet::new();
    let mut last_seen_s: Option<i64> = None;
    let ev_rows = ev_stmt.query_map(params![id], |r| {
        Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?))
    })?;
    for er in ev_rows {
        let (_eid, src, seen_s) = er?;
        ev_count += 1;
        sources_set.insert(src);
        last_seen_s = Some(last_seen_s.map_or(seen_s, |p| p.max(seen_s)));
    }

    let tags = load_tags(conn, &id)?;
    let candidate_edge_count: i64 = conn.query_row(
        "SELECT COUNT(*) FROM project_edges WHERE (src = ?1 OR dst = ?1) AND decision = 'candidate'",
        params![id],
        |r| r.get(0),
    )?;

    let repo_facts: Option<serde_json::Value> = repo_facts_s
        .as_deref()
        .and_then(|s| serde_json::from_str(s).ok());
    let co_facts: Option<serde_json::Value> = co_facts_s
        .as_deref()
        .and_then(|s| serde_json::from_str(s).ok());

    Ok(Some(ProjectRow {
        id,
        name,
        kind: ProjectKind::from_db(&kind_s),
        git_detected: git_detected_i != 0,
        git_trust,
        location_id: root_id,
        location_state: loc_state.as_deref().map(LocationState::from_db),
        display_path: display_path.unwrap_or_default(),
        repo_id,
        checkout_id: co_id,
        is_worktree: co_facts
            .as_ref()
            .and_then(|v| v.get("is_linked_worktree"))
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
        is_submodule: co_facts
            .as_ref()
            .and_then(|v| v.get("is_submodule"))
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
        origin_url_norm: repo_facts
            .as_ref()
            .and_then(|v| v.get("origin_url_norm"))
            .and_then(|v| v.as_str())
            .map(ToOwned::to_owned),
        sources: sources_set.into_iter().collect(),
        distinct_evidence_count: ev_count,
        last_seen_s,
        triage: TriageState {
            bucket,
            note: note.unwrap_or_default(),
            tags,
            user_revision: user_rev.unwrap_or(0),
        },
        candidate_edge_count,
    }))
}

/// Read `meta.db_revision` and all selected `ProjectPlanRow` records inside ONE consistent
/// `BEGIN DEFERRED` SQLite read transaction (Fixes P2-7).
pub fn get_snapshot_for_plan(
    conn: &Connection,
    project_ids: &[String],
) -> Result<(i64, Vec<ProjectPlanRow>)> {
    conn.execute_batch("BEGIN DEFERRED;")?;
    let res = (|| -> Result<(i64, Vec<ProjectPlanRow>)> {
        let rev = get_db_revision(conn)?;
        let rows = get_project_paths_for_plan(conn, project_ids)?;
        Ok((rev, rows))
    })();
    let _ = conn.execute_batch("COMMIT;");
    res
}

/// Count selection-wide `COUNT(DISTINCT e)` across multiple selected projects in one snapshot (Fixes P2-6).
pub fn count_distinct_evidence_for_projects(
    conn: &Connection,
    project_ids: &[String],
) -> Result<i64> {
    if project_ids.is_empty() {
        return Ok(0);
    }
    let mut seen: std::collections::HashSet<i64> = std::collections::HashSet::new();
    let mut stmt = conn.prepare(
        "SELECT ep.e
         FROM evidence_project ep
         JOIN evidence e ON e.id = ep.e
         WHERE ep.p = ?1 AND e.absent_since_s IS NULL AND ep.absent_since_s IS NULL",
    )?;
    for pid in project_ids {
        let rows = stmt.query_map(params![pid], |r| r.get::<_, i64>(0))?;
        for r in rows {
            seen.insert(r?);
        }
    }
    Ok(seen.len() as i64)
}

/// Reconcile generated candidate edges (`decision = 'candidate'`) against the currently supported
/// edge set inside a fenced transaction while preserving any explicit user decisions (Fixes P2-8).
pub fn reconcile_candidate_edges(
    tx: &Transaction<'_>,
    supported: &std::collections::HashSet<(String, String, String)>,
) -> Result<bool> {
    let mut mutated = false;
    let mut existing: Vec<(String, String, String)> = Vec::new();
    {
        let mut stmt = tx.prepare(
            "SELECT src, dst, kind FROM project_edges WHERE decision = 'candidate'",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        })?;
        for r in rows {
            existing.push(r?);
        }
    }
    for (src, dst, kind) in existing {
        if !supported.contains(&(src.clone(), dst.clone(), kind.clone())) {
            let deleted = tx.execute(
                "DELETE FROM project_edges WHERE src = ?1 AND dst = ?2 AND kind = ?3 AND decision = 'candidate'",
                params![src, dst, kind],
            )?;
            if deleted > 0 {
                mutated = true;
            }
        }
    }
    for (src, dst, kind) in supported {
        mutated |= upsert_project_edge(tx, src, dst, kind)?;
    }
    Ok(mutated)
}

pub fn get_project_paths_for_plan(
    conn: &Connection,
    project_ids: &[String],
) -> Result<Vec<ProjectPlanRow>> {
    let mut out = Vec::with_capacity(project_ids.len());
    let mut stmt = conn.prepare(
        "SELECT
            p.id, p.name, p.kind, p.git_detected, p.git_trust,
            COALESCE(rl.display_path, ''), rl.state, rl.volume, rl.fid,
            p.repo, p.co,
            cl.display_path, cl.volume, cl.fid,
            gl.display_path, gl.volume, gl.fid,
            co_obs.facts
         FROM projects p
         LEFT JOIN locations rl ON rl.id = p.root
         LEFT JOIN repositories r ON r.id = p.repo
         LEFT JOIN locations cl ON cl.id = r.common_loc
         LEFT JOIN checkouts c ON c.id = p.co
         LEFT JOIN locations gl ON gl.id = c.gitdir
         LEFT JOIN checkout_obs co_obs ON co_obs.co = p.co
         WHERE p.id = ?1",
    )?;

    let decode_id = |vol_opt: Option<Vec<u8>>, fid_opt: Option<Vec<u8>>| -> Option<FileIdentity> {
        match (vol_opt, fid_opt) {
            (Some(v), Some(f)) if v.len() == 8 && f.len() == 16 => {
                let mut volume = [0u8; 8];
                let mut fid = [0u8; 16];
                volume.copy_from_slice(&v);
                fid.copy_from_slice(&f);
                Some(FileIdentity { volume, fid })
            }
            _ => None,
        }
    };

    for pid in project_ids {
        let row = stmt
            .query_row(params![pid], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, Option<String>>(6)?,
                    r.get::<_, Option<Vec<u8>>>(7)?,
                    r.get::<_, Option<Vec<u8>>>(8)?,
                    r.get::<_, Option<i64>>(9)?,
                    r.get::<_, Option<i64>>(10)?,
                    r.get::<_, Option<String>>(11)?,
                    r.get::<_, Option<Vec<u8>>>(12)?,
                    r.get::<_, Option<Vec<u8>>>(13)?,
                    r.get::<_, Option<String>>(14)?,
                    r.get::<_, Option<Vec<u8>>>(15)?,
                    r.get::<_, Option<Vec<u8>>>(16)?,
                    r.get::<_, Option<String>>(17)?,
                ))
            })
            .optional()?;
        if let Some((
            id,
            name,
            kind_s,
            git_detected_i,
            git_trust,
            display_path,
            loc_state,
            r_vol,
            r_fid,
            repo_id,
            co_id,
            common_dir_path,
            c_vol,
            c_fid,
            gitdir_path,
            g_vol,
            g_fid,
            co_facts_s,
        )) = row
        {
            let co_facts = co_facts_s
                .as_deref()
                .and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok());
            out.push(ProjectPlanRow {
                project_id: id,
                name,
                kind: ProjectKind::from_db(&kind_s),
                git_detected: git_detected_i != 0,
                git_trust,
                display_path,
                location_state: loc_state.as_deref().map(LocationState::from_db),
                persisted_root_identity: decode_id(r_vol, r_fid),
                persisted_common_identity: decode_id(c_vol, c_fid),
                persisted_gitdir_identity: decode_id(g_vol, g_fid),
                repo_id,
                checkout_id: co_id,
                common_dir_path,
                gitdir_path,
                is_worktree: co_facts
                    .as_ref()
                    .and_then(|v| v.get("is_linked_worktree"))
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false),
                is_submodule: co_facts
                    .as_ref()
                    .and_then(|v| v.get("is_submodule"))
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false),
            });
        }
    }
    Ok(out)
}

pub fn insert_plan(
    tx: &Transaction<'_>,
    id: &str,
    kind: &str,
    at_revision: i64,
    created_s: i64,
    spec_json: &str,
) -> Result<()> {
    tx.execute(
        "INSERT INTO plans(id, kind, at_revision, created_s, spec) VALUES(?1, ?2, ?3, ?4, ?5)",
        params![id, kind, at_revision, created_s, spec_json],
    )?;
    Ok(())
}

/// Atomically claim execution rights for `plan_id` by committing `action_runs(state='pending')`
/// and all `action_items(state='pending', intent)` before any external side effect runs (Spec §4.3 & §5.2).
/// `action_runs.plan UNIQUE` prevents double-execution across GUI & CLI!
pub fn begin_action_run(
    tx: &Transaction<'_>,
    run_id: &str,
    plan_id: &str,
    created_s: i64,
    intents: &[(i64, String)],
) -> Result<()> {
    let existing_run: Option<(String, String)> = tx
        .query_row(
            "SELECT id, state FROM action_runs WHERE plan = ?1",
            params![plan_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    if let Some((eid, state)) = existing_run {
        return Err(AtlasError::InvalidArgument(format!(
            "plan {plan_id} already has an action run ({eid}, state={state}); create a new plan to run again"
        )));
    }
    tx.execute(
        "INSERT INTO action_runs(id, plan, state, created_s) VALUES(?1, ?2, 'pending', ?3)",
        params![run_id, plan_id, created_s],
    )?;
    for (n, intent_json) in intents {
        tx.execute(
            "INSERT INTO action_items(run, n, state, intent, receipt) VALUES(?1, ?2, 'pending', ?3, NULL)",
            params![run_id, n, intent_json],
        )?;
    }
    Ok(())
}

/// Conditional item state transition verifying current state belongs to `allowed_from_states`
/// (Fixes P1-1: prevents live executor and crash recovery from clobbering each other!).
pub fn update_action_item_if(
    tx: &Transaction<'_>,
    run_id: &str,
    n: i64,
    allowed_from_states: &[&str],
    next_state: &str,
    receipt_json: Option<&str>,
) -> Result<bool> {
    let cur: Option<String> = tx
        .query_row(
            "SELECT state FROM action_items WHERE run = ?1 AND n = ?2",
            params![run_id, n],
            |r| r.get(0),
        )
        .optional()?;
    let Some(cur_s) = cur else {
        return Ok(false);
    };
    if !allowed_from_states.is_empty() && !allowed_from_states.contains(&cur_s.as_str()) {
        return Ok(false);
    }
    let changed = tx.execute(
        "UPDATE action_items SET state = ?1, receipt = ?2 WHERE run = ?3 AND n = ?4 AND state = ?5",
        params![next_state, receipt_json, run_id, n, cur_s],
    )?;
    Ok(changed > 0)
}

/// Transactionally derive `action_runs.state` directly from durable `action_items` rows in SQLite
/// so the run state can NEVER diverge from actual item checkpoints (Fixes Finding 5!).
pub fn finalize_action_run_from_items_if_pending(
    tx: &Transaction<'_>,
    run_id: &str,
) -> Result<(bool, String)> {
    let mut stmt = tx.prepare("SELECT state FROM action_items WHERE run = ?1")?;
    let states: Vec<String> = stmt
        .query_map(params![run_id], |r| r.get::<_, String>(0))?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    drop(stmt);

    let mut succeeded = 0usize;
    let mut failed = 0usize;
    let mut unknown = 0usize;
    let mut cancelled = 0usize;
    let mut in_progress = 0usize;

    for s in &states {
        match s.as_str() {
            "succeeded" => succeeded += 1,
            "failed" => failed += 1,
            "unknown" => unknown += 1,
            "cancelled" => cancelled += 1,
            _ => in_progress += 1, // pending / publishing still unfinished!
        }
    }

    // If ANY item is still `pending` or `publishing` (e.g. a transient item update failed),
    // KEEP `action_runs.state = 'pending'` so `reconcile_pending_runs` CAN recover it later! (Fixes R3 Finding 5!)
    if in_progress > 0 {
        return Ok((false, "pending".to_string()));
    }

    let derived = if unknown > 0 {
        "unknown"
    } else if cancelled > 0 && succeeded == 0 && failed == 0 {
        "cancelled"
    } else if succeeded > 0 && failed == 0 && cancelled == 0 {
        "succeeded"
    } else if succeeded > 0 {
        "partial"
    } else {
        "failed"
    };

    let changed = tx.execute(
        "UPDATE action_runs SET state = ?1 WHERE id = ?2 AND state = 'pending'",
        params![derived, run_id],
    )?;
    Ok((changed > 0, derived.to_string()))
}

pub fn get_plan_record(
    conn: &Connection,
    plan_id: &str,
) -> Result<(PlanRecord, Option<ActionRunRecord>, Vec<ActionItemRecord>)> {
    let plan = conn
        .query_row(
            "SELECT p.id, p.kind, p.at_revision, p.created_s, p.spec, r.state, r.id
             FROM plans p
             LEFT JOIN action_runs r ON r.plan = p.id
             WHERE p.id = ?1",
            params![plan_id],
            |r| {
                Ok(PlanRecord {
                    id: r.get(0)?,
                    kind: r.get(1)?,
                    at_revision: r.get(2)?,
                    created_s: r.get(3)?,
                    spec: r.get(4)?,
                    run_state: r.get(5)?,
                    run_id: r.get(6)?,
                })
            },
        )
        .optional()?
        .ok_or_else(|| AtlasError::NotFound(format!("plan {plan_id}")))?;

    let run = conn
        .query_row(
            "SELECT id, plan, state, created_s FROM action_runs WHERE plan = ?1",
            params![plan_id],
            |r| {
                Ok(ActionRunRecord {
                    id: r.get(0)?,
                    plan: r.get(1)?,
                    state: r.get(2)?,
                    created_s: r.get(3)?,
                })
            },
        )
        .optional()?;

    let mut items = Vec::new();
    if let Some(ref run_rec) = run {
        let mut stmt = conn.prepare(
            "SELECT run, n, state, intent, receipt FROM action_items WHERE run = ?1 ORDER BY n ASC",
        )?;
        let rows = stmt.query_map(params![run_rec.id], |r| {
            let intent_s: String = r.get(3)?;
            let receipt_s: Option<String> = r.get(4)?;
            Ok(ActionItemRecord {
                run: r.get(0)?,
                n: r.get(1)?,
                state: r.get(2)?,
                intent: serde_json::from_str(&intent_s).unwrap_or(serde_json::Value::Null),
                receipt: receipt_s
                    .as_deref()
                    .and_then(|s| serde_json::from_str(s).ok()),
            })
        })?;
        for row in rows {
            items.push(row?);
        }
    }

    Ok((plan, run, items))
}

pub fn list_plans(
    conn: &Connection,
    project_id: Option<&str>,
    limit: usize,
) -> Result<Vec<PlanRecord>> {
    let mut stmt = conn.prepare(
        "SELECT p.id, p.kind, p.at_revision, p.created_s, p.spec, r.state, r.id
         FROM plans p
         LEFT JOIN action_runs r ON r.plan = p.id
         ORDER BY p.created_s DESC, p.id DESC",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok(PlanRecord {
            id: r.get(0)?,
            kind: r.get(1)?,
            at_revision: r.get(2)?,
            created_s: r.get(3)?,
            spec: r.get(4)?,
            run_state: r.get(5)?,
            run_id: r.get(6)?,
        })
    })?;
    let mut out = Vec::new();
    for row in rows {
        let rec = row?;
        if let Some(pid) = project_id {
            if !rec.spec.contains(pid) {
                continue;
            }
        }
        out.push(rec);
        if out.len() >= limit {
            break;
        }
    }
    Ok(out)
}

pub fn list_pending_runs(conn: &Connection) -> Result<Vec<(ActionRunRecord, Vec<ActionItemRecord>)>> {
    let mut stmt = conn.prepare(
        "SELECT id, plan, state, created_s FROM action_runs WHERE state = 'pending' ORDER BY created_s ASC",
    )?;
    let runs = stmt
        .query_map([], |r| {
            Ok(ActionRunRecord {
                id: r.get(0)?,
                plan: r.get(1)?,
                state: r.get(2)?,
                created_s: r.get(3)?,
            })
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;

    let mut out = Vec::with_capacity(runs.len());
    for run in runs {
        let mut item_stmt = conn.prepare(
            "SELECT run, n, state, intent, receipt FROM action_items WHERE run = ?1 ORDER BY n ASC",
        )?;
        let items = item_stmt
            .query_map(params![run.id], |r| {
                let intent_s: String = r.get(3)?;
                let receipt_s: Option<String> = r.get(4)?;
                Ok(ActionItemRecord {
                    run: r.get(0)?,
                    n: r.get(1)?,
                    state: r.get(2)?,
                    intent: serde_json::from_str(&intent_s).unwrap_or(serde_json::Value::Null),
                    receipt: receipt_s
                        .as_deref()
                        .and_then(|s| serde_json::from_str(s).ok()),
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        out.push((run, items));
    }
    Ok(out)
}

/// Remove one or more project rows (and their FK-dependent tags, triage, edges, evidence links)
/// inside a writer transaction. Returns the number of project rows deleted.
pub fn delete_projects_by_ids(conn: &Connection, project_ids: &[String]) -> Result<usize> {
    let mut removed = 0usize;
    for pid in project_ids {
        conn.execute("DELETE FROM tags WHERE p = ?1", params![pid])?;
        conn.execute("DELETE FROM triage WHERE p = ?1", params![pid])?;
        conn.execute(
            "DELETE FROM project_edges WHERE src = ?1 OR dst = ?1",
            params![pid],
        )?;
        conn.execute("DELETE FROM evidence_project WHERE p = ?1", params![pid])?;
        removed += conn.execute("DELETE FROM projects WHERE id = ?1", params![pid])?;
    }
    Ok(removed)
}
