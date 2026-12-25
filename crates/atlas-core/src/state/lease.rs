use crate::error::{AtlasError, Result};
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const LEASE_TTL_S: i64 = 30;
pub const LEASE_RENEW_INTERVAL_S: u64 = 5;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseToken {
    pub owner: String,
    pub scan_id: String,
    pub epoch: i64,
}

#[derive(Debug, Clone)]
pub enum LeaseAcquireResult {
    Acquired(LeaseToken),
    AlreadyRunning { scan_id: String, until_s: i64 },
}

/// Attempt to acquire the cross-process scan lease (`scan_leases` k=1) in `BEGIN IMMEDIATE`.
/// Marks any expired running scan as `interrupted` before taking over.
pub fn acquire_scan_lease(
    conn: &mut Connection,
    scope_json: &str,
) -> Result<LeaseAcquireResult> {
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let now_s: i64 = tx.query_row("SELECT unixepoch()", [], |r| r.get(0))?;

    let existing: (i64, Option<String>, Option<String>, i64) = tx.query_row(
        "SELECT epoch, owner, scan_id, until_s FROM scan_leases WHERE k = 1",
        [],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
    )?;

    if existing.1.is_some() && existing.3 > now_s {
        let active_id = existing.2.unwrap_or_default();
        let until_s = existing.3;
        tx.rollback()?;
        return Ok(LeaseAcquireResult::AlreadyRunning {
            scan_id: active_id,
            until_s,
        });
    }

    // Mark stale/crashed previous scan as interrupted if it was still running.
    if let Some(prev_scan_id) = existing.2 {
        tx.execute(
            "UPDATE scans SET state = 'interrupted' WHERE id = ?1 AND state = 'running'",
            params![prev_scan_id],
        )?;
    }

    let scan_id = Uuid::new_v4().to_string();
    let owner = format!("pid:{}:{}", std::process::id(), Uuid::new_v4());

    tx.execute(
        "INSERT INTO scans(id, state, cancel, scope, coverage) VALUES(?1, 'running', 0, ?2, '{}')",
        params![scan_id, scope_json],
    )?;

    let epoch: Option<i64> = tx
        .query_row(
            "UPDATE scan_leases
             SET epoch = epoch + 1, owner = ?1, scan_id = ?2, until_s = unixepoch() + ?3
             WHERE k = 1 AND (owner IS NULL OR until_s <= unixepoch())
             RETURNING epoch",
            params![owner, scan_id, LEASE_TTL_S],
            |r| r.get(0),
        )
        .optional()?;

    let Some(epoch) = epoch else {
        tx.rollback()?;
        return Err(AtlasError::LeaseLost);
    };

    tx.commit()?;
    Ok(LeaseAcquireResult::Acquired(LeaseToken {
        owner,
        scan_id,
        epoch,
    }))
}

/// Validate that `token` still owns the active non-expired lease inside an open write transaction.
/// Every scan batch write transaction MUST call this first (Spec §5.2).
pub fn validate_lease_in_tx(tx: &Transaction<'_>, token: &LeaseToken) -> Result<()> {
    let valid: Option<i64> = tx
        .query_row(
            "SELECT 1 FROM scan_leases
             WHERE k = 1 AND owner = ?1 AND scan_id = ?2 AND epoch = ?3 AND until_s > unixepoch()",
            params![token.owner, token.scan_id, token.epoch],
            |r| r.get(0),
        )
        .optional()?;

    if valid.is_some() {
        Ok(())
    } else {
        Err(AtlasError::LeaseLost)
    }
}

/// Renew the lease TTL (+30s). Does NOT bump `meta.db_revision`.
pub fn renew_scan_lease(conn: &mut Connection, token: &LeaseToken) -> Result<()> {
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let changed = tx.execute(
        "UPDATE scan_leases
         SET until_s = unixepoch() + ?1
         WHERE k = 1 AND owner = ?2 AND scan_id = ?3 AND epoch = ?4 AND until_s > unixepoch()",
        params![LEASE_TTL_S, token.owner, token.scan_id, token.epoch],
    )?;
    if changed == 0 {
        tx.rollback()?;
        return Err(AtlasError::LeaseLost);
    }
    tx.commit()?;
    Ok(())
}

/// Fenced lease release: MUST validate `(owner, scan_id, epoch, until_s > unixepoch())` inside
/// `BEGIN IMMEDIATE` BEFORE updating `scans` or clearing `scan_leases` (Fixes P1-10).
/// Prevents an evicted/interrupted scan from overwriting its `scans.state` after takeover!
pub fn release_scan_lease(
    conn: &mut Connection,
    token: &LeaseToken,
    final_state: &str,
    coverage_json: &str,
) -> Result<()> {
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    validate_lease_in_tx(&tx, token)?;
    tx.execute(
        "UPDATE scans SET state = ?1, coverage = ?2 WHERE id = ?3 AND state = 'running'",
        params![final_state, coverage_json, token.scan_id],
    )?;
    let cleared = tx.execute(
        "UPDATE scan_leases
         SET owner = NULL, scan_id = NULL, until_s = 0
         WHERE k = 1 AND owner = ?1 AND scan_id = ?2 AND epoch = ?3",
        params![token.owner, token.scan_id, token.epoch],
    )?;
    if cleared == 0 {
        tx.rollback()?;
        return Err(AtlasError::LeaseLost);
    }
    tx.commit()?;
    Ok(())
}

/// Request cancellation of a running scan (idempotent; cross-process safe).
pub fn request_cancel_scan(conn: &mut Connection, scan_id: &str) -> Result<String> {
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    tx.execute(
        "UPDATE scans SET cancel = 1 WHERE id = ?1 AND state = 'running'",
        params![scan_id],
    )?;
    let state: Option<String> = tx
        .query_row(
            "SELECT state FROM scans WHERE id = ?1",
            params![scan_id],
            |r| r.get(0),
        )
        .optional()?;
    tx.commit()?;
    state.ok_or_else(|| AtlasError::NotFound(format!("scan {scan_id}")))
}

/// Check if a scan has been flagged for cancellation in SQLite (e.g. by another process).
pub fn is_scan_cancel_requested(conn: &Connection, scan_id: &str) -> Result<bool> {
    let flag: Option<i64> = conn
        .query_row(
            "SELECT cancel FROM scans WHERE id = ?1",
            params![scan_id],
            |r| r.get(0),
        )
        .optional()?;
    Ok(flag.unwrap_or(0) != 0)
}

/// Return currently active scan_id if lease is valid and unexpired.
pub fn get_active_scan_id(conn: &Connection) -> Result<Option<String>> {
    let id: Option<String> = conn
        .query_row(
            "SELECT scan_id FROM scan_leases WHERE k = 1 AND owner IS NOT NULL AND until_s > unixepoch()",
            [],
            |r| r.get(0),
        )
        .optional()?
        .flatten();
    Ok(id)
}
