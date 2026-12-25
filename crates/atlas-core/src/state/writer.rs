use crate::error::{AtlasError, Result};
use crate::model::{ProjectKind, TriagePatch};
use crate::state::db::open_writer_db;
use crate::state::lease::{
    LeaseAcquireResult, LeaseToken, acquire_scan_lease, release_scan_lease, renew_scan_lease,
    request_cancel_scan, validate_lease_in_tx,
};
use crate::state::repo::{
    EvidenceUpsert, LocationInput, ProjectUpsert, TriageUpdateOutcome, add_scan_root,
    begin_action_run, bump_db_revision, delete_projects_by_ids,
    finalize_action_run_from_items_if_pending, get_db_revision, insert_plan, link_evidence_project,
    mark_source_absent_evidence, remove_scan_root, update_action_item_if, update_triage,
    upsert_checkout, upsert_checkout_obs, upsert_evidence, upsert_location, upsert_project,
    upsert_project_edge, upsert_repo_obs, upsert_repository,
};
use rusqlite::{Connection, Transaction};
use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use tokio::sync::oneshot;

pub const OBS_QUEUE_CAPACITY: usize = 512;
pub const OBS_BATCH_MAX_ITEMS: usize = 128;
pub const OBS_BATCH_MAX_BYTES: usize = 256 * 1024;
pub const OBS_BATCH_MAX_WAIT: Duration = Duration::from_millis(50);

/// Resolved observation unit persisted by the dedicated SQLite Writer OS thread.
#[derive(Debug, Clone)]
pub enum ObservationOp {
    /// Persist a full resolved project + optional repo/checkout + evidence links atomically.
    UpsertResolvedProject {
        lease: LeaseToken,
        root: LocationInput,
        repo_common: Option<LocationInput>,
        checkout_gitdir: Option<LocationInput>,
        project_name: String,
        project_kind: ProjectKind,
        git_detected: bool,
        git_trust: String,
        repo_facts_json: Option<String>,
        checkout_facts_json: Option<String>,
        /// `(evidence, optional specific loc, raw_locator_for_binding, basis)`
        evidences: Vec<(EvidenceUpsert, Option<LocationInput>, Option<Vec<u8>>, String)>,
    },
    /// Persist standalone evidence (e.g. `cwd_unknown` without a resolvable location).
    UpsertStandaloneEvidence {
        lease: LeaseToken,
        location: Option<LocationInput>,
        evidence: EvidenceUpsert,
    },
    /// Persist candidate project edge (never overwrites user decisions).
    UpsertCandidateEdge {
        lease: LeaseToken,
        src_project_id: String,
        dst_project_id: String,
        kind: String,
    },
    /// Mark evidence from a source as absent after a complete, uncancelled scan of that source.
    MarkSourceAbsent {
        lease: LeaseToken,
        source: String,
        now_s: i64,
        scoped_root_path16s: Option<Vec<Vec<u8>>>,
        reply: Option<Arc<Mutex<Option<usize>>>>,
    },
}

impl ObservationOp {
    fn approx_bytes(&self) -> usize {
        match self {
            Self::UpsertResolvedProject {
                root,
                repo_common,
                checkout_gitdir,
                project_name,
                git_trust,
                repo_facts_json,
                checkout_facts_json,
                evidences,
                ..
            } => {
                root.path16.len()
                    + root.display_path.len()
                    + repo_common
                        .as_ref()
                        .map_or(0, |l| l.path16.len() + l.display_path.len())
                    + checkout_gitdir
                        .as_ref()
                        .map_or(0, |l| l.path16.len() + l.display_path.len())
                    + project_name.len()
                    + git_trust.len()
                    + repo_facts_json.as_ref().map_or(0, String::len)
                    + checkout_facts_json.as_ref().map_or(0, String::len)
                    + evidences
                        .iter()
                        .map(|(e, loc, raw, b)| {
                            e.native_id.len()
                                + e.raw_locator.as_ref().map_or(0, Vec::len)
                                + e.meta_json.len()
                                + loc
                                    .as_ref()
                                    .map_or(0, |l| l.path16.len() + l.display_path.len())
                                + raw.as_ref().map_or(0, Vec::len)
                                + b.len()
                                + 64
                        })
                        .sum::<usize>()
                    + 128
            }
            Self::UpsertStandaloneEvidence {
                location, evidence, ..
            } => {
                location
                    .as_ref()
                    .map_or(0, |l| l.path16.len() + l.display_path.len())
                    + evidence.native_id.len()
                    + evidence.meta_json.len()
                    + 96
            }
            Self::UpsertCandidateEdge {
                src_project_id,
                dst_project_id,
                kind,
                ..
            } => src_project_id.len() + dst_project_id.len() + kind.len() + 64,
            Self::MarkSourceAbsent {
                source,
                scoped_root_path16s,
                ..
            } => {
                source.len()
                    + scoped_root_path16s
                        .as_ref()
                        .map_or(0, |v| v.iter().map(Vec::len).sum())
                    + 64
            }
        }
    }

    fn lease(&self) -> &LeaseToken {
        match self {
            Self::UpsertResolvedProject { lease, .. }
            | Self::UpsertStandaloneEvidence { lease, .. }
            | Self::UpsertCandidateEdge { lease, .. }
            | Self::MarkSourceAbsent { lease, .. } => lease,
        }
    }
}

enum ControlCmd {
    AcquireLease {
        scope_json: String,
        reply: oneshot::Sender<Result<LeaseAcquireResult>>,
    },
    RenewLease {
        token: LeaseToken,
        reply: oneshot::Sender<Result<()>>,
    },
    ReleaseLease {
        token: LeaseToken,
        final_state: String,
        coverage_json: String,
        reply: oneshot::Sender<Result<i64>>,
    },
    CancelScan {
        scan_id: String,
        reply: oneshot::Sender<Result<String>>,
    },
    AddScanRoot {
        path16: Vec<u8>,
        label: String,
        follow_symlinks: bool,
        max_depth: i64,
        reply: oneshot::Sender<Result<(i64, i64)>>,
    },
    RemoveScanRoot {
        id: i64,
        reply: oneshot::Sender<Result<(bool, i64)>>,
    },
    UpdateTriage {
        project_id: String,
        expected_user_revision: i64,
        patch: TriagePatch,
        reply: oneshot::Sender<Result<TriageUpdateOutcome>>,
    },
    /// Flush all queued observations before responding with latest db_revision & any lease-scoped batch error.
    FlushObs {
        lease: LeaseToken,
        reply: oneshot::Sender<Result<FlushReceipt>>,
    },
    RunInLeaseTx {
        lease: LeaseToken,
        work: Box<dyn FnOnce(&Transaction<'_>) -> Result<bool> + Send>,
        reply: oneshot::Sender<Result<i64>>,
    },
    CreatePlan {
        id: String,
        kind: String,
        at_revision: i64,
        created_s: i64,
        spec_json: String,
        reply: oneshot::Sender<Result<i64>>,
    },
    BeginActionRun {
        run_id: String,
        plan_id: String,
        created_s: i64,
        intents: Vec<(i64, String)>,
        reply: oneshot::Sender<Result<i64>>,
    },
    UpdateActionItemIf {
        run_id: String,
        n: i64,
        allowed_from: Vec<String>,
        state: String,
        receipt_json: Option<String>,
        reply: oneshot::Sender<Result<(bool, i64)>>,
    },
    FinalizeActionRunFromItemsIfPending {
        run_id: String,
        reply: oneshot::Sender<Result<(bool, String, i64)>>,
    },
    DeleteProjects {
        project_ids: Vec<String>,
        reply: oneshot::Sender<Result<(usize, i64)>>,
    },
    Shutdown,
}

#[derive(Debug, Clone, Default)]
pub struct FlushReceipt {
    pub db_revision: i64,
    pub lease_lost: bool,
    pub batch_error: Option<String>,
}

#[derive(Debug, Clone, Default)]
struct LeaseFailureState {
    lease_lost: bool,
    batch_error: Option<String>,
}

type LeaseKey = (String, i64);

struct WriterQueues {
    control: VecDeque<ControlCmd>,
    obs: VecDeque<ObservationOp>,
    accepting: bool,
    shutdown_requested: bool,
    /// Per-lease failure poisoning keyed by `(scan_id, epoch)` — NEVER cleared by a competing
    /// `AcquireLease` attempt! Kept poisoned through lease release (Fixes Finding 13!).
    failed_leases: HashMap<LeaseKey, LeaseFailureState>,
}

/// Handle to the dedicated single SQLite Writer OS thread (Spec §6).
#[derive(Clone)]
pub struct DbWriter {
    shared: Arc<(Mutex<WriterQueues>, Condvar, Condvar)>,
    _handle: Arc<Mutex<Option<JoinHandle<()>>>>,
}

impl DbWriter {
    pub fn spawn(db_path: PathBuf) -> Result<Self> {
        let conn = open_writer_db(&db_path)?;
        Self::from_connection(conn)
    }

    pub fn spawn_in_memory() -> Result<Self> {
        let conn = crate::state::db::open_memory_db()?;
        Self::from_connection(conn)
    }

    fn from_connection(mut conn: Connection) -> Result<Self> {
        let shared = Arc::new((
            Mutex::new(WriterQueues {
                control: VecDeque::new(),
                obs: VecDeque::new(),
                accepting: true,
                shutdown_requested: false,
                failed_leases: HashMap::new(),
            }),
            Condvar::new(),
            Condvar::new(),
        ));
        let thread_shared = Arc::clone(&shared);
        let handle = thread::Builder::new()
            .name("atlas-sqlite-writer".to_string())
            .spawn(move || writer_loop(&mut conn, thread_shared))?;
        Ok(Self {
            shared,
            _handle: Arc::new(Mutex::new(Some(handle))),
        })
    }

    /// Push an observation onto the bounded queue (capacity 512), applying backpressure if full.
    pub fn push_obs(&self, op: ObservationOp) -> Result<()> {
        let (lock, not_empty, obs_not_full) = &*self.shared;
        let mut q = lock.lock().unwrap();
        while q.obs.len() >= OBS_QUEUE_CAPACITY && q.accepting {
            q = obs_not_full.wait(q).unwrap();
        }
        if !q.accepting {
            return Err(AtlasError::WriterClosed);
        }
        q.obs.push_back(op);
        not_empty.notify_one();
        Ok(())
    }

    fn send_control(&self, cmd: ControlCmd) -> Result<()> {
        let (lock, not_empty, _) = &*self.shared;
        let mut q = lock.lock().unwrap();
        if !q.accepting {
            return Err(AtlasError::WriterClosed);
        }
        q.control.push_back(cmd);
        not_empty.notify_one();
        Ok(())
    }

    pub async fn acquire_lease(&self, scope_json: String) -> Result<LeaseAcquireResult> {
        let (tx, rx) = oneshot::channel();
        self.send_control(ControlCmd::AcquireLease {
            scope_json,
            reply: tx,
        })?;
        rx.await.map_err(|_| AtlasError::WriterClosed)?
    }

    pub async fn renew_lease(&self, token: LeaseToken) -> Result<()> {
        let (tx, rx) = oneshot::channel();
        self.send_control(ControlCmd::RenewLease { token, reply: tx })?;
        rx.await.map_err(|_| AtlasError::WriterClosed)?
    }

    pub async fn release_lease(
        &self,
        token: LeaseToken,
        final_state: String,
        coverage_json: String,
    ) -> Result<i64> {
        let (tx, rx) = oneshot::channel();
        self.send_control(ControlCmd::ReleaseLease {
            token,
            final_state,
            coverage_json,
            reply: tx,
        })?;
        rx.await.map_err(|_| AtlasError::WriterClosed)?
    }

    pub async fn cancel_scan(&self, scan_id: String) -> Result<String> {
        let (tx, rx) = oneshot::channel();
        self.send_control(ControlCmd::CancelScan { scan_id, reply: tx })?;
        rx.await.map_err(|_| AtlasError::WriterClosed)?
    }

    pub async fn add_scan_root(
        &self,
        path16: Vec<u8>,
        label: String,
        follow_symlinks: bool,
        max_depth: i64,
    ) -> Result<(i64, i64)> {
        let (tx, rx) = oneshot::channel();
        self.send_control(ControlCmd::AddScanRoot {
            path16,
            label,
            follow_symlinks,
            max_depth,
            reply: tx,
        })?;
        rx.await.map_err(|_| AtlasError::WriterClosed)?
    }

    pub async fn remove_scan_root(&self, id: i64) -> Result<(bool, i64)> {
        let (tx, rx) = oneshot::channel();
        self.send_control(ControlCmd::RemoveScanRoot { id, reply: tx })?;
        rx.await.map_err(|_| AtlasError::WriterClosed)?
    }

    pub async fn update_triage(
        &self,
        project_id: String,
        expected_user_revision: i64,
        patch: TriagePatch,
    ) -> Result<TriageUpdateOutcome> {
        let (tx, rx) = oneshot::channel();
        self.send_control(ControlCmd::UpdateTriage {
            project_id,
            expected_user_revision,
            patch,
            reply: tx,
        })?;
        rx.await.map_err(|_| AtlasError::WriterClosed)?
    }

    pub async fn flush_obs(&self, lease: LeaseToken) -> Result<FlushReceipt> {
        let (tx, rx) = oneshot::channel();
        self.send_control(ControlCmd::FlushObs { lease, reply: tx })?;
        rx.await.map_err(|_| AtlasError::WriterClosed)?
    }

    pub async fn run_in_lease_tx<F>(&self, lease: LeaseToken, work: F) -> Result<i64>
    where
        F: FnOnce(&Transaction<'_>) -> Result<bool> + Send + 'static,
    {
        let (tx, rx) = oneshot::channel();
        self.send_control(ControlCmd::RunInLeaseTx {
            lease,
            work: Box::new(work),
            reply: tx,
        })?;
        rx.await.map_err(|_| AtlasError::WriterClosed)?
    }

    pub async fn create_plan(
        &self,
        id: String,
        kind: String,
        at_revision: i64,
        created_s: i64,
        spec_json: String,
    ) -> Result<i64> {
        let (tx, rx) = oneshot::channel();
        self.send_control(ControlCmd::CreatePlan {
            id,
            kind,
            at_revision,
            created_s,
            spec_json,
            reply: tx,
        })?;
        rx.await.map_err(|_| AtlasError::WriterClosed)?
    }

    pub async fn begin_action_run(
        &self,
        run_id: String,
        plan_id: String,
        created_s: i64,
        intents: Vec<(i64, String)>,
    ) -> Result<i64> {
        let (tx, rx) = oneshot::channel();
        self.send_control(ControlCmd::BeginActionRun {
            run_id,
            plan_id,
            created_s,
            intents,
            reply: tx,
        })?;
        rx.await.map_err(|_| AtlasError::WriterClosed)?
    }

    pub async fn update_action_item_if(
        &self,
        run_id: String,
        n: i64,
        allowed_from: &[&str],
        state: String,
        receipt_json: Option<String>,
    ) -> Result<(bool, i64)> {
        let (tx, rx) = oneshot::channel();
        self.send_control(ControlCmd::UpdateActionItemIf {
            run_id,
            n,
            allowed_from: allowed_from.iter().map(|s| (*s).to_string()).collect(),
            state,
            receipt_json,
            reply: tx,
        })?;
        rx.await.map_err(|_| AtlasError::WriterClosed)?
    }

    pub async fn finalize_action_run_from_items_if_pending(
        &self,
        run_id: String,
    ) -> Result<(bool, String, i64)> {
        let (tx, rx) = oneshot::channel();
        self.send_control(ControlCmd::FinalizeActionRunFromItemsIfPending {
            run_id,
            reply: tx,
        })?;
        rx.await.map_err(|_| AtlasError::WriterClosed)?
    }

    pub async fn delete_projects(&self, project_ids: Vec<String>) -> Result<(usize, i64)> {
        let (tx, rx) = oneshot::channel();
        self.send_control(ControlCmd::DeleteProjects {
            project_ids,
            reply: tx,
        })?;
        rx.await.map_err(|_| AtlasError::WriterClosed)?
    }

    /// Gracefully stop accepting new work, drain all already-accepted observations and controls,
    /// and join the dedicated writer thread (Fixes P1-11).
    pub fn shutdown(&self) {
        {
            let (lock, not_empty, obs_not_full) = &*self.shared;
            let mut q = lock.lock().unwrap();
            if q.accepting {
                q.accepting = false;
                q.shutdown_requested = true;
                q.control.push_back(ControlCmd::Shutdown);
                not_empty.notify_one();
                obs_not_full.notify_all();
            }
        }
        if let Some(handle) = self._handle.lock().unwrap().take() {
            let _ = handle.join();
        }
    }
}

impl Drop for DbWriter {
    fn drop(&mut self) {
        if Arc::strong_count(&self.shared) == 2 {
            self.shutdown();
        }
    }
}

fn writer_loop(conn: &mut Connection, shared: Arc<(Mutex<WriterQueues>, Condvar, Condvar)>) {
    let (lock, not_empty, obs_not_full) = &*shared;

    loop {
        enum NextWork {
            Control(ControlCmd),
            ObsBatch(Vec<ObservationOp>),
            Exit,
        }

        let next = {
            let mut q = lock.lock().unwrap();
            loop {
                // High-priority control commands execute first, EXCEPT `FlushObs` and `Shutdown`
                // wait until all already-accepted observations have been drained (Fixes P1-11)!
                if let Some(front) = q.control.front() {
                    let waits_for_obs =
                        matches!(front, ControlCmd::FlushObs { .. } | ControlCmd::Shutdown);
                    if !waits_for_obs || q.obs.is_empty() {
                        let cmd = q.control.pop_front().unwrap();
                        break NextWork::Control(cmd);
                    }
                }

                if !q.obs.is_empty() {
                    let deadline = Instant::now() + OBS_BATCH_MAX_WAIT;
                    let mut batch = Vec::with_capacity(OBS_BATCH_MAX_ITEMS.min(q.obs.len()));
                    let mut batch_bytes = 0usize;

                    loop {
                        while batch.len() < OBS_BATCH_MAX_ITEMS && batch_bytes < OBS_BATCH_MAX_BYTES
                        {
                            if let Some(op) = q.obs.pop_front() {
                                batch_bytes += op.approx_bytes();
                                batch.push(op);
                            } else {
                                break;
                            }
                        }
                        obs_not_full.notify_all();

                        let barrier_waiting = q.control.front().is_some_and(|c| {
                            matches!(c, ControlCmd::FlushObs { .. } | ControlCmd::Shutdown)
                        });
                        let immediate_control_waiting = q.control.front().is_some_and(|c| {
                            !matches!(c, ControlCmd::FlushObs { .. } | ControlCmd::Shutdown)
                        });

                        if batch.len() >= OBS_BATCH_MAX_ITEMS
                            || batch_bytes >= OBS_BATCH_MAX_BYTES
                            || barrier_waiting
                            || immediate_control_waiting
                            || q.shutdown_requested
                        {
                            break;
                        }

                        let now = Instant::now();
                        if now >= deadline {
                            break;
                        }
                        let (guard, timeout_res) =
                            not_empty.wait_timeout(q, deadline - now).unwrap();
                        q = guard;
                        if timeout_res.timed_out() {
                            break;
                        }
                    }
                    break NextWork::ObsBatch(batch);
                }

                if q.shutdown_requested {
                    break NextWork::Exit;
                }
                q = not_empty.wait(q).unwrap();
            }
        };

        match next {
            NextWork::Exit | NextWork::Control(ControlCmd::Shutdown) => {
                let mut q = lock.lock().unwrap();
                q.accepting = false;
                q.shutdown_requested = true;
                obs_not_full.notify_all();
                break;
            }
            NextWork::Control(cmd) => {
                handle_control(conn, cmd, lock);
            }
            NextWork::ObsBatch(batch) => {
                let poisoned_keys: std::collections::HashSet<LeaseKey> = lock
                    .lock()
                    .ok()
                    .map(|q| q.failed_leases.keys().cloned().collect())
                    .unwrap_or_default();
                let batch_leases: Vec<LeaseKey> = batch
                    .iter()
                    .map(|op| {
                        let l = op.lease();
                        (l.scan_id.clone(), l.epoch)
                    })
                    .collect();

                if let Err(err) = apply_obs_batch(conn, batch, &poisoned_keys) {
                    if let Ok(mut q) = lock.lock() {
                        let is_lost = matches!(err, AtlasError::LeaseLost);
                        let err_msg = err.to_string();
                        for key in batch_leases {
                            let entry = q.failed_leases.entry(key).or_default();
                            if is_lost {
                                entry.lease_lost = true;
                            }
                            if entry.batch_error.is_none() {
                                entry.batch_error = Some(err_msg.clone());
                            }
                        }
                    }
                    tracing::warn!(error = %err, "failed to commit observation batch");
                }
            }
        }
    }
}

fn handle_control(conn: &mut Connection, cmd: ControlCmd, lock: &Mutex<WriterQueues>) {
    match cmd {
        ControlCmd::AcquireLease { scope_json, reply } => {
            // Acquire FIRST; NEVER clear another active scan's failure poisoning on AlreadyRunning! (Fixes Finding 13!)
            let res = acquire_scan_lease(conn, &scope_json);
            if let Ok(LeaseAcquireResult::Acquired(ref tok)) = res {
                if let Ok(mut q) = lock.lock() {
                    q.failed_leases.remove(&(tok.scan_id.clone(), tok.epoch));
                }
            }
            let _ = reply.send(res);
        }
        ControlCmd::RenewLease { token, reply } => {
            let res = renew_scan_lease(conn, &token);
            if matches!(res, Err(AtlasError::LeaseLost)) {
                if let Ok(mut q) = lock.lock() {
                    let entry = q
                        .failed_leases
                        .entry((token.scan_id.clone(), token.epoch))
                        .or_default();
                    entry.lease_lost = true;
                    if entry.batch_error.is_none() {
                        entry.batch_error = Some("scan lease lost during renewal".to_string());
                    }
                }
            }
            let _ = reply.send(res);
        }
        ControlCmd::ReleaseLease {
            token,
            final_state,
            coverage_json,
            reply,
        } => {
            let res = release_scan_lease(conn, &token, &final_state, &coverage_json)
                .and_then(|()| get_db_revision(conn));
            // Keep failed lease poisoned UNTIL release transaction actually SUCCEEDS (Fixes R3 Finding 13!).
            if res.is_ok() {
                if let Ok(mut q) = lock.lock() {
                    q.failed_leases.remove(&(token.scan_id.clone(), token.epoch));
                }
            }
            let _ = reply.send(res);
        }
        ControlCmd::CancelScan { scan_id, reply } => {
            let _ = reply.send(request_cancel_scan(conn, &scan_id));
        }
        ControlCmd::AddScanRoot {
            path16,
            label,
            follow_symlinks,
            max_depth,
            reply,
        } => {
            let res = (|| -> Result<(i64, i64)> {
                let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                let (id, changed) =
                    add_scan_root(&tx, &path16, &label, follow_symlinks, max_depth)?;
                let rev = if changed {
                    bump_db_revision(&tx)?
                } else {
                    get_db_revision(&tx)?
                };
                tx.commit()?;
                Ok((id, rev))
            })();
            let _ = reply.send(res);
        }
        ControlCmd::RemoveScanRoot { id, reply } => {
            let res = (|| -> Result<(bool, i64)> {
                let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                let removed = remove_scan_root(&tx, id)?;
                let rev = if removed {
                    bump_db_revision(&tx)?
                } else {
                    get_db_revision(&tx)?
                };
                tx.commit()?;
                Ok((removed, rev))
            })();
            let _ = reply.send(res);
        }
        ControlCmd::DeleteProjects { project_ids, reply } => {
            let res = (|| -> Result<(usize, i64)> {
                let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                let removed = delete_projects_by_ids(&tx, &project_ids)?;
                let rev = if removed > 0 {
                    bump_db_revision(&tx)?
                } else {
                    get_db_revision(&tx)?
                };
                tx.commit()?;
                Ok((removed, rev))
            })();
            let _ = reply.send(res);
        }
        ControlCmd::UpdateTriage {
            project_id,
            expected_user_revision,
            patch,
            reply,
        } => {
            let _ = reply.send(update_triage(
                conn,
                &project_id,
                expected_user_revision,
                &patch,
            ));
        }
        ControlCmd::FlushObs { lease, reply } => {
            let key = (lease.scan_id.clone(), lease.epoch);
            let (lease_lost, batch_error) = lock
                .lock()
                .ok()
                .and_then(|q| {
                    q.failed_leases
                        .get(&key)
                        .map(|st| (st.lease_lost, st.batch_error.clone()))
                })
                .unwrap_or((false, None));
            let res = get_db_revision(conn).map(|db_revision| FlushReceipt {
                db_revision,
                lease_lost,
                batch_error,
            });
            let _ = reply.send(res);
        }
        ControlCmd::RunInLeaseTx { lease, work, reply } => {
            let res = (|| -> Result<i64> {
                let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                validate_lease_in_tx(&tx, &lease)?;
                let mutated = work(&tx)?;
                let rev = if mutated {
                    bump_db_revision(&tx)?
                } else {
                    get_db_revision(&tx)?
                };
                tx.commit()?;
                Ok(rev)
            })();
            let _ = reply.send(res);
        }
        ControlCmd::CreatePlan {
            id,
            kind,
            at_revision,
            created_s,
            spec_json,
            reply,
        } => {
            let res = (|| -> Result<i64> {
                let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                insert_plan(&tx, &id, &kind, at_revision, created_s, &spec_json)?;
                let rev = bump_db_revision(&tx)?;
                tx.commit()?;
                Ok(rev)
            })();
            let _ = reply.send(res);
        }
        ControlCmd::BeginActionRun {
            run_id,
            plan_id,
            created_s,
            intents,
            reply,
        } => {
            let res = (|| -> Result<i64> {
                let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                begin_action_run(&tx, &run_id, &plan_id, created_s, &intents)?;
                let rev = bump_db_revision(&tx)?;
                tx.commit()?;
                Ok(rev)
            })();
            let _ = reply.send(res);
        }
        ControlCmd::UpdateActionItemIf {
            run_id,
            n,
            allowed_from,
            state,
            receipt_json,
            reply,
        } => {
            let res = (|| -> Result<(bool, i64)> {
                let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                let allowed_refs: Vec<&str> = allowed_from.iter().map(String::as_str).collect();
                let updated = update_action_item_if(
                    &tx,
                    &run_id,
                    n,
                    &allowed_refs,
                    &state,
                    receipt_json.as_deref(),
                )?;
                let rev = if updated {
                    bump_db_revision(&tx)?
                } else {
                    get_db_revision(&tx)?
                };
                tx.commit()?;
                Ok((updated, rev))
            })();
            let _ = reply.send(res);
        }
        ControlCmd::FinalizeActionRunFromItemsIfPending { run_id, reply } => {
            let res = (|| -> Result<(bool, String, i64)> {
                let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                let (updated, derived_state) =
                    finalize_action_run_from_items_if_pending(&tx, &run_id)?;
                let rev = if updated {
                    bump_db_revision(&tx)?
                } else {
                    get_db_revision(&tx)?
                };
                tx.commit()?;
                Ok((updated, derived_state, rev))
            })();
            let _ = reply.send(res);
        }
        ControlCmd::Shutdown => {}
    }
}

fn apply_obs_batch(
    conn: &mut Connection,
    batch: Vec<ObservationOp>,
    poisoned_leases: &std::collections::HashSet<LeaseKey>,
) -> Result<()> {
    if batch.is_empty() {
        return Ok(());
    }
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let mut validated_lease: Option<&LeaseToken> = None;
    let mut any_mutated = false;

    for op in &batch {
        let lease = op.lease();
        if validated_lease != Some(lease) {
            validate_lease_in_tx(&tx, lease)?;
            validated_lease = Some(lease);
        }

        match op {
            ObservationOp::UpsertResolvedProject {
                lease,
                root,
                repo_common,
                checkout_gitdir,
                project_name,
                project_kind,
                git_detected,
                git_trust,
                repo_facts_json,
                checkout_facts_json,
                evidences,
            } => {
                let (root_loc_id, m1) = upsert_location(&tx, root)?;
                any_mutated |= m1;

                let repo_id = if let Some(common_loc_in) = repo_common {
                    let (common_loc_id, m2) = upsert_location(&tx, common_loc_in)?;
                    let (rid, m3) = upsert_repository(&tx, common_loc_id)?;
                    any_mutated |= m2 || m3;
                    Some(rid)
                } else {
                    None
                };

                let co_id = if let (Some(rid), Some(gitdir_in)) = (repo_id, checkout_gitdir) {
                    let (gitdir_loc_id, m4) = upsert_location(&tx, gitdir_in)?;
                    let (cid, m5) = upsert_checkout(&tx, rid, gitdir_loc_id, root_loc_id)?;
                    any_mutated |= m4 || m5;
                    Some(cid)
                } else {
                    None
                };

                let (project_id, m6) = upsert_project(
                    &tx,
                    &ProjectUpsert {
                        name: project_name.clone(),
                        kind: *project_kind,
                        git_detected: *git_detected,
                        git_trust: git_trust.clone(),
                        root_loc: Some(root_loc_id),
                        repo_id,
                        co_id,
                    },
                )?;
                any_mutated |= m6;

                if let (Some(rid), Some(facts)) = (repo_id, repo_facts_json) {
                    any_mutated |= upsert_repo_obs(&tx, rid, &lease.scan_id, facts)?;
                }
                if let (Some(cid), Some(facts)) = (co_id, checkout_facts_json) {
                    any_mutated |= upsert_checkout_obs(&tx, cid, &lease.scan_id, facts)?;
                }

                for (ev, ev_loc_in, binding_raw_loc, basis) in evidences {
                    let binding_loc_id = if let Some(specific_loc) = ev_loc_in {
                        let (ev_loc_id, m_evl) = upsert_location(&tx, specific_loc)?;
                        any_mutated |= m_evl;
                        ev_loc_id
                    } else {
                        root_loc_id
                    };
                    let mut ev_copy = ev.clone();
                    if ev_copy.loc_id.is_none() {
                        ev_copy.loc_id = Some(binding_loc_id);
                    }
                    let (ev_id, m7) = upsert_evidence(&tx, &ev_copy)?;
                    let m8 = link_evidence_project(
                        &tx,
                        ev_id,
                        &project_id,
                        basis,
                        binding_raw_loc.as_deref().or(ev_copy.raw_locator.as_deref()),
                        Some(binding_loc_id),
                        &lease.scan_id,
                    )?;
                    any_mutated |= m7 || m8;
                }
            }
            ObservationOp::UpsertStandaloneEvidence {
                location, evidence, ..
            } => {
                let mut ev_copy = evidence.clone();
                if let Some(loc_in) = location {
                    let (loc_id, m1) = upsert_location(&tx, loc_in)?;
                    any_mutated |= m1;
                    ev_copy.loc_id = Some(loc_id);
                }
                let (_ev_id, m2) = upsert_evidence(&tx, &ev_copy)?;
                any_mutated |= m2;
            }
            ObservationOp::UpsertCandidateEdge {
                src_project_id,
                dst_project_id,
                kind,
                ..
            } => {
                any_mutated |= upsert_project_edge(&tx, src_project_id, dst_project_id, kind)?;
            }
            ObservationOp::MarkSourceAbsent {
                lease,
                source,
                now_s,
                scoped_root_path16s,
                reply,
            } => {
                // NEVER mark prior evidence absent if ANY earlier batch for this exact lease failed (Fixes P1-11 & Finding 13)!
                if poisoned_leases.contains(&(lease.scan_id.clone(), lease.epoch)) {
                    continue;
                }
                let count = mark_source_absent_evidence(
                    &tx,
                    source,
                    &lease.scan_id,
                    *now_s,
                    scoped_root_path16s.as_deref(),
                )?;
                if count > 0 {
                    any_mutated = true;
                }
                if let Some(slot) = reply {
                    if let Ok(mut guard) = slot.lock() {
                        *guard = Some(count);
                    }
                }
            }
        }
    }

    if any_mutated {
        bump_db_revision(&tx)?;
    }
    tx.commit()?;
    Ok(())
}
