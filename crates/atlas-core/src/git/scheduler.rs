use crate::error::{AtlasError, Result};
use crate::git::probe::{GIT_DEFAULT_MAX_OUT, GitRunner};
use crate::platform::{CrossProcessQuota, ProcessOutput, QuotaPriority, QuotaWeight};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;

/// Bounded foreground / background queue limits (Spec §6).
pub const FG_QUEUE_CAP: usize = 32;
pub const BG_QUEUE_CAP: usize = 128;

/// Coalescing key `(common_id, op, args)` per Spec §6.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct GitOpKey {
    pub common_id: String,
    pub op: String,
    pub args: Vec<String>,
}

/// Full effective coalescing key including `cwd`, `env_extra` (e.g. `GIT_CONFIG_COUNT` filter
/// overrides), and `max_stdout_bytes` so jobs with different effective environments NEVER coalesce!
/// (Fixes R5 Item 1!)
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CoalesceKey {
    key: GitOpKey,
    cwd: Option<PathBuf>,
    env_extra: BTreeMap<String, String>,
    max_stdout_bytes: usize,
}

impl CoalesceKey {
    fn from_req(req: &GitJobRequest) -> Self {
        Self {
            key: req.key.clone(),
            cwd: req.cwd.clone(),
            env_extra: req.env_extra.clone(),
            max_stdout_bytes: req.max_stdout_bytes,
        }
    }
}

#[derive(Debug, Clone)]
pub struct GitJobRequest {
    pub key: GitOpKey,
    pub args: Vec<String>,
    pub cwd: Option<PathBuf>,
    pub env_extra: BTreeMap<String, String>,
    pub volume_key: String,
    pub priority: QuotaPriority,
    pub weight: QuotaWeight,
    pub timeout: Duration,
    pub max_stdout_bytes: usize,
    pub cancel: CancellationToken,
}

impl GitJobRequest {
    pub fn simple(
        key: GitOpKey,
        args: Vec<String>,
        volume_key: String,
        priority: QuotaPriority,
        weight: QuotaWeight,
        timeout: Duration,
        cancel: CancellationToken,
    ) -> Self {
        Self {
            key,
            args,
            cwd: None,
            env_extra: BTreeMap::new(),
            volume_key,
            priority,
            weight,
            timeout,
            max_stdout_bytes: GIT_DEFAULT_MAX_OUT,
            cancel,
        }
    }
}

struct ActorSubmission {
    waiter_id: u64,
    req: GitJobRequest,
    reply: oneshot::Sender<Result<ProcessOutput>>,
}

struct QueuedJob {
    gen_id: u64,
    key: CoalesceKey,
    args: Vec<String>,
    cwd: Option<PathBuf>,
    env_extra: BTreeMap<String, String>,
    volume_key: String,
    priority: QuotaPriority,
    weight: QuotaWeight,
    timeout: Duration,
    max_stdout_bytes: usize,
    shared_cancel: CancellationToken,
}

struct InFlightEntry {
    gen_id: u64,
    waiters: Vec<(u64, oneshot::Sender<Result<ProcessOutput>>)>,
    running: bool,
    priority: QuotaPriority,
    shared_cancel: CancellationToken,
}

enum ActorEvent {
    Submit(ActorSubmission),
    JobDone {
        key: CoalesceKey,
        gen_id: u64,
        result: Result<ProcessOutput>,
    },
}

/// Handle to the single Tokio Git Scheduler Actor (Spec §6; Fixes P2-1 & Finding 20!).
///
/// Guarantees:
/// - Foreground (cap 32) / Background (cap 128) bounded queues (including promotion cap check!)
/// - Global 4 slots (Background capped at 3; slot 4 reserved for Foreground) via `LockFileEx`
/// - Per-waiter independent cancellation delivered reliably on a dedicated control channel
///   with closed-waiter pruning!
/// - Monotonic `gen_id` per dispatch so stale `JobDone` events from a cancelled job NEVER
///   collide with or complete a re-submitted job sharing the same `CoalesceKey`!
/// - Weak completion sender inside actor so dropping all `GitScheduler` handles cleanly stops actor!
#[derive(Clone)]
pub struct GitScheduler {
    tx: mpsc::Sender<ActorEvent>,
    cancel_tx: mpsc::UnboundedSender<(CoalesceKey, u64)>,
    runner: Arc<GitRunner>,
    quota: CrossProcessQuota,
    next_waiter_id: Arc<AtomicU64>,
}

impl GitScheduler {
    pub fn spawn(
        handle: &tokio::runtime::Handle,
        runner: GitRunner,
        quota: CrossProcessQuota,
    ) -> Self {
        let (tx, rx) = mpsc::channel::<ActorEvent>(FG_QUEUE_CAP + BG_QUEUE_CAP + 32);
        let (cancel_tx, cancel_rx) = mpsc::unbounded_channel::<(CoalesceKey, u64)>();
        let runner_arc = Arc::new(runner);
        // Hold ONLY a WeakSender inside the actor so dropping all `GitScheduler` clones closes `rx`!
        let weak_self = tx.downgrade();
        let runner_loop = Arc::clone(&runner_arc);
        let quota_loop = quota.clone();

        handle.spawn(async move {
            scheduler_actor_loop(rx, cancel_rx, weak_self, runner_loop, quota_loop).await;
        });

        Self {
            tx,
            cancel_tx,
            runner: runner_arc,
            quota,
            next_waiter_id: Arc::new(AtomicU64::new(1)),
        }
    }

    pub fn runner(&self) -> &GitRunner {
        &self.runner
    }

    pub fn quota(&self) -> &CrossProcessQuota {
        &self.quota
    }

    pub async fn execute(&self, req: GitJobRequest) -> Result<ProcessOutput> {
        if req.cancel.is_cancelled() {
            return Err(AtlasError::Cancelled);
        }
        let waiter_id = self.next_waiter_id.fetch_add(1, Ordering::Relaxed);
        let key = CoalesceKey::from_req(&req);
        let caller_cancel = req.cancel.clone();
        let (reply_tx, reply_rx) = oneshot::channel();

        self.tx
            .send(ActorEvent::Submit(ActorSubmission {
                waiter_id,
                req,
                reply: reply_tx,
            }))
            .await
            .map_err(|_| AtlasError::Git("git scheduler actor stopped".to_string()))?;

        // Independent per-waiter cancellation via reliable unbounded control channel (Fixes Finding 20!).
        tokio::select! {
            res = reply_rx => {
                res.map_err(|_| AtlasError::Git("git scheduler dropped reply".to_string()))?
            }
            _ = caller_cancel.cancelled() => {
                let _ = self.cancel_tx.send((key, waiter_id));
                Err(AtlasError::Cancelled)
            }
        }
    }
}

async fn scheduler_actor_loop(
    mut rx: mpsc::Receiver<ActorEvent>,
    mut cancel_rx: mpsc::UnboundedReceiver<(CoalesceKey, u64)>,
    weak_self: mpsc::WeakSender<ActorEvent>,
    runner: Arc<GitRunner>,
    quota: CrossProcessQuota,
) {
    let mut fg_queue: VecDeque<QueuedJob> = VecDeque::new();
    let mut bg_queue: VecDeque<QueuedJob> = VecDeque::new();
    let mut in_flight: HashMap<CoalesceKey, InFlightEntry> = HashMap::new();
    let mut next_gen_id: u64 = 1;

    let mut retry_tick = tokio::time::interval(Duration::from_millis(25));
    retry_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            biased;
            Some((key, waiter_id)) = cancel_rx.recv() => {
                handle_cancel_waiter(&key, waiter_id, &mut fg_queue, &mut bg_queue, &mut in_flight);
            }
            maybe_ev = rx.recv() => {
                let Some(ev) = maybe_ev else {
                    for (_k, entry) in in_flight.drain() {
                        entry.shared_cancel.cancel();
                        dispatch_result(entry.waiters, Err(AtlasError::Cancelled));
                    }
                    break;
                };
                match ev {
                    ActorEvent::Submit(sub) => {
                        handle_submit(sub, &mut next_gen_id, &mut fg_queue, &mut bg_queue, &mut in_flight);
                    }
                    ActorEvent::JobDone { key, gen_id, result } => {
                        // Match generation ID strictly so a cancelled prior worker NEVER removes/answers a newer job!
                        let matches_gen = in_flight
                            .get(&key)
                            .is_some_and(|e| e.gen_id == gen_id);
                        if matches_gen {
                            if let Some(entry) = in_flight.remove(&key) {
                                dispatch_result(entry.waiters, result);
                            }
                        }
                    }
                }
            }
            _ = retry_tick.tick(), if !fg_queue.is_empty() || !bg_queue.is_empty() || !in_flight.is_empty() => {
                prune_closed_waiters(&mut fg_queue, &mut bg_queue, &mut in_flight);
            }
        }

        dispatch_ready_queue(&mut fg_queue, &mut in_flight, &weak_self, &runner, &quota);
        dispatch_ready_queue(&mut bg_queue, &mut in_flight, &weak_self, &runner, &quota);
    }
}

fn prune_closed_waiters(
    fg_queue: &mut VecDeque<QueuedJob>,
    bg_queue: &mut VecDeque<QueuedJob>,
    in_flight: &mut HashMap<CoalesceKey, InFlightEntry>,
) {
    let mut abandoned: Vec<(CoalesceKey, u64)> = Vec::new();
    for (k, entry) in in_flight.iter_mut() {
        entry.waiters.retain(|(_, tx)| !tx.is_closed());
        if entry.waiters.is_empty() {
            abandoned.push((k.clone(), entry.gen_id));
        }
    }
    for (k, gen_id) in abandoned {
        if let Some(entry) = in_flight.remove(&k) {
            entry.shared_cancel.cancel();
            if !entry.running {
                fg_queue.retain(|j| !(j.key == k && j.gen_id == gen_id));
                bg_queue.retain(|j| !(j.key == k && j.gen_id == gen_id));
            }
        }
    }
}

fn handle_submit(
    sub: ActorSubmission,
    next_gen_id: &mut u64,
    fg_queue: &mut VecDeque<QueuedJob>,
    bg_queue: &mut VecDeque<QueuedJob>,
    in_flight: &mut HashMap<CoalesceKey, InFlightEntry>,
) {
    let key = CoalesceKey::from_req(&sub.req);

    if let Some(existing) = in_flight.get_mut(&key) {
        existing.waiters.retain(|(_, tx)| !tx.is_closed());
        if !existing.waiters.is_empty() {
            // Coalesce identical `(common_id, op, args)` request!
            if sub.req.priority == QuotaPriority::Foreground
                && existing.priority == QuotaPriority::Background
                && !existing.running
            {
                if fg_queue.len() < FG_QUEUE_CAP {
                    let target_gen = existing.gen_id;
                    if let Some(pos) = bg_queue
                        .iter()
                        .position(|j| j.key == key && j.gen_id == target_gen)
                    {
                        if let Some(mut job) = bg_queue.remove(pos) {
                            job.priority = QuotaPriority::Foreground;
                            fg_queue.push_back(job);
                            existing.priority = QuotaPriority::Foreground;
                        }
                    }
                }
            }
            existing.waiters.push((sub.waiter_id, sub.reply));
            return;
        }
        // All prior waiters were already dropped; cancel & evict stale entry before starting fresh gen!
        if let Some(stale) = in_flight.remove(&key) {
            stale.shared_cancel.cancel();
            if !stale.running {
                fg_queue.retain(|j| !(j.key == key && j.gen_id == stale.gen_id));
                bg_queue.retain(|j| !(j.key == key && j.gen_id == stale.gen_id));
            }
        }
    }

    let (queue, cap) = match sub.req.priority {
        QuotaPriority::Foreground => (fg_queue, FG_QUEUE_CAP),
        QuotaPriority::Background => (bg_queue, BG_QUEUE_CAP),
    };
    if queue.len() >= cap {
        let _ = sub.reply.send(Err(AtlasError::Git(format!(
            "git scheduler {:?} queue full (cap={cap})",
            sub.req.priority
        ))));
        return;
    }

    let gen_id = *next_gen_id;
    *next_gen_id = next_gen_id.wrapping_add(1).max(1);

    // Create a dedicated job-scoped cancellation token decoupled from any single waiter!
    let shared_cancel = CancellationToken::new();
    in_flight.insert(
        key.clone(),
        InFlightEntry {
            gen_id,
            waiters: vec![(sub.waiter_id, sub.reply)],
            running: false,
            priority: sub.req.priority,
            shared_cancel: shared_cancel.clone(),
        },
    );
    queue.push_back(QueuedJob {
        gen_id,
        key,
        args: sub.req.args,
        cwd: sub.req.cwd,
        env_extra: sub.req.env_extra,
        volume_key: sub.req.volume_key,
        priority: sub.req.priority,
        weight: sub.req.weight,
        timeout: sub.req.timeout,
        max_stdout_bytes: sub.req.max_stdout_bytes,
        shared_cancel,
    });
}

fn handle_cancel_waiter(
    key: &CoalesceKey,
    waiter_id: u64,
    fg_queue: &mut VecDeque<QueuedJob>,
    bg_queue: &mut VecDeque<QueuedJob>,
    in_flight: &mut HashMap<CoalesceKey, InFlightEntry>,
) {
    let should_cancel_job = if let Some(entry) = in_flight.get_mut(key) {
        entry
            .waiters
            .retain(|(wid, tx)| *wid != waiter_id && !tx.is_closed());
        entry.waiters.is_empty()
    } else {
        false
    };

    if should_cancel_job {
        if let Some(entry) = in_flight.remove(key) {
            entry.shared_cancel.cancel();
            if !entry.running {
                fg_queue.retain(|j| !(j.key == *key && j.gen_id == entry.gen_id));
                bg_queue.retain(|j| !(j.key == *key && j.gen_id == entry.gen_id));
            }
        }
    }
}

fn dispatch_ready_queue(
    queue: &mut VecDeque<QueuedJob>,
    in_flight: &mut HashMap<CoalesceKey, InFlightEntry>,
    weak_self: &mpsc::WeakSender<ActorEvent>,
    runner: &Arc<GitRunner>,
    quota: &CrossProcessQuota,
) {
    let mut deferred = VecDeque::new();

    while let Some(job) = queue.pop_front() {
        let is_current = in_flight
            .get(&job.key)
            .is_some_and(|e| e.gen_id == job.gen_id);
        if !is_current || job.shared_cancel.is_cancelled() {
            if is_current {
                if let Some(entry) = in_flight.remove(&job.key) {
                    dispatch_result(entry.waiters, Err(AtlasError::Cancelled));
                }
            }
            continue;
        }

        match quota.try_acquire(job.priority, &job.volume_key, job.weight) {
            Ok(Some(lease)) => {
                if let Some(entry) = in_flight.get_mut(&job.key) {
                    entry.running = true;
                }
                let runner_c = Arc::clone(runner);
                let weak_c = weak_self.clone();
                let key = job.key;
                let gen_id = job.gen_id;
                let args = job.args;
                let cwd = job.cwd;
                let env_extra = job.env_extra;
                let timeout = job.timeout;
                let max_stdout = job.max_stdout_bytes;
                let cancel = job.shared_cancel;

                tokio::spawn(async move {
                    let result = tokio::task::spawn_blocking(move || {
                        let _quota_guard = lease;
                        runner_c.run_git_with_options(
                            &args,
                            cwd.as_deref(),
                            &env_extra,
                            timeout,
                            max_stdout,
                            &cancel,
                        )
                    })
                    .await
                    .unwrap_or_else(|e| Err(AtlasError::Git(format!("git worker panicked: {e}"))));

                    if let Some(tx) = weak_c.upgrade() {
                        let _ = tx.send(ActorEvent::JobDone { key, gen_id, result }).await;
                    }
                });
            }
            Ok(None) => {
                deferred.push_back(job);
            }
            Err(err) => {
                if is_current {
                    if let Some(entry) = in_flight.remove(&job.key) {
                        dispatch_result(entry.waiters, Err(err));
                    }
                }
            }
        }
    }

    while let Some(d) = deferred.pop_back() {
        queue.push_front(d);
    }
}

fn dispatch_result(
    mut waiters: Vec<(u64, oneshot::Sender<Result<ProcessOutput>>)>,
    result: Result<ProcessOutput>,
) {
    if waiters.is_empty() {
        return;
    }
    let (_, last) = waiters.pop().unwrap();
    for (_, w) in waiters {
        let cloned = match &result {
            Ok(o) => Ok(o.clone()),
            Err(e) => Err(clone_err(e)),
        };
        let _ = w.send(cloned);
    }
    let _ = last.send(result);
}

fn clone_err(err: &AtlasError) -> AtlasError {
    match err {
        AtlasError::Cancelled => AtlasError::Cancelled,
        other => AtlasError::Git(other.to_string()),
    }
}
