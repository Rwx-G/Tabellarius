//! The one writer of each database (AD-3, AD-5): submissions wait in its
//! queue and run one at a time, each in one transaction, on the store's
//! blocking pool. The writer holds a pool thread only while it has work,
//! and gives the thread back between submissions so readers and other
//! writers are served. The queue holds at most
//! [`STORE_SUBMISSION_CHANNEL_DEPTH`] submissions; a submitter waits for a
//! free slot.

use std::any::{Any, TypeId};
use std::collections::{BTreeSet, VecDeque};
use std::marker::PhantomData;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};

use rusqlite::{Connection, OptionalExtension, Transaction};
use tabellarius_types::actor::{Actor, Origin};
use tabellarius_types::family::FamilyId;
use tabellarius_types::limits::STORE_SUBMISSION_CHANNEL_DEPTH;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, oneshot};

use crate::blobs::{self, BlobScope, clear_marks};
use crate::consumers::{WatermarkAdvance, advance_watermarks, check_advances};
use crate::database::{
    Database, DatabaseName, StaleDerived, lock, record_awaited_build, record_builder,
};
use crate::error::StoreError;
use crate::freshness;
use crate::intents::{IntentStep, record_step};
use crate::moves::moves_a_message;
use crate::ops::{BoxError, CodecError, OpFamily, Seq, Variant, encode_payload};
use crate::pool::{OnPool, PoolHandle};
use crate::registry::{DerivedEntry, OPLOG_TABLE, Registry, quoted};
use crate::tx::{BatchContext, ConfinedAccess, Denial, DerivedTx, OwnedTables, Prepare, Scope, Tx};
use crate::{OpenState, WriterStopped};

/// The step of an op that failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// The family's `prepare`.
    Prepare,
    /// The family's `apply`.
    Apply,
    /// Writing the derived rows a batch carries.
    DeriveRows,
    /// A derived table's builder.
    Rebuild,
    /// What a derived table needs outside of its builds
    /// ([`Store::tend_derived`](crate::Store::tend_derived)).
    Tend,
}

impl std::fmt::Display for Step {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Step::Prepare => "prepare",
            Step::Apply => "apply",
            Step::DeriveRows => "writing derived rows",
            Step::Rebuild => "the builder",
            Step::Tend => "tending the table",
        })
    }
}

/// Why an op of a submission failed. The whole submission was rolled back.
#[derive(Debug, thiserror::Error)]
pub enum OpFailure {
    /// The family's `prepare` returned an error.
    #[error("prepare failed: {0}")]
    Prepare(#[source] Box<dyn std::error::Error + Send + Sync>),

    /// The family's `apply` returned an error.
    #[error("apply failed: {0}")]
    Apply(#[source] Box<dyn std::error::Error + Send + Sync>),

    /// The derived-row writer a batch carries, or a builder, returned an
    /// error.
    #[error("{step} failed: {source}")]
    Derived {
        /// Where.
        step: Step,
        /// The family's error.
        #[source]
        source: BoxError,
    },

    /// The family's code panicked.
    #[error("{step} panicked: {message}")]
    Panicked {
        /// Where.
        step: Step,
        /// The panic's message, when it carried text.
        message: String,
    },

    /// The family's code ran a statement the write connection refused,
    /// whether or not it handled the error it got.
    #[error("{step} was refused: {denial}")]
    Refused {
        /// Where.
        step: Step,
        /// What was refused.
        denial: Denial,
    },

    /// The prepared op did not encode.
    #[error("the prepared op does not encode: {0}")]
    Codec(#[source] CodecError),
}

/// An op of a batch, with its family's type erased.
trait PendingOp: Send {
    fn family(&self) -> FamilyId;
    fn family_type(&self) -> TypeId;
    fn variant(&self) -> u16;
    fn prepare(self: Box<Self>, prepare: &mut Prepare<'_>)
    -> Result<Box<dyn PendingOp>, OpFailure>;
    fn apply(&self, tx: &Tx<'_>) -> Result<(), OpFailure>;
    fn encode(&self) -> Result<Vec<u8>, CodecError>;
    /// The value it raises its database's `seq` above, when it is a
    /// sequence raise.
    fn raised_above(&self) -> Option<u64>;
    fn into_any(self: Box<Self>) -> Box<dyn Any + Send>;
}

struct Pending<F: OpFamily> {
    op: F::Op,
    family: PhantomData<fn() -> F>,
}

impl<F: OpFamily> PendingOp for Pending<F> {
    fn family(&self) -> FamilyId {
        F::ID
    }

    fn family_type(&self) -> TypeId {
        TypeId::of::<F>()
    }

    fn variant(&self) -> u16 {
        F::variant(&self.op)
    }

    fn prepare(
        self: Box<Self>,
        prepare: &mut Prepare<'_>,
    ) -> Result<Box<dyn PendingOp>, OpFailure> {
        let op =
            F::prepare(self.op, prepare).map_err(|error| OpFailure::Prepare(Box::new(error)))?;
        Ok(Box::new(Pending::<F> {
            op,
            family: PhantomData,
        }))
    }

    fn apply(&self, tx: &Tx<'_>) -> Result<(), OpFailure> {
        F::apply(&self.op, tx).map_err(|error| OpFailure::Apply(Box::new(error)))
    }

    fn encode(&self) -> Result<Vec<u8>, CodecError> {
        F::encode(&self.op)
    }

    fn raised_above(&self) -> Option<u64> {
        crate::sequence::raised_above::<F>(&self.op)
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any + Send> {
        Box::new(self.op)
    }
}

/// The derived rows a batch carries for one derived table.
struct PendingDerived {
    family: FamilyId,
    family_type: TypeId,
    table: &'static str,
    write: DeriveRows,
}

/// Writes derived rows, given the batch's ops as prepared.
type DeriveRows = Box<dyn FnOnce(&Committed, &DerivedTx<'_>) -> Result<(), BoxError> + Send>;

/// An ordered batch of ops, possibly of several families, that one
/// database's writer applies and logs in one transaction: all of it
/// commits, or none of it. It carries derived rows (AD-17) for the
/// derived tables its ops change, written in the same transaction after
/// every op applied, and never logged: rows for each derived table its
/// ops' variants change ([`Variant::derived`]) and each one that follows
/// them from another family
/// ([`DerivedTable::carried_by`](crate::DerivedTable::carried_by)), once per
/// table.
///
/// The actor, the origin and the time are the caller's: every op of the
/// batch records them in its envelope. A durable consumer's batch also
/// advances its watermark in the same transaction
/// ([`Batch::advance_watermark`]), and the batch of a cross-store flow
/// records its intent step in it ([`crate::Store::start_intent`]).
pub struct Batch {
    actor: Actor,
    origin: Origin,
    at_unix_ms: i64,
    ops: Vec<Box<dyn PendingOp>>,
    derived: Vec<PendingDerived>,
    pub(crate) watermarks: Vec<WatermarkAdvance>,
    pub(crate) intent: Option<IntentStep>,
}

impl Batch {
    /// An empty batch made by `actor` through `origin` at `at_unix_ms`
    /// (UTC Unix milliseconds, read from the caller's clock).
    pub fn new(actor: Actor, origin: Origin, at_unix_ms: i64) -> Self {
        Self {
            actor,
            origin,
            at_unix_ms,
            ops: Vec::new(),
            derived: Vec::new(),
            watermarks: Vec::new(),
            intent: None,
        }
    }

    /// Appends `op` of family `F`.
    pub fn push<F: OpFamily>(&mut self, op: F::Op) -> &mut Self {
        self.ops.push(Box::new(Pending::<F> {
            op,
            family: PhantomData,
        }));
        self
    }

    /// Carries derived rows for `table`, a derived table of family `F`
    /// (the batch must have an op of `F`, or one the table is
    /// [carried by](crate::DerivedTable::carried_by)): once every op applied, the
    /// writer runs `write` in the batch's transaction with the ops as
    /// prepared (their ids and positions) and a [`DerivedTx`] that reaches
    /// `table` only. The rows are not logged; an error, a panic or a
    /// refused statement fails the whole batch
    /// ([`StoreError::DerivedFailed`]). A batch carries rows for a table
    /// once ([`StoreError::DerivedRowsTwice`]), and must carry them for
    /// every table its ops' variants change
    /// ([`StoreError::DerivedRowsMissing`]).
    pub fn derive<F: OpFamily>(
        &mut self,
        table: &'static str,
        write: impl FnOnce(&Committed, &DerivedTx<'_>) -> Result<(), F::Error> + Send + 'static,
    ) -> &mut Self {
        self.derived.push(PendingDerived {
            family: F::ID,
            family_type: TypeId::of::<F>(),
            table,
            write: Box::new(move |committed, tx| {
                write(committed, tx).map_err(|error| -> BoxError { Box::new(error) })
            }),
        });
        self
    }

    /// The number of ops.
    pub fn len(&self) -> usize {
        self.ops.len()
    }

    /// Whether the batch holds no op.
    pub fn is_empty(&self) -> bool {
        self.ops.is_empty()
    }

    /// The family, its type and the variant of each op, in batch order.
    pub(crate) fn op_kinds(&self) -> impl Iterator<Item = (FamilyId, TypeId, u16)> + '_ {
        self.ops
            .iter()
            .map(|op| (op.family(), op.family_type(), op.variant()))
    }
}

/// A committed batch: each op's position in the `oplog` and the op as its
/// `prepare` left it (with the ids it allocated), in batch order. A
/// batch's derived-row writers see the same, before the commit.
pub struct Committed {
    ops: Vec<(Seq, Box<dyn Any + Send>)>,
}

impl Committed {
    /// The number of ops.
    pub fn len(&self) -> usize {
        self.ops.len()
    }

    /// Whether the batch held no op.
    pub fn is_empty(&self) -> bool {
        self.ops.is_empty()
    }

    /// The position of op `index` in the `oplog`.
    pub fn seq(&self, index: usize) -> Option<Seq> {
        self.ops.get(index).map(|(seq, _)| *seq)
    }

    /// Op `index` as prepared, when it is an op of family `F`.
    pub fn op<F: OpFamily>(&self, index: usize) -> Option<&F::Op> {
        self.ops.get(index)?.1.downcast_ref()
    }
}

/// The slots of a writer's queue.
const SUBMISSION_SLOTS: usize = {
    assert!(
        STORE_SUBMISSION_CHANNEL_DEPTH > 0,
        "a writer needs a queue slot"
    );
    assert!(STORE_SUBMISSION_CHANNEL_DEPTH <= Semaphore::MAX_PERMITS as u64);
    STORE_SUBMISSION_CHANNEL_DEPTH as usize
};

pub(crate) struct Submission {
    pub(crate) batch: Batch,
    pub(crate) reply: oneshot::Sender<Result<Committed, StoreError>>,
    /// The queue slot it holds until the writer takes it.
    pub(crate) slot: OwnedSemaphorePermit,
}

/// The answer to a probe of a writer ([`crate::WriterProbe`]).
pub(crate) type ProbeReply = oneshot::Sender<Result<(), StoreError>>;

enum Stopped {
    Closed,
    Died(String),
}

struct QueueState {
    /// At most [`SUBMISSION_SLOTS`] long: each holds a slot. A batch whose
    /// caller dropped its future once queued stays queued and commits.
    pending: VecDeque<Submission>,
    /// The probes waiting for the next step. They hold no slot and go ahead
    /// of the submissions, so a full queue on a working writer never delays
    /// an answer past the submission running.
    probes: Vec<ProbeReply>,
    /// Whether a step is queued on the pool or running.
    scheduled: bool,
    stopped: Option<Stopped>,
}

impl QueueState {
    fn refusal(&self, database: &Path) -> Option<StoreError> {
        match &self.stopped {
            Some(Stopped::Closed) => Some(StoreError::Closed),
            Some(Stopped::Died(reason)) => Some(StoreError::WriterStopped {
                database: database.to_path_buf(),
                reason: reason.clone(),
            }),
            None => None,
        }
    }

    /// What a probe of a stopped queue is answered: a closed database has
    /// no writer to be stuck.
    fn probe_answer(&self, database: &Path) -> Result<(), StoreError> {
        match self.refusal(database) {
            None | Some(StoreError::Closed) => Ok(()),
            Some(died) => Err(died),
        }
    }
}

/// The queue of one database's writer and its failure counter.
pub(crate) struct WriterQueue {
    state: Mutex<QueueState>,
    pub(crate) slots: Arc<Semaphore>,
    op_failures: AtomicU64,
}

impl WriterQueue {
    pub(crate) fn new() -> Self {
        Self {
            state: Mutex::new(QueueState {
                pending: VecDeque::new(),
                probes: Vec::new(),
                scheduled: false,
                stopped: None,
            }),
            slots: Arc::new(Semaphore::new(SUBMISSION_SLOTS)),
            op_failures: AtomicU64::new(0),
        }
    }

    /// Why the queue takes no submission, once it does not.
    fn refusal(&self, database: &Path) -> Option<StoreError> {
        lock(&self.state).refusal(database)
    }

    /// Waits for a free slot of the queue.
    pub(crate) async fn slot(&self, database: &Path) -> Result<OwnedSemaphorePermit, StoreError> {
        Arc::clone(&self.slots)
            .acquire_owned()
            .await
            .map_err(|_| self.refusal(database).unwrap_or(StoreError::Closed))
    }

    /// Queues `submission`; true when the caller must schedule a step.
    /// The stopped check and the push are one critical section, so nothing
    /// is queued behind a [`WriterQueue::stop`].
    pub(crate) fn enqueue(
        &self,
        submission: Submission,
        database: &Path,
    ) -> Result<bool, StoreError> {
        let mut state = lock(&self.state);
        if let Some(refusal) = state.refusal(database) {
            return Err(refusal);
        }
        state.pending.push_back(submission);
        Ok(!std::mem::replace(&mut state.scheduled, true))
    }

    /// Queues a probe; true when the caller must schedule a step. A closed
    /// queue answers at once that its writer is not stuck, a dead writer's
    /// that it died.
    pub(crate) fn enqueue_probe(&self, reply: ProbeReply, database: &Path) -> bool {
        let mut state = lock(&self.state);
        if state.stopped.is_some() {
            let answer = state.probe_answer(database);
            drop(state);
            let _ = reply.send(answer);
            return false;
        }
        // A probe nobody waits for any more must not pile up behind a stuck
        // writer.
        state.probes.retain(|waiting| !waiting.is_closed());
        state.probes.push(reply);
        !std::mem::replace(&mut state.scheduled, true)
    }

    /// The probes and the submission the next step serves; when there is
    /// neither, the writer goes idle.
    fn next(&self) -> (Vec<ProbeReply>, Option<Submission>) {
        let mut state = lock(&self.state);
        let probes = std::mem::take(&mut state.probes);
        let next = state.pending.pop_front();
        if next.is_none() && probes.is_empty() {
            state.scheduled = false;
        }
        (probes, next)
    }

    /// After a step: true when another submission or probe waits, so the
    /// step must be scheduled again; otherwise the writer goes idle.
    fn more(&self) -> bool {
        let mut state = lock(&self.state);
        state.scheduled = !state.pending.is_empty() || !state.probes.is_empty();
        state.scheduled
    }

    fn stop(&self, stopped: Stopped, database: &Path) {
        let (pending, probes, died) = {
            let mut state = lock(&self.state);
            if state.stopped.is_none() {
                state.stopped = Some(stopped);
            }
            // A step still running finds nothing to take and stops; one
            // that never got scheduled must not keep the queue busy.
            state.scheduled = false;
            let died = match &state.stopped {
                Some(Stopped::Died(reason)) => Some(reason.clone()),
                _ => None,
            };
            let probes: Vec<_> = std::mem::take(&mut state.probes)
                .into_iter()
                .map(|probe| (probe, state.probe_answer(database)))
                .collect();
            (std::mem::take(&mut state.pending), probes, died)
        };
        self.slots.close();
        for (probe, answer) in probes {
            let _ = probe.send(answer);
        }
        for submission in pending {
            let error =
                died.as_ref()
                    .map_or(StoreError::Closed, |reason| StoreError::WriterStopped {
                        database: database.to_path_buf(),
                        reason: reason.clone(),
                    });
            let _ = submission.reply.send(Err(error));
        }
    }

    /// Refuses every later submission and fails the waiting ones with
    /// [`StoreError::Closed`]; a submission already running finishes.
    pub(crate) fn close(&self, database: &Path) {
        self.stop(Stopped::Closed, database);
    }

    /// Fails every waiting submission and every later one with the
    /// writer's death.
    #[cfg(test)]
    pub(crate) fn stop_after_death(&self, reason: String, database: &Path) {
        self.stop(Stopped::Died(reason), database);
    }

    /// Whether it still takes submissions: neither closed nor dead.
    pub(crate) fn accepts(&self) -> bool {
        lock(&self.state).stopped.is_none()
    }

    pub(crate) fn alive(&self) -> bool {
        !matches!(lock(&self.state).stopped, Some(Stopped::Died(_)))
    }

    /// Whether no submission or probe waits or runs.
    pub(crate) fn idle(&self) -> bool {
        let state = lock(&self.state);
        state.pending.is_empty() && state.probes.is_empty() && !state.scheduled
    }

    /// The submissions waiting in the queue.
    #[cfg(test)]
    pub(crate) fn queued(&self) -> usize {
        lock(&self.state).pending.len()
    }

    pub(crate) fn op_failures(&self) -> u64 {
        self.op_failures.load(Ordering::Relaxed)
    }
}

/// Queues `batch` on the writer of `database`, waiting for a free slot
/// first, and waits for its commit.
pub(crate) async fn submit(
    pool: &PoolHandle,
    state: &Arc<OpenState>,
    database: Arc<Database>,
    batch: Batch,
) -> Result<Committed, StoreError> {
    let slot = database.queue.slot(database.path()).await?;
    let (reply, outcome) = oneshot::channel();
    if database
        .queue
        .enqueue(Submission { batch, reply, slot }, database.path())?
        && let Err(error) = schedule(pool, Arc::downgrade(state), Arc::downgrade(&database))
    {
        writer_died(
            state,
            &database,
            format!("cannot schedule the writer: {error}"),
        );
    }
    outcome.await.map_err(|_| StoreError::Closed)?
}

/// Sends a probe through the writer of `database`: the receiver resolves
/// once the writer took it from its queue and got hold of the write
/// connection. It opens no transaction, so it commits nothing.
pub(crate) fn probe(
    pool: &PoolHandle,
    state: &Arc<OpenState>,
    database: &Arc<Database>,
) -> oneshot::Receiver<Result<(), StoreError>> {
    let (reply, answer) = oneshot::channel();
    if database.queue.enqueue_probe(reply, database.path())
        && let Err(error) = schedule(pool, Arc::downgrade(state), Arc::downgrade(database))
    {
        writer_died(
            state,
            database,
            format!("cannot schedule the writer: {error}"),
        );
    }
    answer
}

fn schedule(
    pool: &PoolHandle,
    state: Weak<OpenState>,
    database: Weak<Database>,
) -> Result<(), StoreError> {
    let handle = pool.clone();
    pool.submit(Box::new(move |on_pool| {
        step(on_pool, &handle, &state, &database)
    }))
}

/// Answers the waiting probes of the writer of `database` and runs its next
/// submission, then schedules itself again if something waits.
fn step(on_pool: &OnPool, pool: &PoolHandle, state: &Weak<OpenState>, database: &Weak<Database>) {
    // A store dropped without `close` takes its waiting submissions with
    // it; their callers see the store closed. A database closed while idle
    // had nothing queued.
    let (Some(state), Some(database)) = (state.upgrade(), database.upgrade()) else {
        return;
    };
    let (probes, submission) = database.queue.next();
    if !probes.is_empty() {
        drop(lock(&database.writer));
        for probe in probes {
            let _ = probe.send(Ok(()));
        }
    }
    if let Some(submission) = submission {
        run(on_pool, &state, &database, submission);
    }
    if database.queue.more()
        && let Err(error) = schedule(pool, Arc::downgrade(&state), Arc::downgrade(&database))
    {
        writer_died(
            &state,
            &database,
            format!("cannot schedule the writer: {error}"),
        );
    }
}

/// Commits one submission of the writer of `database` and answers it; a
/// failure that stops the writes ends the writer.
fn run(on_pool: &OnPool, state: &OpenState, database: &Database, submission: Submission) {
    let Submission { batch, reply, slot } = submission;
    drop(slot);
    #[cfg(any(test, feature = "test-families"))]
    {
        state.seams.pause_here(crate::PausePoint::WriterCommit);
        if matches!(database.name(), DatabaseName::Account(_)) {
            state
                .seams
                .pause_here(crate::PausePoint::AccountWriterCommit);
        }
    }
    let records = freshness::due_in_commit(state, database);
    let is_of_a_user = batch.origin == Origin::User;
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        commit(on_pool, state, database, batch, &records)
    }));
    let result = outcome.unwrap_or_else(|panic| {
        let reason = format!("the writer panicked: {}", panic_message(panic.as_ref()));
        database.stop_writes(reason.clone());
        Err(StoreError::WriterStopped {
            database: database.path().to_path_buf(),
            reason,
        })
    });
    if matches!(
        result,
        Err(StoreError::OpFailed { .. }
            | StoreError::DerivedFailed { .. }
            | StoreError::BlobRefused { .. })
    ) {
        database.queue.op_failures.fetch_add(1, Ordering::Relaxed);
    }
    if let Ok(committed) = &result {
        if let DatabaseName::Account(account) = database.name() {
            let head = database.freshness.progress().head;
            state.events.publish(account, head);
            if is_of_a_user && moves_a_message(committed) {
                state.events.note_move(account);
            }
        }
        freshness::committed(database, &records);
        // Counted, and reported by the next maintenance call.
        let _ =
            freshness::record_progress(on_pool, state, database, freshness::Recording::AfterCommit);
    }
    let _ = reply.send(result);
    if let Some(reason) = database.writes_stopped() {
        writer_died(state, database, reason);
    }
}

/// Stops the writer of `database` for good and reports it to the
/// supervisor ([`crate::Store::stopped_writer`]), which makes the process
/// exit (AD-30).
pub(crate) fn writer_died(state: &OpenState, database: &Database, reason: String) {
    database.stop_writes(reason.clone());
    database
        .queue
        .stop(Stopped::Died(reason.clone()), database.path());
    state.stops.send_if_modified(|stopped| {
        if stopped.is_some() {
            return false;
        }
        *stopped = Some(WriterStopped {
            database: database.name(),
            reason,
        });
        true
    });
}

pub(crate) fn panic_message(panic: &(dyn Any + Send)) -> String {
    panic
        .downcast_ref::<&str>()
        .map(|message| (*message).to_owned())
        .or_else(|| panic.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "a panic without a message".to_owned())
}

/// One logged op, ready for the `oplog`.
struct Logged {
    seq: Seq,
    family: FamilyId,
    variant: u16,
    version: u16,
    payload: Vec<u8>,
}

/// Prepares, applies and logs every op of `batch` in one transaction of
/// `database`, writes its derived rows, advances its watermarks, records
/// its intent step and writes the freshness `records` due in it, then
/// commits it with `synchronous = FULL` and notes the head it left.
fn commit(
    on_pool: &OnPool,
    state: &OpenState,
    database: &Database,
    batch: Batch,
    records: &[(DatabaseName, freshness::Record)],
) -> Result<Committed, StoreError> {
    let registry = &*state.registry;
    let Batch {
        actor,
        origin,
        at_unix_ms,
        ops,
        derived,
        watermarks,
        intent,
    } = batch;
    if ops.is_empty() && watermarks.is_empty() && intent.is_none() {
        return Err(StoreError::EmptyBatch);
    }
    if !actor.fits() {
        return Err(StoreError::ActorTextTooLong);
    }
    check_advances(registry, database.name(), &watermarks)?;
    let mut built_variants = Vec::with_capacity(ops.len());
    for op in &ops {
        built_variants.push(check_registered(
            database,
            registry,
            op.as_ref(),
            op.variant(),
        )?);
    }
    let derived = derived
        .into_iter()
        .map(|pending| {
            let table = registered_derived(database, registry, &pending, &ops)?;
            Ok((table, pending))
        })
        .collect::<Result<Vec<_>, StoreError>>()?;
    let mut carried = BTreeSet::new();
    for (table, pending) in &derived {
        if !carried.insert((pending.family.code(), table.name)) {
            return Err(StoreError::DerivedRowsTwice {
                family: pending.family,
                table: table.name,
                database: database.name(),
            });
        }
    }
    for (op, variant) in ops.iter().zip(&built_variants) {
        check_rows_carried(database, registry, op.family(), variant, &carried)?;
    }
    let principal = encode_payload(&actor.principal)?;
    let context = BatchContext {
        actor: &actor,
        origin,
        at_unix_ms,
        server_deks: (database.name() == DatabaseName::Global).then_some(&state.server_deks),
    };
    let (committed, head) = database.write(on_pool, |transaction| {
        // First, so a flow started or applied already runs none of its ops.
        if let Some(step) = &intent {
            record_step(database, transaction, step, &actor, origin, at_unix_ms)?;
        }
        let mut high_water =
            last_seq(on_pool, transaction).map_err(StoreError::sql(database.path()))?;
        let mut logged = Vec::with_capacity(ops.len());
        let mut prepared_ops = Vec::with_capacity(ops.len());
        for (index, op) in ops.into_iter().enumerate() {
            let seq = Seq(high_water.saturating_add(1));
            high_water = seq.get();
            let place = Place { index, seq };
            let (op, variant) =
                run_op(on_pool, database, registry, transaction, context, place, op)?;
            if let Some(above) = op.raised_above() {
                high_water = high_water.max(above);
            }
            // A `prepare` may have changed the op's variant.
            check_rows_carried(database, registry, op.family(), variant, &carried)?;
            logged.push(Logged {
                seq,
                family: op.family(),
                variant: variant.number,
                version: variant.version,
                payload: op.encode().map_err(|error| StoreError::OpFailed {
                    database: database.path().to_path_buf(),
                    index,
                    family: op.family(),
                    variant: op.variant(),
                    source: OpFailure::Codec(error),
                })?,
            });
            prepared_ops.push((seq, op.into_any()));
        }
        let committed = Committed { ops: prepared_ops };
        for (table, pending) in derived {
            let PendingDerived { family, write, .. } = pending;
            let written = run_derived(
                database,
                transaction,
                table,
                OwnedTables::default(),
                Step::DeriveRows,
                |tx| write(&committed, tx),
            );
            written.map_err(|source| StoreError::DerivedFailed {
                database: database.path().to_path_buf(),
                family,
                table: table.name.to_owned(),
                source,
            })?;
        }
        append(
            on_pool,
            transaction,
            &logged,
            origin,
            &principal,
            &actor,
            at_unix_ms,
        )
        .map_err(StoreError::sql(database.path()))?;
        raise_high_water(on_pool, transaction, high_water)
            .map_err(StoreError::sql(database.path()))?;
        advance_watermarks(on_pool, database, transaction, &watermarks)?;
        freshness::write_records(transaction, records).map_err(StoreError::sql(database.path()))?;
        Ok((committed, high_water))
    })?;
    database.freshness.advance(head);
    Ok(committed)
}

/// The registered derived table `pending` writes, refusing a table its
/// family does not register for this kind of database and a table that no
/// op of the batch concerns: neither one of its family nor one that carries
/// its rows.
fn registered_derived<'r>(
    database: &Database,
    registry: &'r Registry,
    pending: &PendingDerived,
    ops: &[Box<dyn PendingOp>],
) -> Result<&'r DerivedEntry, StoreError> {
    let table = registry
        .family(pending.family.code())
        .filter(|entry| entry.type_id == pending.family_type)
        .and_then(|entry| entry.derived_table(database.name().kind(), pending.table))
        .ok_or_else(|| StoreError::DerivedTableNotRegistered {
            family: pending.family,
            table: pending.table.to_owned(),
            database: database.name(),
        })?;
    if !ops.iter().any(|op| {
        op.family_type() == pending.family_type || table.is_carried_by(op.family(), op.variant())
    }) {
        return Err(StoreError::DerivedFamilyNotInBatch {
            family: pending.family,
            table: pending.table.to_owned(),
            database: database.name(),
        });
    }
    Ok(table)
}

/// Refuses an op of `variant` of `family` when the batch does not carry
/// rows for a derived table the variant changes, or that follows it from
/// another family; `carried` holds the `(family code, table)` of the rows
/// the batch carries. Registration guarantees the variant names tables of
/// its own family.
fn check_rows_carried(
    database: &Database,
    registry: &Registry,
    family: FamilyId,
    variant: &'static Variant,
    carried: &BTreeSet<(u16, &'static str)>,
) -> Result<(), StoreError> {
    let is_carried = |owner: FamilyId, table: &str| {
        carried
            .iter()
            .any(|(code, carried)| *code == owner.code() && carried.eq_ignore_ascii_case(table))
    };
    let own = variant
        .derived
        .iter()
        .copied()
        .find(|table| !is_carried(family, table));
    let missing = own.or_else(|| {
        registry
            .derived_tables(database.name().kind())
            .find(|(owner, table)| {
                table.is_carried_by(family, variant.number) && !is_carried(*owner, table.name)
            })
            .map(|(_, table)| table.name)
    });
    match missing {
        Some(table) => Err(StoreError::DerivedRowsMissing {
            family,
            variant: variant.name,
            table,
            database: database.name(),
        }),
        None => Ok(()),
    }
}

/// Runs `write` under the derived scope of `table`: reads of `table` and
/// `reads`, writes to `table` only.
pub(crate) fn run_derived(
    database: &Database,
    transaction: &Transaction<'_>,
    table: &DerivedEntry,
    reads: OwnedTables,
    step: Step,
    write: impl FnOnce(&DerivedTx<'_>) -> Result<(), BoxError>,
) -> Result<(), OpFailure> {
    let guard = database.guard();
    guard.clear_denial();
    let outcome = {
        let _scope = guard.enter(Scope::Derived(ConfinedAccess {
            writes: table.written(),
            reads,
        }));
        let tx = DerivedTx::new(transaction, guard);
        catch_unwind(AssertUnwindSafe(|| {
            write(&tx).map_err(|source| OpFailure::Derived { step, source })
        }))
    };
    settle(step, outcome, guard.denial())
}

/// Empties the derived table `table` of `database` and runs its builder,
/// in one transaction that also records the builder's name and version;
/// the table is then no longer stale. The builder reads the op-logged
/// tables and the table itself. A table built in steps is left empty and
/// stale, for its family to build from the start. Replay ends with this for
/// every derived table.
pub(crate) fn rebuild(
    on_pool: &OnPool,
    database: &Database,
    registry: &Registry,
    table: &str,
) -> Result<(), StoreError> {
    let (entry, derived) = registry
        .derived_table(database.name().kind(), table)
        .ok_or_else(|| StoreError::UnknownDerivedTable {
            table: table.to_owned(),
            database: database.name(),
        })?;
    let reads = registry.op_logged(database.name().kind());
    database.write(on_pool, |transaction| {
        for name in derived.tables() {
            transaction
                .execute(&format!("DELETE FROM {}", quoted(name)), [])
                .map_err(StoreError::sql(database.path()))?;
        }
        let Some(build) = &derived.rebuild else {
            return record_awaited_build(on_pool, transaction, derived)
                .map_err(StoreError::sql(database.path()));
        };
        run_derived(database, transaction, derived, reads, Step::Rebuild, build).map_err(
            |source| StoreError::DerivedFailed {
                database: database.path().to_path_buf(),
                family: entry.id,
                table: derived.name.to_owned(),
                source,
            },
        )?;
        record_builder(on_pool, transaction, derived).map_err(StoreError::sql(database.path()))
    })?;
    if derived.rebuild.is_some() {
        database.built(derived.name);
    } else {
        database.awaits_build(StaleDerived::of(entry.id, derived, None));
    }
    Ok(())
}

/// The registered variant of `op`, numbered `variant`, refusing one this
/// registry does not hold and one of another kind of database.
fn check_registered(
    database: &Database,
    registry: &Registry,
    op: &dyn PendingOp,
    variant: u16,
) -> Result<&'static Variant, StoreError> {
    let family = op.family();
    let not_registered = || StoreError::OpNotRegistered { family, variant };
    let entry = registry.family(family.code()).ok_or_else(not_registered)?;
    if entry.type_id != op.family_type() {
        return Err(not_registered());
    }
    let spec = entry.variant(variant).ok_or_else(not_registered)?;
    if spec.database != database.name().kind() {
        return Err(StoreError::WrongDatabase {
            family,
            variant: spec.name,
            database: database.name(),
        });
    }
    Ok(spec)
}

/// Where an op stands: in its batch and in the `oplog`.
#[derive(Clone, Copy)]
struct Place {
    index: usize,
    seq: Seq,
}

/// Runs `prepare` then `apply` of the op at a place, each in its scope, and
/// clears the collection marks of the blobs `prepare` checked; returns the
/// prepared op with its registered variant. A blob `prepare` refused fails
/// the op, whatever the family made of the refusal.
fn run_op(
    on_pool: &OnPool,
    database: &Database,
    registry: &Registry,
    transaction: &Transaction<'_>,
    context: BatchContext<'_>,
    Place { index, seq }: Place,
    op: Box<dyn PendingOp>,
) -> Result<(Box<dyn PendingOp>, &'static Variant), StoreError> {
    let family = op.family();
    let failed = |variant: u16, source: OpFailure| StoreError::OpFailed {
        database: database.path().to_path_buf(),
        index,
        family,
        variant,
        source,
    };
    let built_variant = op.variant();
    let guard = database.guard();
    let tables = registry
        .family(family.code())
        .map(|entry| entry.owned(database.name().kind()))
        .unwrap_or_default();

    guard.clear_denial();
    let (prepared, blobs) = {
        let _scope = guard.enter(Scope::Prepare);
        let mut prepare = Prepare::new(
            transaction,
            guard,
            seq,
            context,
            &tables,
            on_pool,
            BlobScope::of(database),
        );
        let prepared = catch_unwind(AssertUnwindSafe(|| op.prepare(&mut prepare)));
        (prepared, prepare.into_blobs().finish())
    };
    if let Some(refusal) = blobs.refusal {
        return Err(StoreError::BlobRefused {
            database: database.name(),
            index,
            family,
            refusal,
        });
    }
    let prepared = settle(Step::Prepare, prepared, guard.denial())
        .map_err(|source| failed(built_variant, source))?;
    let variant = check_registered(database, registry, prepared.as_ref(), prepared.variant())?;

    let references = blobs::references_of(registry, database.name().kind());
    let watched = !references.is_empty();
    if watched {
        blobs::watch_apply(on_pool, transaction).map_err(StoreError::sql(database.path()))?;
    }
    guard.clear_denial();
    let applied = {
        let _scope = guard.enter(Scope::Apply {
            writes: Arc::clone(&tables),
            unreadable: registry.journal_tables(database.name().kind()),
        });
        let tx = Tx::new(transaction, guard);
        catch_unwind(AssertUnwindSafe(|| prepared.apply(&tx)))
    };
    let unchecked = if watched {
        blobs::unchecked_write(on_pool, transaction, &references, &blobs.checked)
            .map_err(StoreError::sql(database.path()))?
    } else {
        None
    };
    settle(Step::Apply, applied, guard.denial())
        .map_err(|source| failed(variant.number, source))?;
    if let Some(refusal) = unchecked {
        return Err(StoreError::BlobRefused {
            database: database.name(),
            index,
            family,
            refusal,
        });
    }
    clear_marks(on_pool, transaction, &blobs.referenced)
        .map_err(StoreError::sql(database.path()))?;
    Ok((prepared, variant))
}

/// The outcome of a family's step: a recorded refusal wins over what the
/// code returned, since the code may have ignored it.
pub(crate) fn settle<T>(
    step: Step,
    outcome: std::thread::Result<Result<T, OpFailure>>,
    denial: Option<Denial>,
) -> Result<T, OpFailure> {
    match (outcome, denial) {
        (_, Some(denial)) => Err(OpFailure::Refused { step, denial }),
        (Ok(result), None) => result,
        (Err(panic), None) => Err(OpFailure::Panicked {
            step,
            message: panic_message(panic.as_ref()),
        }),
    }
}

/// Raises the `oplog`'s high-water mark to `high_water` when it is below:
/// a sequence raise moves it past the entries logged, so the next entry
/// lands above the raised value, here and after a replay.
pub(crate) fn raise_high_water(
    _on_pool: &OnPool,
    transaction: &Transaction<'_>,
    high_water: u64,
) -> rusqlite::Result<()> {
    transaction.execute(
        "UPDATE sqlite_sequence SET seq = ?2 WHERE name = ?1 AND seq < ?2",
        (OPLOG_TABLE, to_sql_integer(high_water)?),
    )?;
    Ok(())
}

pub(crate) fn last_seq(_on_pool: &OnPool, transaction: &Transaction<'_>) -> rusqlite::Result<u64> {
    high_water_of(transaction)
}

/// The highest position `connection`'s `oplog` ever gave, 0 before its
/// first entry.
pub(crate) fn high_water_of(connection: &Connection) -> rusqlite::Result<u64> {
    let last: Option<i64> = connection
        .query_row(
            "SELECT seq FROM sqlite_sequence WHERE name = ?1",
            [OPLOG_TABLE],
            |row| row.get(0),
        )
        .optional()?;
    // A negative high-water mark is damage, never a reason to start again
    // at 1 and reuse positions.
    last.map_or(Ok(0), |last| {
        u64::try_from(last).map_err(|_| rusqlite::Error::IntegralValueOutOfRange(0, last))
    })
}

pub(crate) fn to_sql_integer(value: u64) -> rusqlite::Result<i64> {
    i64::try_from(value).map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))
}

fn append(
    _on_pool: &OnPool,
    transaction: &Transaction<'_>,
    logged: &[Logged],
    origin: Origin,
    principal: &[u8],
    actor: &Actor,
    at_unix_ms: i64,
) -> rusqlite::Result<()> {
    let mut insert = transaction.prepare(
        "INSERT INTO oplog (seq, family, variant, version, origin, principal, reason, client, at, payload)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
    )?;
    for op in logged {
        insert.execute(rusqlite::params![
            to_sql_integer(op.seq.get())?,
            op.family.code(),
            op.variant,
            op.version,
            origin.code(),
            principal,
            actor.reason,
            actor.client,
            at_unix_ms,
            op.payload,
        ])?;
    }
    Ok(())
}

/// The envelope of `oplog` row `seq` of a database, read back.
#[cfg(test)]
pub(crate) fn read_envelope(
    connection: &rusqlite::Connection,
    seq: u64,
) -> rusqlite::Result<crate::envelope::Envelope> {
    connection
        .query_row(
            &format!(
                "SELECT {} FROM oplog WHERE seq = ?1",
                crate::consumers::OPLOG_COLUMNS
            ),
            [to_sql_integer(seq)?],
            crate::consumers::logged_op,
        )
        .map(|logged| logged.envelope())
}
