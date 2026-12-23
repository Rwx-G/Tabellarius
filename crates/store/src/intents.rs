//! Cross-store flows as registered intents (AD-27): there is no transaction
//! across databases, so a flow that spans stores starts with one commit in
//! its home, `global.db` or `queue.db`, that records an intent beside the
//! ops starting the flow; each follow-up then commits in its target store
//! together with the record that the intent was applied there, so running
//! it again changes nothing. Once every follow-up is applied, the intent is
//! marked complete in its home. Both tables are bookkeeping (AD-17): the
//! writer keeps them in the transactions of the flow, never in the
//! `oplog`. The flows a crate runs itself are in `owned_flows.rs`.

use std::any::TypeId;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;

use rusqlite::{Connection, OptionalExtension, Transaction};
use serde::Serialize;
use serde::de::DeserializeOwned;
use tabellarius_types::Clock;
use tabellarius_types::actor::{Actor, Origin};
use tabellarius_types::intent::IntentKind;
use tabellarius_types::limits::{
    INTENT_APPLIED_RETENTION, INTENT_ID_MAX_BYTES, INTENT_RETENTION, INTENT_ROWS_PER_TRANSACTION,
    INTENT_RUN_WINDOW, INTENT_SWEEP_FAILURES_REPORTED, WALL_CLOCK_RECORD_INTERVAL,
};

use crate::database::{Database, DatabaseName};
use crate::error::StoreError;
use crate::ops::{CodecError, DatabaseKind, decode_payload, encode_payload};
use crate::owned_flows::OwnedFlow;
use crate::writer::{Batch, Committed, panic_message};
use crate::{OpenState, Store};

/// The intents of a home database: one row per flow started there.
pub(crate) const INTENTS_TABLE: &str = "store_intents";

/// The intents applied in a database, by their home, kind, id and
/// ordinal.
pub(crate) const APPLIED_INTENTS_TABLE: &str = "store_applied_intents";

/// `ordinal` only grows (`AUTOINCREMENT`): open intents run in creation
/// order, and no two intents of a home ever share one, even once pruned,
/// so it names the flow's instance in the records of its follow-ups. `at`
/// is the starting batch's time, which the follow-ups carry; `created_at`
/// is the store's wall time when the start committed (the injected clock,
/// never below the recorded high-water mark, see `wall_clock`), from which
/// the run window and the retentions are measured.
pub(crate) const CREATE_INTENTS: &str = "
    CREATE TABLE IF NOT EXISTS store_intents (
        ordinal INTEGER PRIMARY KEY AUTOINCREMENT,
        kind INTEGER NOT NULL,
        id TEXT NOT NULL,
        payload BLOB NOT NULL,
        actor BLOB NOT NULL,
        at INTEGER NOT NULL,
        created_at INTEGER NOT NULL,
        completed_at INTEGER,
        UNIQUE (kind, id)
    ) STRICT;
    CREATE INDEX IF NOT EXISTS store_intents_open
        ON store_intents (ordinal) WHERE completed_at IS NULL;
    CREATE INDEX IF NOT EXISTS store_intents_completed
        ON store_intents (completed_at) WHERE completed_at IS NOT NULL;
";

pub(crate) const CREATE_APPLIED_INTENTS: &str = "
    CREATE TABLE IF NOT EXISTS store_applied_intents (
        home INTEGER NOT NULL,
        kind INTEGER NOT NULL,
        id TEXT NOT NULL,
        ordinal INTEGER NOT NULL,
        recorded_at INTEGER NOT NULL,
        PRIMARY KEY (home, kind, id, ordinal)
    ) STRICT, WITHOUT ROWID;
    CREATE INDEX IF NOT EXISTS store_applied_intents_age
        ON store_applied_intents (recorded_at);
";

/// Whether databases of kind `kind` are the home of intents, and so hold
/// [`INTENTS_TABLE`].
pub(crate) fn records_intents(kind: DatabaseKind) -> bool {
    IntentHome::ALL
        .into_iter()
        .any(|home| home.database().kind() == kind)
}

/// The database a flow starts in and records its intent in: never an
/// account database (AD-27).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IntentHome {
    /// `global.db`.
    Global,
    /// `queue.db`.
    Queue,
}

impl IntentHome {
    /// Every home, in the order the startup sweep completes them.
    pub const ALL: [IntentHome; 2] = [IntentHome::Global, IntentHome::Queue];

    /// The database.
    pub const fn database(self) -> DatabaseName {
        match self {
            IntentHome::Global => DatabaseName::Global,
            IntentHome::Queue => DatabaseName::Queue,
        }
    }

    /// The code an applied record stores.
    pub(crate) const fn code(self) -> u8 {
        match self {
            IntentHome::Global => 1,
            IntentHome::Queue => 2,
        }
    }
}

impl fmt::Display for IntentHome {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.database(), formatter)
    }
}

/// The id of an intent, which the caller derives from the flow's own
/// inputs, so the same flow started twice names the same intent: at most
/// [`INTENT_ID_MAX_BYTES`] bytes of printable ASCII, not empty (it appears
/// in errors and logs as it is).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IntentId(String);

/// Why an intent id was refused.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum IntentIdError {
    /// The id is empty.
    #[error("an intent id cannot be empty")]
    Empty,
    /// The id is longer than the cap.
    #[error("an intent id of {length} bytes is longer than {INTENT_ID_MAX_BYTES}")]
    TooLong {
        /// Its length, in bytes.
        length: usize,
    },
    /// The id holds a character that is not printable ASCII.
    #[error("an intent id holds only printable ASCII")]
    NotPrintableAscii,
}

impl IntentId {
    /// The id `id`, refused when empty, longer than [`INTENT_ID_MAX_BYTES`]
    /// or holding anything but printable ASCII (space included).
    pub fn new(id: impl Into<String>) -> Result<Self, IntentIdError> {
        let id = id.into();
        if id.is_empty() {
            return Err(IntentIdError::Empty);
        }
        if id.len() > INTENT_ID_MAX_BYTES {
            return Err(IntentIdError::TooLong { length: id.len() });
        }
        if !id
            .bytes()
            .all(|byte| byte == b' ' || byte.is_ascii_graphic())
        {
            return Err(IntentIdError::NotPrintableAscii);
        }
        Ok(Self(id))
    }

    /// The id a home records as `id`.
    pub(crate) fn recorded(id: String) -> Self {
        Self(id)
    }

    /// The id's text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for IntentId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// The handler of one intent kind, implemented by the crate owning the
/// kind and registered in the binary's [`IntentRegistry`] (AD-27).
///
/// A flow starts with [`Store::start_intent`], whose batch holds the ops
/// of its home and commits with the intent. [`Store::run_intent`], or the
/// startup sweep after a crash, then asks the handler for the flow's
/// [`targets`](Self::targets) and, for each, for the ops of its
/// [`follow_up`](Self::follow_up): one batch per target, committed with
/// the record that the intent was applied there, so a follow-up that
/// committed is never applied again. The handler must therefore give the
/// same targets and ops from the same payload every time it is asked,
/// reading nothing but the payload; whatever the ops need from their
/// target store, their family's `prepare` reads in the follow-up's own
/// transaction.
///
/// Both methods run on the async runtime, during
/// [`Store::open_with_intents`] among other places, and nothing bounds how
/// long they take: they must be fast and must not block (no I/O, no
/// waiting on a lock or a channel), or the open waits with them.
pub trait IntentHandler: Send + Sync + 'static {
    /// The kind, registered in `tabellarius_types::intent`.
    const KIND: IntentKind;
    /// The database the kind's flows start in.
    const HOME: IntentHome;
    /// The store holding the authoritative state of the entity the kind's
    /// flows touch (AD-27: held messages, `queue.db`; accounts,
    /// `global.db`): what another store holds of it follows from there.
    const AUTHORITATIVE: DatabaseKind;
    /// Whether a flow of the kind is given up once it is older than
    /// [`INTENT_RUN_WINDOW`]. A kind may say no only when a follow-up that
    /// was applied already changes nothing by its own means: the record that
    /// says so is pruned after [`INTENT_APPLIED_RETENTION`].
    const EXPIRES: bool = true;

    /// What a flow carries from its start to its follow-ups, recorded with
    /// the intent and encoded with `postcard`.
    type Payload: Serialize + DeserializeOwned + Send + Sync + 'static;
    /// Why the handler could not give a flow's targets or follow-ups.
    type Error: std::error::Error + Send + Sync + 'static;

    /// The stores the flow of `payload` follows up in, each once: a target
    /// given twice fails the run ([`DuplicateIntentTarget`]). The home may
    /// be one of them.
    fn targets(&self, payload: &Self::Payload) -> Result<Vec<DatabaseName>, Self::Error>;

    /// Adds to `batch` the ops of the follow-up of `payload` in `target`.
    /// The batch carries the actor, origin and time of the batch that
    /// started the flow.
    fn follow_up(
        &self,
        payload: &Self::Payload,
        target: DatabaseName,
        batch: &mut Batch,
    ) -> Result<(), Self::Error>;
}

/// A handler gave the same target twice: the flow is refused before any
/// follow-up is built ([`IntentFailure::Handler`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("the handler gives the target {target} twice")]
pub struct DuplicateIntentTarget {
    /// The target.
    pub target: DatabaseName,
}

/// Why a step of an intent failed.
#[derive(Debug, thiserror::Error)]
pub enum IntentFailure {
    /// The recorded payload, actor or origin does not decode.
    #[error("the recorded intent does not decode: {0}")]
    Record(#[source] CodecError),

    /// The handler returned an error, or gave a target twice
    /// ([`DuplicateIntentTarget`]).
    #[error("the handler failed: {0}")]
    Handler(#[source] Box<dyn std::error::Error + Send + Sync>),

    /// The handler panicked.
    #[error("the handler panicked: {message}")]
    Panicked {
        /// The panic's message, when it carried text.
        message: String,
    },

    /// A follow-up batch was refused or failed in its target.
    #[error("its follow-up in {target} failed: {source}")]
    FollowUp {
        /// The target.
        target: DatabaseName,
        /// Why.
        #[source]
        source: Box<StoreError>,
    },

    /// Every follow-up was applied, and marking the intent complete in its
    /// home failed: it runs again, and its follow-ups change nothing.
    #[error("marking it complete failed: {0}")]
    Completion(#[source] Box<StoreError>),

    /// The intent, of a kind that [expires](IntentHandler::EXPIRES), is
    /// older than
    /// [`INTENT_RUN_WINDOW`](tabellarius_types::limits::INTENT_RUN_WINDOW)
    /// by the store's clock: it is not run any more, since an applied
    /// record it relies on may have been pruned. The flow stays half done,
    /// its intent open, until an operator settles it.
    #[error("it was created at {created_at_unix_ms} and is past its run window")]
    Expired {
        /// Its creation time, UTC Unix milliseconds, by the store's clock.
        created_at_unix_ms: i64,
    },
}

/// An intent that could not be completed: it stays open in its home and
/// runs again at the next start or the next [`Store::run_intent`].
#[derive(Debug, thiserror::Error)]
#[error("intent {kind} {id} of {home} stays open: {failure}")]
pub struct IntentFailed {
    /// Its home.
    pub home: IntentHome,
    /// Its kind.
    pub kind: IntentKind,
    /// Its id.
    pub id: IntentId,
    /// Why.
    #[source]
    pub failure: IntentFailure,
}

/// An intent as its home records it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IntentRecord {
    /// When the flow started, UTC Unix milliseconds, by the store's clock
    /// when the starting batch committed (not the batch's own time).
    pub created_at_unix_ms: i64,
    /// When it was completed, by the store's clock; `None` while open.
    pub completed_at_unix_ms: Option<i64>,
}

/// What [`Store::start_intent`] did.
pub enum IntentStart {
    /// The batch committed with the new intent.
    Started(Committed),
    /// The home records an intent of this kind and id already, with the
    /// same payload: nothing was written.
    Existing(IntentRecord),
}

/// What [`Store::run_intent`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IntentRun {
    /// Every follow-up is applied and the intent is complete.
    Completed,
    /// The intent was complete already.
    AlreadyCompleted,
}

/// What the startup sweep did: the open intents it completed, and those
/// it left open.
#[derive(Debug, Default)]
pub struct IntentSweep {
    /// The intents completed.
    pub completed: u64,
    /// The first intents left open, each with why, in the order they ran:
    /// at most [`INTENT_SWEEP_FAILURES_REPORTED`].
    pub failed: Vec<IntentFailed>,
    /// The intents left open past those of `failed`, only counted.
    pub unreported: u64,
}

impl IntentSweep {
    pub(crate) fn left_open(&mut self, failed: IntentFailed) {
        if self.failed.len() < INTENT_SWEEP_FAILURES_REPORTED {
            self.failed.push(failed);
        } else {
            self.unreported = self.unreported.saturating_add(1);
        }
    }
}

/// A handler with its payload type erased.
trait ErasedHandler: Send + Sync {
    /// The targets of `payload`.
    fn targets(&self, payload: &[u8]) -> Result<Vec<DatabaseName>, IntentFailure>;
    /// The follow-up batch of each target of `payload`, each made by
    /// `new_batch`.
    fn follow_ups(
        &self,
        payload: &[u8],
        new_batch: &dyn Fn() -> Batch,
    ) -> Result<Vec<(DatabaseName, Batch)>, IntentFailure>;
}

struct Erased<H>(H);

fn handler_failure<E: std::error::Error + Send + Sync + 'static>(error: E) -> IntentFailure {
    IntentFailure::Handler(Box::new(error))
}

impl<H: IntentHandler> Erased<H> {
    fn decoded_targets(&self, payload: &H::Payload) -> Result<Vec<DatabaseName>, IntentFailure> {
        let targets = self.0.targets(payload).map_err(handler_failure)?;
        let mut seen = BTreeSet::new();
        if let Some(&target) = targets.iter().find(|&&target| !seen.insert(target)) {
            return Err(handler_failure(DuplicateIntentTarget { target }));
        }
        Ok(targets)
    }
}

impl<H: IntentHandler> ErasedHandler for Erased<H> {
    fn targets(&self, payload: &[u8]) -> Result<Vec<DatabaseName>, IntentFailure> {
        let payload: H::Payload = decode_payload(payload).map_err(IntentFailure::Record)?;
        self.decoded_targets(&payload)
    }

    fn follow_ups(
        &self,
        payload: &[u8],
        new_batch: &dyn Fn() -> Batch,
    ) -> Result<Vec<(DatabaseName, Batch)>, IntentFailure> {
        let payload: H::Payload = decode_payload(payload).map_err(IntentFailure::Record)?;
        self.decoded_targets(&payload)?
            .into_iter()
            .map(|target| {
                let mut batch = new_batch();
                self.0
                    .follow_up(&payload, target, &mut batch)
                    .map_err(handler_failure)?;
                Ok((target, batch))
            })
            .collect()
    }
}

/// Runs `call` on `handler`, a panic becoming [`IntentFailure::Panicked`].
fn guarded<T>(
    handler: &dyn ErasedHandler,
    call: impl FnOnce(&dyn ErasedHandler) -> Result<T, IntentFailure>,
) -> Result<T, IntentFailure> {
    catch_unwind(AssertUnwindSafe(|| call(handler))).unwrap_or_else(|panic| {
        Err(IntentFailure::Panicked {
            message: panic_message(panic.as_ref()),
        })
    })
}

/// Why an intent registry was refused.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum IntentRegistryError {
    /// Two handlers register the same kind.
    #[error("intent kind {kind} has two handlers")]
    DuplicateHandler {
        /// The kind.
        kind: IntentKind,
    },
    /// A kind that must have a handler has none.
    #[error("intent kind {kind} has no handler")]
    MissingHandler {
        /// The kind.
        kind: IntentKind,
    },
}

struct RegisteredHandler {
    kind: IntentKind,
    home: IntentHome,
    authoritative: DatabaseKind,
    handler_type: TypeId,
    runner: Runner,
}

/// Who runs the flows of a kind.
enum Runner {
    /// The store, with the kind's [`IntentHandler`].
    Store(StoreRun),
    /// The crate that owns the kind ([`OwnedFlow`]).
    Owner,
}

struct StoreRun {
    expires: bool,
    handler: Box<dyn ErasedHandler>,
}

impl RegisteredHandler {
    /// How the store runs the flows of the kind, unless their owner does.
    fn store_run(&self) -> Option<&StoreRun> {
        match &self.runner {
            Runner::Store(run) => Some(run),
            Runner::Owner => None,
        }
    }
}

/// The intent kinds a store runs, one handler each (AD-27): the binary
/// assembles it next to the op and lifecycle registries and refuses to
/// start when a registered kind has no handler.
pub struct IntentRegistry {
    handlers: BTreeMap<u16, RegisteredHandler>,
}

/// Collects the handlers of an [`IntentRegistry`].
#[derive(Default)]
pub struct IntentRegistryBuilder {
    handlers: Vec<RegisteredHandler>,
}

impl IntentRegistryBuilder {
    /// Adds `handler`, for its kind.
    pub fn handler<H: IntentHandler>(mut self, handler: H) -> Self {
        self.handlers.push(RegisteredHandler {
            kind: H::KIND,
            home: H::HOME,
            authoritative: H::AUTHORITATIVE,
            handler_type: TypeId::of::<H>(),
            runner: Runner::Store(StoreRun {
                expires: H::EXPIRES,
                handler: Box::new(Erased(handler)),
            }),
        });
        self
    }

    /// Adds the kind of `F`, whose flows the crate that owns it runs. It
    /// counts as the handler of its kind.
    pub fn owned_flow<F: OwnedFlow>(mut self) -> Self {
        self.handlers.push(RegisteredHandler {
            kind: F::KIND,
            home: F::HOME,
            authoritative: F::AUTHORITATIVE,
            handler_type: TypeId::of::<F>(),
            runner: Runner::Owner,
        });
        self
    }

    /// The registry, refusing a kind with two handlers.
    pub fn build(self) -> Result<IntentRegistry, IntentRegistryError> {
        let mut handlers = BTreeMap::new();
        for registered in self.handlers {
            let kind = registered.kind;
            if handlers.insert(kind.code(), registered).is_some() {
                return Err(IntentRegistryError::DuplicateHandler { kind });
            }
        }
        Ok(IntentRegistry { handlers })
    }
}

impl IntentRegistry {
    /// A builder without handlers.
    pub fn builder() -> IntentRegistryBuilder {
        IntentRegistryBuilder::default()
    }

    /// A registry without handlers: a store opened with it refuses any open
    /// intent.
    pub fn empty() -> Self {
        Self {
            handlers: BTreeMap::new(),
        }
    }

    /// Refuses the registry when a kind of `kinds` has no handler.
    pub fn require(&self, kinds: &[IntentKind]) -> Result<(), IntentRegistryError> {
        match kinds
            .iter()
            .find(|kind| !self.handlers.contains_key(&kind.code()))
        {
            Some(&kind) => Err(IntentRegistryError::MissingHandler { kind }),
            None => Ok(()),
        }
    }

    /// Refuses the registry when a kind of `IntentKind::REGISTERED`, the
    /// kinds of production code, has no handler: the binary's check.
    pub fn require_registered(&self) -> Result<(), IntentRegistryError> {
        self.require(IntentKind::REGISTERED)
    }

    /// The home of `kind`'s flows, when it has a handler.
    pub fn home(&self, kind: IntentKind) -> Option<IntentHome> {
        self.registered(kind.code())
            .map(|registered| registered.home)
    }

    /// The store authoritative for the entity `kind`'s flows touch, when it
    /// has a handler.
    pub fn authoritative(&self, kind: IntentKind) -> Option<DatabaseKind> {
        self.registered(kind.code())
            .map(|registered| registered.authoritative)
    }

    fn registered(&self, code: u16) -> Option<&RegisteredHandler> {
        self.handlers.get(&code)
    }

    /// Refuses to start a flow of `kind` for a handler or an owner that is
    /// not the registered one, of the type `handler_type`.
    pub(crate) fn check_start(
        &self,
        kind: IntentKind,
        home: IntentHome,
        handler_type: TypeId,
    ) -> Result<(), StoreError> {
        match self.registered(kind.code()) {
            None => Err(StoreError::NoIntentHandler {
                home,
                code: kind.code(),
            }),
            Some(registered) if registered.handler_type != handler_type => {
                Err(StoreError::IntentHandlerMismatch { kind })
            }
            Some(_) => Ok(()),
        }
    }

    /// A condition on a row of [`INTENTS_TABLE`]: that the store runs its
    /// flow.
    fn run_by_the_store(&self) -> String {
        let owned = self
            .handlers
            .values()
            .filter(|registered| matches!(registered.runner, Runner::Owner));
        let codes: Vec<String> = owned.map(|owned| owned.kind.code().to_string()).collect();
        format!("kind NOT IN ({})", codes.join(", "))
    }

    /// How the store runs the flows of the kind `code`; `None` when it has
    /// no handler, or an owner that runs them.
    fn run_of(&self, code: u16) -> Option<(&RegisteredHandler, &StoreRun)> {
        let registered = self.registered(code)?;
        Some((registered, registered.store_run()?))
    }

    /// The handler of `kind`, refused when it has none.
    fn registered_kind(&self, kind: IntentKind) -> Result<&RegisteredHandler, StoreError> {
        self.registered(kind.code())
            .ok_or(StoreError::UnregisteredIntentKind { kind })
    }
}

/// The intent step a batch carries, in the same transaction as its ops.
pub(crate) enum IntentStep {
    /// Records a new intent in its home, with the batch's actor, origin
    /// and time, created at `clock`'s time when the batch commits; refused
    /// when the home records the kind and id already.
    Start {
        home: IntentHome,
        kind: IntentKind,
        id: IntentId,
        payload: Vec<u8>,
        clock: Arc<dyn Clock>,
    },
    /// Records the intent `ordinal` of `home` as applied in the batch's
    /// database at `clock`'s time when the batch commits, and prunes
    /// applied records older than [`INTENT_APPLIED_RETENTION`] before
    /// `prune_at`, a wall-clock high-water mark recorded in `global.db`;
    /// refused when the record exists already.
    Apply {
        home: IntentHome,
        kind: IntentKind,
        id: IntentId,
        ordinal: i64,
        created_at: i64,
        clock: Arc<dyn Clock>,
        prune_at: i64,
    },
}

/// Milliseconds of `duration`, for comparing with stored times.
fn millis(duration: std::time::Duration) -> i64 {
    i64::try_from(duration.as_millis()).unwrap_or(i64::MAX)
}

fn row_limit() -> i64 {
    sql_limit(INTENT_ROWS_PER_TRANSACTION)
}

fn sql_limit(rows: usize) -> i64 {
    i64::try_from(rows).unwrap_or(i64::MAX)
}

fn read_record(
    connection: &Connection,
    kind: IntentKind,
    id: &IntentId,
) -> rusqlite::Result<Option<(IntentRecord, Vec<u8>)>> {
    connection
        .query_row(
            "SELECT created_at, completed_at, payload FROM store_intents
             WHERE kind = ?1 AND id = ?2",
            (kind.code(), id.as_str()),
            |row| {
                Ok((
                    IntentRecord {
                        created_at_unix_ms: row.get(0)?,
                        completed_at_unix_ms: row.get(1)?,
                    },
                    row.get(2)?,
                ))
            },
        )
        .optional()
}

/// Deletes at most `rows` applied records recorded more than
/// [`INTENT_APPLIED_RETENTION`] before `now`; returns how many.
fn prune_applied(transaction: &Transaction<'_>, now: i64, rows: usize) -> rusqlite::Result<usize> {
    transaction.execute(
        "DELETE FROM store_applied_intents WHERE (home, kind, id, ordinal) IN (
             SELECT home, kind, id, ordinal FROM store_applied_intents
             WHERE recorded_at < ?1 ORDER BY recorded_at LIMIT ?2)",
        (
            now.saturating_sub(millis(INTENT_APPLIED_RETENTION)),
            sql_limit(rows),
        ),
    )
}

/// Deletes at most `rows` intents completed more than [`INTENT_RETENTION`]
/// before `now`; returns how many.
fn prune_completed(
    transaction: &Transaction<'_>,
    now: i64,
    rows: usize,
) -> rusqlite::Result<usize> {
    transaction.execute(
        "DELETE FROM store_intents WHERE ordinal IN (
             SELECT ordinal FROM store_intents
             WHERE completed_at IS NOT NULL AND completed_at < ?1
             ORDER BY completed_at LIMIT ?2)",
        (
            now.saturating_sub(millis(INTENT_RETENTION)),
            sql_limit(rows),
        ),
    )
}

/// Runs `step` in the transaction of a batch with `actor` and `origin` at
/// `at_unix_ms`, before its ops.
pub(crate) fn record_step(
    database: &Database,
    transaction: &Transaction<'_>,
    step: &IntentStep,
    actor: &Actor,
    origin: Origin,
    at_unix_ms: i64,
) -> Result<(), StoreError> {
    let sql = || StoreError::sql(database.path());
    match step {
        IntentStep::Start {
            home,
            kind,
            id,
            payload,
            clock,
        } => {
            if let Some((record, recorded)) = read_record(transaction, *kind, id).map_err(sql())? {
                if recorded != *payload {
                    return Err(StoreError::IntentPayloadMismatch {
                        home: *home,
                        kind: *kind,
                        id: id.clone(),
                    });
                }
                return Err(StoreError::IntentStartedAlready {
                    home: *home,
                    kind: *kind,
                    id: id.clone(),
                    record,
                });
            }
            let actor = encode_payload(&(actor, origin))?;
            transaction
                .execute(
                    "INSERT INTO store_intents (kind, id, payload, actor, at, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    rusqlite::params![
                        kind.code(),
                        id.as_str(),
                        payload,
                        actor,
                        at_unix_ms,
                        clock.now_unix_ms()
                    ],
                )
                .map_err(sql())?;
        }
        IntentStep::Apply {
            home,
            kind,
            id,
            ordinal,
            created_at,
            clock,
            prune_at,
        } => {
            let now = clock.now_unix_ms();
            let inserted = transaction
                .execute(
                    "INSERT INTO store_applied_intents (home, kind, id, ordinal, recorded_at)
                     VALUES (?1, ?2, ?3, ?4, ?5) ON CONFLICT DO NOTHING",
                    rusqlite::params![
                        home.code(),
                        kind.code(),
                        id.as_str(),
                        ordinal,
                        now.max(*created_at)
                    ],
                )
                .map_err(sql())?;
            if inserted == 0 {
                return Err(StoreError::IntentAppliedAlready {
                    home: *home,
                    kind: *kind,
                    id: id.clone(),
                    target: database.name(),
                });
            }
            prune_applied(transaction, *prune_at, INTENT_ROWS_PER_TRANSACTION).map_err(sql())?;
        }
    }
    Ok(())
}

/// Marks intent `ordinal` complete at `now`, if it is still open, and
/// prunes intents completed more than [`INTENT_RETENTION`] before
/// `prune_at`, a recorded wall-clock high-water mark.
fn complete(
    transaction: &Transaction<'_>,
    ordinal: i64,
    now: i64,
    prune_at: i64,
) -> rusqlite::Result<()> {
    transaction.execute(
        "UPDATE store_intents SET completed_at = ?2
         WHERE ordinal = ?1 AND completed_at IS NULL",
        (ordinal, now),
    )?;
    prune_completed(transaction, prune_at, INTENT_ROWS_PER_TRANSACTION)?;
    Ok(())
}

/// An open intent, as its home records it.
struct StoredIntent {
    ordinal: i64,
    code: u16,
    id: IntentId,
    payload: Vec<u8>,
    actor: Vec<u8>,
    at: i64,
    created_at: i64,
}

const STORED_COLUMNS: &str = "ordinal, kind, id, payload, actor, at, created_at";

fn stored_intent(row: &rusqlite::Row<'_>) -> rusqlite::Result<StoredIntent> {
    Ok(StoredIntent {
        ordinal: row.get(0)?,
        code: row.get(1)?,
        id: IntentId::recorded(row.get(2)?),
        payload: row.get(3)?,
        actor: row.get(4)?,
        at: row.get(5)?,
        created_at: row.get(6)?,
    })
}

/// The open intents past `after` for which `condition` holds, in creation
/// order, at most a page.
fn open_intents_after(
    connection: &Connection,
    after: i64,
    condition: &str,
) -> rusqlite::Result<Vec<StoredIntent>> {
    connection
        .prepare(&format!(
            "SELECT {STORED_COLUMNS} FROM store_intents
             WHERE completed_at IS NULL AND ordinal > ?1 AND {condition}
             ORDER BY ordinal LIMIT ?2"
        ))?
        .query_map((after, row_limit()), stored_intent)?
        .collect()
}

/// The kinds of the open intents, by code.
fn open_kinds(connection: &Connection) -> rusqlite::Result<Vec<u16>> {
    connection
        .prepare("SELECT DISTINCT kind FROM store_intents WHERE completed_at IS NULL")?
        .query_map([], |row| row.get(0))?
        .collect()
}

impl Store {
    /// Starts a flow of `H`'s kind: commits `batch`, whose ops belong in
    /// `H::HOME`, and in the same transaction records intent `id` with
    /// `payload`, the batch's actor, origin and time, and the store's
    /// clock as its creation time. When the home records an intent of this
    /// kind and id already (completed or not, until it is pruned
    /// [`INTENT_RETENTION`] after completion), nothing is written: that
    /// intent is returned when its payload is `payload`, and the start is
    /// refused otherwise ([`StoreError::IntentPayloadMismatch`]). A kind
    /// without a handler in this store's [`IntentRegistry`] is refused
    /// ([`StoreError::NoIntentHandler`]), and so is one whose handler is
    /// not `H` ([`StoreError::IntentHandlerMismatch`]), so every intent
    /// recorded runs with the handler that started it. The follow-ups do
    /// not run here: [`Store::run_intent`] runs them, and the startup sweep
    /// runs those of every intent still open.
    pub async fn start_intent<H: IntentHandler>(
        &self,
        id: IntentId,
        payload: &H::Payload,
        batch: Batch,
    ) -> Result<IntentStart, StoreError> {
        let intents = &self.state()?.intents;
        intents.check_start(H::KIND, H::HOME, TypeId::of::<H>())?;
        let payload = encode_payload(payload)?;
        self.start_recorded(H::KIND, H::HOME, id, payload, batch)
            .await
    }

    /// Commits `batch` in `home` with a new intent `id` of `kind`.
    pub(crate) async fn start_recorded(
        &self,
        kind: IntentKind,
        home: IntentHome,
        id: IntentId,
        payload: Vec<u8>,
        mut batch: Batch,
    ) -> Result<IntentStart, StoreError> {
        batch.intent = Some(IntentStep::Start {
            home,
            kind,
            id,
            payload,
            clock: Arc::clone(&self.state()?.wall) as Arc<dyn Clock>,
        });
        match self.submit(home.database(), batch).await {
            Ok(committed) => Ok(IntentStart::Started(committed)),
            Err(StoreError::IntentStartedAlready { record, .. }) => {
                Ok(IntentStart::Existing(record))
            }
            Err(error) => Err(error),
        }
    }

    /// Runs the open intent `kind` `id` to completion, in the home its
    /// handler names: each follow-up not yet applied commits in its
    /// target, then the intent is marked complete. A failure leaves it
    /// open ([`StoreError::IntentFailed`], naming it); the follow-ups that
    /// committed stay applied and are not applied again. A kind without a
    /// handler is refused ([`StoreError::UnregisteredIntentKind`]), and an
    /// intent the home does not record, never started or pruned, too
    /// ([`StoreError::IntentNotFound`]). So is a kind whose flows its owner
    /// runs ([`StoreError::IntentRunByItsOwner`]).
    pub async fn run_intent(
        &self,
        kind: IntentKind,
        id: &IntentId,
    ) -> Result<IntentRun, StoreError> {
        let state = Arc::clone(self.state()?);
        let registered = state.intents.registered_kind(kind)?;
        let run = registered
            .store_run()
            .ok_or(StoreError::IntentRunByItsOwner { kind })?;
        let home = registered.home;
        let looked_up = id.clone();
        let stored = self
            .read(home.database(), move |connection| {
                connection
                    .query_row(
                        &format!(
                            "SELECT {STORED_COLUMNS}, completed_at IS NOT NULL FROM store_intents
                             WHERE kind = ?1 AND id = ?2"
                        ),
                        (kind.code(), looked_up.as_str()),
                        |row| Ok((stored_intent(row)?, row.get::<_, bool>(7)?)),
                    )
                    .optional()
            })
            .await?;
        match stored {
            None => Err(StoreError::IntentNotFound {
                home,
                kind,
                id: id.clone(),
            }),
            Some((_, true)) => Ok(IntentRun::AlreadyCompleted),
            Some((stored, false)) => {
                self.run_stored(&state, registered, run, stored, true)
                    .await
                    .map_err(|failed| StoreError::IntentFailed(Box::new(failed)))?;
                Ok(IntentRun::Completed)
            }
        }
    }

    /// Intent `kind` `id` as the home its handler names records it, `None`
    /// when it does not; a kind without a handler is refused
    /// ([`StoreError::UnregisteredIntentKind`]).
    pub async fn intent(
        &self,
        kind: IntentKind,
        id: &IntentId,
    ) -> Result<Option<IntentRecord>, StoreError> {
        let home = self.state()?.intents.registered_kind(kind)?.home;
        let id = id.clone();
        self.read(home.database(), move |connection| {
            Ok(read_record(connection, kind, &id)?.map(|(record, _)| record))
        })
        .await
    }

    /// The payloads of the open intents of `H`'s kind, in the order the flows
    /// started.
    pub async fn open_flows<H: IntentHandler>(&self) -> Result<Vec<H::Payload>, StoreError> {
        let payloads: Vec<Vec<u8>> = self
            .read(H::HOME.database(), |connection| {
                connection
                    .prepare(
                        "SELECT payload FROM store_intents
                         WHERE completed_at IS NULL AND kind = ?1 ORDER BY ordinal",
                    )?
                    .query_map([H::KIND.code()], |row| row.get(0))?
                    .collect()
            })
            .await?;
        payloads
            .iter()
            .map(|payload| decode_payload(payload).map_err(StoreError::from))
            .collect()
    }

    /// How many intents the store runs are open, in every home. Those of an
    /// [`OwnedFlow`] are for its owner to count.
    pub async fn open_intents(&self) -> Result<u64, StoreError> {
        let run_here = self.state()?.intents.run_by_the_store();
        let mut open: u64 = 0;
        for home in IntentHome::ALL {
            let sql = format!(
                "SELECT count(*) FROM store_intents WHERE completed_at IS NULL AND {run_here}"
            );
            let found: i64 = self
                .read(home.database(), move |connection| {
                    connection.query_row(&sql, [], |row| row.get(0))
                })
                .await?;
            open = open.saturating_add(u64::try_from(found).unwrap_or(0));
        }
        Ok(open)
    }

    /// What the startup sweep of this open did.
    pub fn intent_sweep(&self) -> &IntentSweep {
        &self.intent_sweep
    }

    /// Prunes the intents of `name` past their retention: in `global.db`
    /// and `queue.db` those completed more than [`INTENT_RETENTION`] ago,
    /// and in every database the applied records older than
    /// [`INTENT_APPLIED_RETENTION`], measured up to the store's wall-clock
    /// high-water mark, in transactions of at most
    /// [`INTENT_ROWS_PER_TRANSACTION`] rows of each table, until none is
    /// left; returns how many rows it deleted. The clock is first recorded
    /// in `global.db` as the mark, as far as time can have passed (a jump
    /// further ahead is not recorded, see [`Store::maintain`]), and the
    /// pass prunes up to the mark recorded, so a clock set back later
    /// cannot run again a flow whose applied records went. Starting, applying and completing intents
    /// prune as they go, but only in the databases they write: the
    /// maintenance call prunes every open database. An open intent is
    /// never pruned.
    pub async fn prune_intents(&self, name: DatabaseName) -> Result<u64, StoreError> {
        let database = self.database(name).await?;
        let state = Arc::clone(self.state()?);
        self.pool
            .run(move |on_pool| state.wall.raise(on_pool, &state.global))
            .await?;
        self.prune_intents_in(database, usize::MAX, INTENT_ROWS_PER_TRANSACTION)
            .await
    }

    /// [`Store::prune_intents`] on `database`, in at most `transactions`
    /// transactions of at most `rows` rows of each table, up to the
    /// high-water mark recorded already: the maintenance call records it
    /// once, first, so pruning a database whose writes go on does not
    /// depend on `global.db` taking writes.
    pub(crate) async fn prune_intents_in(
        &self,
        database: Arc<Database>,
        transactions: usize,
        rows: usize,
    ) -> Result<u64, StoreError> {
        let state = Arc::clone(self.state()?);
        let homes = records_intents(database.name().kind());
        self.pool
            .run(move |on_pool| {
                let now = state.wall.high_water();
                let mut pruned: u64 = 0;
                for _ in 0..transactions {
                    let (applied, completed) = database.write(on_pool, |transaction| {
                        let applied = prune_applied(transaction, now, rows)
                            .map_err(StoreError::sql(database.path()))?;
                        let completed = if homes {
                            prune_completed(transaction, now, rows)
                                .map_err(StoreError::sql(database.path()))?
                        } else {
                            0
                        };
                        Ok((applied, completed))
                    })?;
                    let deleted = applied.saturating_add(completed);
                    pruned = pruned.saturating_add(u64::try_from(deleted).unwrap_or(u64::MAX));
                    if applied < rows && completed < rows {
                        break;
                    }
                }
                Ok(pruned)
            })
            .await
    }

    /// Runs again up to `limit` open intents of `home` past ordinal
    /// `after`, oldest first, as the startup sweep does; returns what it
    /// did and the ordinal of the last one it ran, or `None` when no open
    /// intent is left past `after`. An intent past its run window is not
    /// run and is reported ([`IntentFailure::Expired`]). For the
    /// maintenance call: a follow-up opens a closed target account, but
    /// does not count as a use of it, so the account still closes once
    /// idle.
    pub(crate) async fn run_open_intents(
        &self,
        home: IntentHome,
        after: i64,
        limit: usize,
        sweep: &mut IntentSweep,
    ) -> Result<Option<i64>, StoreError> {
        let state = Arc::clone(self.state()?);
        let database = state.open_database(home.database())?;
        let run_here = state.intents.run_by_the_store();
        let permit = Arc::clone(&database.read_permits)
            .acquire_owned()
            .await
            .map_err(|_| StoreError::Closed)?;
        let page = self
            .pool
            .run(move |on_pool| {
                let page = database.read(on_pool, |connection| {
                    open_intents_after(connection, after, &run_here)
                });
                drop(permit);
                page
            })
            .await?;
        let mut last = None;
        for stored in page.into_iter().take(limit) {
            last = Some(stored.ordinal);
            // The open refused an open intent of a kind without a handler,
            // and a start of such a kind is refused, so none is found here.
            let Some((registered, run)) = state.intents.run_of(stored.code) else {
                continue;
            };
            match self
                .run_stored(&state, registered, run, stored, false)
                .await
            {
                Ok(()) => sweep.completed += 1,
                Err(failed) => sweep.left_open(failed),
            }
        }
        Ok(last)
    }

    /// The startup sweep: completes every open intent the store runs of each
    /// home in creation order, reading them a page at a time. An open intent of a
    /// kind without a handler refuses the whole open before anything runs.
    pub(crate) async fn sweep_intents(&self) -> Result<IntentSweep, StoreError> {
        let state = Arc::clone(self.state()?);
        for home in IntentHome::ALL {
            let kinds = self.read(home.database(), open_kinds).await?;
            if let Some(code) = kinds
                .into_iter()
                .find(|&code| state.intents.registered(code).is_none())
            {
                return Err(StoreError::NoIntentHandler { home, code });
            }
        }
        let mut sweep = IntentSweep::default();
        let run_here = state.intents.run_by_the_store();
        for home in IntentHome::ALL {
            let mut after = 0;
            loop {
                let run_here = run_here.clone();
                let page = self
                    .read(home.database(), move |connection| {
                        open_intents_after(connection, after, &run_here)
                    })
                    .await?;
                let Some(last) = page.last() else { break };
                after = last.ordinal;
                for stored in page {
                    // Every open kind has a handler, checked above, and the
                    // store is not handed out before the sweep ends, so no
                    // intent of another kind can have started since.
                    let Some((registered, run)) = state.intents.run_of(stored.code) else {
                        continue;
                    };
                    match self.run_stored(&state, registered, run, stored, true).await {
                        Ok(()) => sweep.completed += 1,
                        Err(failed) => sweep.left_open(failed),
                    }
                }
            }
        }
        Ok(sweep)
    }

    /// Refuses a replay of `target` while an open intent could still
    /// apply a follow-up there, whose applied record the replay would not
    /// restore, or while `target` is a home holding open intents
    /// ([`StoreError::ReplayIntentOpen`]). An open intent whose targets
    /// cannot be read (no handler, a payload that does not decode, a
    /// failing handler, a flow only its owner knows the targets of) is taken
    /// to name `target`.
    pub(crate) async fn refuse_replay_under_open_intents(
        &self,
        target: DatabaseName,
    ) -> Result<(), StoreError> {
        let state = Arc::clone(self.state()?);
        for home in IntentHome::ALL {
            let mut after = 0;
            loop {
                let page = self
                    .read(home.database(), move |connection| {
                        open_intents_after(connection, after, "TRUE")
                    })
                    .await?;
                let Some(last) = page.last() else { break };
                after = last.ordinal;
                for stored in page {
                    let names_target = home.database() == target
                        || state.intents.run_of(stored.code).is_none_or(|(_, run)| {
                            guarded(run.handler.as_ref(), |handler| {
                                handler.targets(&stored.payload)
                            })
                            .map_or(true, |targets| targets.contains(&target))
                        });
                    if names_target {
                        return Err(StoreError::ReplayIntentOpen {
                            target,
                            home,
                            code: stored.code,
                            id: stored.id,
                        });
                    }
                }
            }
        }
        Ok(())
    }

    /// Runs the follow-ups of `stored`, an intent of `registered`'s kind,
    /// then marks it complete. A follow-up counts as a use of its target
    /// account when `counts_as_use`.
    async fn run_stored(
        &self,
        state: &OpenState,
        registered: &RegisteredHandler,
        run: &StoreRun,
        stored: StoredIntent,
        counts_as_use: bool,
    ) -> Result<(), IntentFailed> {
        let (kind, home) = (registered.kind, registered.home);
        let StoredIntent {
            ordinal,
            id,
            payload,
            actor,
            at,
            created_at,
            ..
        } = stored;
        let failed = |failure| IntentFailed {
            home,
            kind,
            id: id.clone(),
            failure,
        };
        let age = state.wall.now_unix_ms().saturating_sub(created_at);
        if run.expires && age > millis(INTENT_RUN_WINDOW) {
            return Err(failed(IntentFailure::Expired {
                created_at_unix_ms: created_at,
            }));
        }
        let raised = {
            let wall = Arc::clone(&state.wall);
            let global = Arc::clone(&state.global);
            self.pool
                .run(move |on_pool| wall.raise_past(on_pool, &global, WALL_CLOCK_RECORD_INTERVAL))
                .await
        };
        // Pruning as it goes, the run prunes up to the recorded mark only.
        // When `global.db` refuses to record a later one, or the clock
        // jumped further than the mark follows, the flow still runs and
        // prunes up to the earlier mark; the next maintenance call reports
        // either in its own step.
        let prune_at = raised.map_or_else(|_| state.wall.high_water(), |raised| raised.mark);
        let (actor, origin): (Actor, Origin) =
            decode_payload(&actor).map_err(|error| failed(IntentFailure::Record(error)))?;
        let new_batch = || Batch::new(actor.clone(), origin, at);
        let follow_ups = guarded(run.handler.as_ref(), |handler| {
            handler.follow_ups(&payload, &new_batch)
        })
        .map_err(failed)?;
        for (target, mut batch) in follow_ups {
            batch.intent = Some(IntentStep::Apply {
                home,
                kind,
                id: id.clone(),
                ordinal,
                created_at,
                clock: Arc::clone(&state.wall) as Arc<dyn Clock>,
                prune_at,
            });
            match self.submit_counted(target, batch, counts_as_use).await {
                Ok(_) | Err(StoreError::IntentAppliedAlready { .. }) => {}
                Err(error) => {
                    return Err(failed(IntentFailure::FollowUp {
                        target,
                        source: Box::new(error),
                    }));
                }
            }
        }
        self.complete_recorded(state, home, ordinal, prune_at)
            .await
            .map_err(|error| failed(IntentFailure::Completion(Box::new(error))))
    }

    /// Marks the intent `ordinal` of `home` complete, and prunes up to
    /// `prune_at` as [`complete`] does.
    pub(crate) async fn complete_recorded(
        &self,
        state: &OpenState,
        home: IntentHome,
        ordinal: i64,
        prune_at: i64,
    ) -> Result<(), StoreError> {
        let database = self.database(home.database()).await?;
        let now = state.wall.now_unix_ms();
        self.pool
            .run(move |on_pool| {
                database.write(on_pool, |transaction| {
                    complete(transaction, ordinal, now, prune_at)
                        .map_err(StoreError::sql(database.path()))
                })
            })
            .await
    }
}
