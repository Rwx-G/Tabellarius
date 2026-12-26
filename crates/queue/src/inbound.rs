//! What is done with the records: a message accepted, what became of each
//! copy, the records read and pruned.

use std::io::{Read, Write};
use std::num::NonZeroU64;
use std::sync::Arc;

use tabellarius_store::{Batch, DatabaseName, OpFailure, Store, StoreError};
use tabellarius_types::actor::{Actor, Origin, Principal};
use tabellarius_types::clock::milliseconds;
use tabellarius_types::id::{AccountId, AllocatedId, QueueBlobId};
use tabellarius_types::limits::{
    INBOUND_BODY_WRITES_MAX, INBOUND_RECORD_RETENTION, INBOUND_RECORDS_PER_PAGE,
    INBOUND_RECORDS_PER_PRUNE, INBOUND_TARGETS_PER_COMMIT,
};

use crate::message::{
    Envelope, EnvelopeError, Findings, InboundId, InvalidMessage, Outcome, Target, UnknownOutcome,
    checked_targets,
};
use crate::ops::{
    AcceptInbound, OutcomeRefused, Position, PruneInbound, QueueFamily, QueueOp, QueueOpError,
    SetInboundOutcome, stored,
};
use crate::sql;

const QUEUE: DatabaseName = DatabaseName::Queue;

/// Why something about an inbound record was not done.
#[derive(Debug, thiserror::Error)]
pub enum QueueError {
    /// The message is not one a record can hold. Nothing was written.
    #[error(transparent)]
    Invalid(#[from] InvalidMessage),
    /// The commit a message was accepted with returned a success and added no
    /// record: the message is not to be acknowledged.
    #[error("the commit that was to add inbound record {record} added none")]
    NotCommitted {
        /// The id the record was to have.
        record: InboundId,
    },
    /// The outcome is refused, and none of its commit is set.
    #[error(transparent)]
    Refused(#[from] OutcomeRefused),
    /// The store failed or refused.
    #[error(transparent)]
    Store(StoreError),
    /// No record has this id any more: one that was accepted is absent only
    /// once it was closed and pruned, so nothing is left to do for it.
    #[error("there is no inbound record {record}")]
    NoSuchRecord {
        /// The id.
        record: InboundId,
    },
    /// The record is closed: its body went with its last outcome.
    #[error("inbound record {record} is closed and has no body any more")]
    Closed {
        /// The record.
        record: InboundId,
    },
    /// The body of an open record is gone, damaged, or cannot be read now;
    /// the source says which. What was written of it must be discarded.
    #[error("the body of inbound record {record} cannot be read: {source}")]
    Body {
        /// The record.
        record: InboundId,
        /// What failed.
        source: Box<StoreError>,
    },
    /// The row of a record holds an envelope this build cannot read.
    #[error("the envelope of inbound record {record} cannot be read: {source}")]
    Envelope {
        /// The record.
        record: InboundId,
        /// What failed.
        source: EnvelopeError,
    },
    /// A target of a record holds an outcome this build does not know.
    #[error("inbound record {record}: {source}")]
    Outcome {
        /// The record.
        record: InboundId,
        /// What failed.
        source: UnknownOutcome,
    },
    /// A row holds an id nothing of this crate wrote.
    #[error("a row of the inbound records holds an id that is none")]
    DamagedId,
}

impl From<StoreError> for QueueError {
    fn from(error: StoreError) -> Self {
        if let StoreError::OpFailed {
            source: OpFailure::Prepare(source),
            ..
        } = &error
        {
            match source.downcast_ref() {
                Some(QueueOpError::Refused(refusal)) => {
                    return QueueError::Refused(refusal.clone());
                }
                Some(&QueueOpError::NoSuchRecord { record }) => {
                    return QueueError::NoSuchRecord { record };
                }
                _ => {}
            }
        }
        QueueError::Store(error)
    }
}

/// A message to accept.
pub struct InboundMessage<S> {
    /// What the peer said of it.
    pub envelope: Envelope,
    /// What the spam filter found in it.
    pub findings: Findings,
    /// The accounts that must get a copy, each once, in any order.
    pub targets: Vec<Target>,
    /// When it was received, UTC Unix milliseconds.
    pub accepted_at_unix_ms: i64,
    /// Makes a reader of its bytes, from the first one each time it is
    /// called. Whoever received the message bounded its size.
    pub body: S,
}

/// Makes `message` durable: its body first, then the record that names it
/// (AD-8). Whoever sent it may be told so once this returns `Ok`.
///
/// `commit` gets the id of the record and the batch that adds it, to which
/// it may add ops of `queue.db` or an intent, and commits it: with
/// [`Store::submit`] or [`Store::start_intent`]. What it returns comes back
/// beside the id. When it succeeds and the record is known not to be there,
/// as when the intent existed already, that is [`QueueError::NotCommitted`].
/// When that cannot be known, `commit` is believed: one that may succeed
/// without its batch says so by an error of its own.
///
/// On an error the message must not be acknowledged, but its record may
/// exist: `commit` may fail after it committed, or without knowing whether it
/// did ([`StoreError::nothing_persists`]). Such a record is open, with its
/// body, and is delivered as any other, so the sender that tries again makes a
/// second copy. The body of a message that has no record is deleted: at once
/// when that is sure, by the blob collection otherwise.
///
/// Run this in a task that the end of the session does not stop. Dropped
/// before the batch is submitted, it leaves a body to the collection; after,
/// the commit goes on and its record waits like any other, for a sender that
/// got no reply.
pub async fn accept<S, R, C, F, T>(
    store: &Store,
    actor: Actor,
    message: InboundMessage<S>,
    commit: C,
) -> Result<(InboundId, T), QueueError>
where
    S: Fn() -> R,
    R: Read + Send + 'static,
    C: FnOnce(InboundId, Batch) -> F,
    F: Future<Output = Result<T, StoreError>>,
{
    message.envelope.check()?;
    message.findings.check()?;
    let targets = checked_targets(message.targets)?;
    let record = InboundId::of_body(write_body(store, message.body).await?);
    let at = message.accepted_at_unix_ms;
    let mut batch = Batch::new(actor, Origin::Delivery, at);
    batch.push::<QueueFamily>(QueueOp::AcceptInbound(Box::new(AcceptInbound {
        position: None,
        record,
        accepted_at_unix_ms: at,
        envelope: message.envelope,
        targets,
        findings: message.findings,
    })));
    match commit(record, batch).await {
        Ok(committed) => match is_open(store, record).await {
            Ok(None) => {
                release(store, record).await;
                Err(QueueError::NotCommitted { record })
            }
            // A commit that succeeded is not a failure because its record
            // cannot be read now.
            Ok(Some(_)) | Err(_) => Ok((record, committed)),
        },
        Err(error) => {
            // The deletion asks the rows again: `commit` may have failed
            // over something else than its commit.
            if error.nothing_persists() {
                release(store, record).await;
            }
            Err(error.into())
        }
    }
}

/// Whether `record` waits for an outcome; `None` when there is no such
/// record.
async fn is_open(store: &Store, record: InboundId) -> Result<Option<bool>, StoreError> {
    let id = record.to_string();
    store
        .read(QUEUE, move |connection| {
            connection
                .prepare(sql::IS_OPEN)?
                .query_map([id], |row| row.get(0))?
                .next()
                .transpose()
        })
        .await
}

/// Writes the body `source` reads, again when the key it was sealed under
/// retired before it was stored.
async fn write_body<R: Read + Send + 'static>(
    store: &Store,
    source: impl Fn() -> R,
) -> Result<QueueBlobId, StoreError> {
    let mut writes = 1;
    loop {
        match store.write_queue_blob(source()).await {
            Err(StoreError::QueueBlobKeyRetired { .. }) if writes < INBOUND_BODY_WRITES_MAX => {
                writes += 1;
            }
            written => return written.map(|blob| blob.id),
        }
    }
}

/// The op that says what became of the copy of `account`, for a batch of its
/// own. An outcome the account has already changes nothing; another one is
/// refused with [`OutcomeRefused`], and so is one for an account the record
/// does not lead to. Once the batch committed and
/// [closed](SetInboundOutcome::closed_record) the record, its body is to be
/// deleted with [`delete_released_body`].
pub fn outcome_op(record: InboundId, account: AccountId, outcome: Outcome) -> QueueOp {
    QueueOp::SetInboundOutcome(SetInboundOutcome {
        record,
        account,
        outcome,
        closed_at_unix_ms: None,
    })
}

/// Commits what became of the copies of the accounts `outcomes` names, as
/// [`outcome_op`] does for one. The last outcome of a record closes it in the
/// same commit. Returns whether the record is closed now, by this call or
/// before it, and deletes its body then: a call that was cut short is made
/// again as a whole.
///
/// [`INBOUND_TARGETS_PER_COMMIT`] outcomes go in one commit, all or none of
/// them. When there are more, an error leaves those of the commits before.
/// Once all are set, a call that closed the record says so whatever cannot be
/// read afterwards.
pub async fn set_outcomes(
    store: &Store,
    actor: Actor,
    at_unix_ms: i64,
    record: InboundId,
    outcomes: impl IntoIterator<Item = (AccountId, Outcome)>,
) -> Result<bool, QueueError> {
    let outcomes: Vec<_> = outcomes.into_iter().collect();
    let mut closed = false;
    for part in outcomes.chunks(INBOUND_TARGETS_PER_COMMIT) {
        let mut batch = Batch::new(actor.clone(), Origin::Delivery, at_unix_ms);
        for &(account, outcome) in part {
            batch.push::<QueueFamily>(outcome_op(record, account, outcome));
        }
        let committed = store.submit(QUEUE, batch).await?;
        closed |= (0..part.len()).any(|index| {
            matches!(
                committed.op::<QueueFamily>(index),
                Some(QueueOp::SetInboundOutcome(set)) if set.closed_record()
            )
        });
    }
    if !closed {
        closed = match is_open(store, record).await {
            Ok(Some(is_open)) => !is_open,
            Ok(None) => return Err(QueueError::NoSuchRecord { record }),
            Err(error) => return Err(error.into()),
        };
    }
    if closed {
        release(store, record).await;
    }
    Ok(closed)
}

/// Deletes the body of `record` unless the record is open; returns whether
/// it is gone. What is not deleted here goes with the blob collection, as
/// every blob nothing names.
pub async fn delete_released_body(store: &Store, record: InboundId) -> Result<bool, StoreError> {
    store.delete_queue_blob(record.body()).await
}

/// [`delete_released_body`], for a caller whose own work is done: a failure
/// is for the log.
async fn release(store: &Store, record: InboundId) {
    if let Err(error) = delete_released_body(store, record).await {
        tracing::warn!(%record, %error, "a released body waits for the blob collection");
    }
}

/// A record that waits for an outcome, as a page of them shows it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OpenRecord {
    /// Its place, from which the next page goes on.
    pub position: Position,
    /// Its id.
    pub record: InboundId,
    /// When it was accepted, UTC Unix milliseconds.
    pub accepted_at_unix_ms: i64,
}

/// The records that wait for an outcome, in the order they were accepted:
/// the first [`INBOUND_RECORDS_PER_PAGE`], or as many after the place
/// `after`. An empty page is the end.
pub async fn open_records(
    store: &Store,
    after: Option<Position>,
) -> Result<Vec<OpenRecord>, QueueError> {
    let after = after.map_or(0, stored);
    let rows: Vec<(i64, String, i64)> = store
        .read(QUEUE, move |connection| {
            connection
                .prepare(sql::OPEN_RECORDS)?
                .query_map((after, INBOUND_RECORDS_PER_PAGE as i64), |row| {
                    Ok((row.get(0)?, row.get(1)?, row.get(2)?))
                })?
                .collect()
        })
        .await?;
    rows.into_iter()
        .map(|(position, record, accepted_at_unix_ms)| {
            Ok(OpenRecord {
                position: allocated(position)?,
                record: record.parse().map_err(|_| QueueError::DamagedId)?,
                accepted_at_unix_ms,
            })
        })
        .collect()
}

/// The id a row holds as `value`.
fn allocated<I: AllocatedId>(value: i64) -> Result<I, QueueError> {
    NonZeroU64::new(value.cast_unsigned())
        .map(I::from_allocated)
        .ok_or(QueueError::DamagedId)
}

/// One record, as `queue.db` holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InboundRecord {
    /// When it was accepted, UTC Unix milliseconds.
    pub accepted_at_unix_ms: i64,
    /// Whether it waits for an outcome.
    pub state: RecordState,
    /// The accounts it leads to, in the order of their ids.
    pub targets: Vec<RecordedTarget>,
}

/// Whether a record waits for an outcome.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecordState {
    /// It does, and has its envelope and its body until then.
    Open(Box<Envelope>),
    /// Every target has its outcome.
    Closed {
        /// When the last one was set, UTC Unix milliseconds.
        at_unix_ms: i64,
    },
}

/// An account a record leads to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordedTarget {
    /// The account, with the tag it was reached by until it has its outcome.
    pub target: Target,
    /// What became of its copy, once it is known.
    pub outcome: Option<Outcome>,
}

/// The rows of one record.
struct Rows {
    accepted_at_unix_ms: i64,
    closed_at_unix_ms: Option<i64>,
    envelope: Option<Vec<u8>>,
    /// The account, the outcome and the tag of each target.
    targets: Vec<(i64, u8, Option<Arc<str>>)>,
}

/// The record `record`, if there is one.
pub async fn record(store: &Store, record: InboundId) -> Result<Option<InboundRecord>, QueueError> {
    let id = record.to_string();
    let found = store
        .read(QUEUE, move |connection| {
            let mut statement = connection.prepare(sql::RECORD)?;
            let mut rows = statement.query([id])?;
            let mut found: Option<Rows> = None;
            while let Some(row) = rows.next()? {
                let record = match &mut found {
                    Some(record) => record,
                    None => found.insert(Rows {
                        accepted_at_unix_ms: row.get(0)?,
                        closed_at_unix_ms: row.get(1)?,
                        envelope: row.get(2)?,
                        targets: Vec::new(),
                    }),
                };
                let target = (row.get(3)?, row.get(4)?, row.get(5)?);
                record.targets.push(target);
            }
            Ok(found)
        })
        .await?;
    let Some(rows) = found else {
        return Ok(None);
    };
    let state = match rows.closed_at_unix_ms {
        Some(at_unix_ms) => RecordState::Closed { at_unix_ms },
        None => Envelope::from_row(&rows.envelope.unwrap_or_default())
            .map(|(envelope, _)| RecordState::Open(Box::new(envelope)))
            .map_err(|source| QueueError::Envelope { record, source })?,
    };
    let targets = rows.targets.into_iter().map(|(account, outcome, tag)| {
        Ok(RecordedTarget {
            target: Target {
                account: allocated(account)?,
                tag,
            },
            outcome: match outcome {
                Outcome::PENDING => None,
                code => Some(
                    Outcome::try_from(code)
                        .map_err(|source| QueueError::Outcome { record, source })?,
                ),
            },
        })
    });
    Ok(Some(InboundRecord {
        accepted_at_unix_ms: rows.accepted_at_unix_ms,
        state,
        targets: targets.collect::<Result<_, QueueError>>()?,
    }))
}

/// How many records wait for an outcome.
pub async fn count_open(store: &Store) -> Result<u64, StoreError> {
    let count: i64 = store
        .read(QUEUE, |connection| {
            connection
                .prepare(sql::COUNT_OPEN)?
                .query_row([], |row| row.get(0))
        })
        .await?;
    Ok(count.cast_unsigned())
}

/// What an open record still waits for, a part at a time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Waiting {
    /// When the message was accepted, UTC Unix milliseconds.
    pub accepted_at_unix_ms: i64,
    /// What the peer said of it.
    pub envelope: Envelope,
    /// What the spam filter found in it.
    pub findings: Findings,
    /// The targets without an outcome that come after the account asked for,
    /// in the order of their accounts.
    pub targets: Vec<Target>,
}

/// The first `limit` targets of `record` that wait for an outcome, or as many
/// after the account `after`, with what a copy is made of. `None` when the
/// record is closed, or was pruned since: nothing is left to do for it.
pub async fn waiting(
    store: &Store,
    record: InboundId,
    after: Option<AccountId>,
    limit: usize,
) -> Result<Option<Waiting>, QueueError> {
    let id = record.to_string();
    let after = after.map_or(0, stored);
    let limit = i64::try_from(limit).unwrap_or(i64::MAX);
    let found = store
        .read(QUEUE, move |connection| {
            let open: Option<(i64, Vec<u8>)> = connection
                .prepare(sql::OPEN_RECORD)?
                .query_map([&id], |row| Ok((row.get(0)?, row.get(1)?)))?
                .next()
                .transpose()?;
            let Some((accepted_at, envelope)) = open else {
                return Ok(None);
            };
            let targets: Vec<(i64, Option<Arc<str>>)> = connection
                .prepare(sql::WAITING_TARGETS)?
                .query_map((&id, after, limit), |row| Ok((row.get(0)?, row.get(1)?)))?
                .collect::<Result<_, _>>()?;
            Ok(Some((accepted_at, envelope, targets)))
        })
        .await?;
    let Some((accepted_at_unix_ms, envelope, targets)) = found else {
        return Ok(None);
    };
    let targets = targets.into_iter().map(|(account, tag)| {
        Ok::<_, QueueError>(Target {
            account: allocated(account)?,
            tag,
        })
    });
    let (envelope, findings) =
        Envelope::from_row(&envelope).map_err(|source| QueueError::Envelope { record, source })?;
    Ok(Some(Waiting {
        accepted_at_unix_ms,
        envelope,
        findings,
        targets: targets.collect::<Result<_, _>>()?,
    }))
}

/// Writes the body of the open record `record` to `output`, and returns its
/// length with `output`. It is written as it is read: on an error, what
/// `output` got is no message and must be discarded.
pub async fn read_body<W: Write + Send + 'static>(
    store: &Store,
    record: InboundId,
    output: W,
) -> Result<(u64, W), QueueError> {
    expect_open(store, record).await?;
    match store.open_queue_blob(record.body(), output).await {
        Ok(read) => Ok(read),
        // The body goes when the record closes, which may be meanwhile.
        Err(source) => match expect_open(store, record).await {
            Err(gone @ (QueueError::Closed { .. } | QueueError::NoSuchRecord { .. })) => Err(gone),
            _ => Err(QueueError::Body {
                record,
                source: Box::new(source),
            }),
        },
    }
}

/// Refuses a record that is closed or absent.
async fn expect_open(store: &Store, record: InboundId) -> Result<(), QueueError> {
    match is_open(store, record).await? {
        Some(true) => Ok(()),
        Some(false) => Err(QueueError::Closed { record }),
        None => Err(QueueError::NoSuchRecord { record }),
    }
}

/// Deletes the records that closed more than [`INBOUND_RECORD_RETENTION`]
/// before `now_unix_ms`, in commits of [`INBOUND_RECORDS_PER_PRUNE`] records
/// and [`INBOUND_TARGETS_PER_COMMIT`] targets at most, or of one record that
/// has more; nothing is committed when there is none.
pub async fn prune(store: &Store, now_unix_ms: i64) -> Result<(), StoreError> {
    let retention = milliseconds(INBOUND_RECORD_RETENTION);
    let cutoff = now_unix_ms.saturating_sub(retention);
    while let Some(next) = next_prune(store, cutoff).await? {
        let mut batch = Batch::new(Actor::new(Principal::System), Origin::System, now_unix_ms);
        batch.push::<QueueFamily>(QueueOp::PruneInbound(next));
        store.submit(QUEUE, batch).await?;
    }
    Ok(())
}

/// The next records to prune, all of them closed before `cutoff`; `None` when
/// there is none.
async fn next_prune(store: &Store, cutoff: i64) -> Result<Option<PruneInbound>, StoreError> {
    let last: Option<(i64, i64)> = store
        .read(QUEUE, move |connection| {
            let mut statement = connection.prepare(sql::CLOSED_BEFORE)?;
            let mut rows = statement.query((cutoff, INBOUND_RECORDS_PER_PRUNE as i64))?;
            let (mut last, mut targets) = (None, 0);
            while let Some(row) = rows.next()? {
                targets += row.get::<_, i64>(2)?;
                if last.is_some() && targets > INBOUND_TARGETS_PER_COMMIT as i64 {
                    break;
                }
                last = Some((row.get(0)?, row.get(1)?));
            }
            Ok(last)
        })
        .await?;
    // SQLite allocates positions from 1.
    Ok(last.and_then(|(closed_at_unix_ms, position)| {
        Some(PruneInbound {
            closed_at_unix_ms,
            position: Position::from_allocated(NonZeroU64::new(position.cast_unsigned())?),
        })
    }))
}
