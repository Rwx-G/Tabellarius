//! The `queue` op family and its tables in `queue.db`. What is about the
//! messages that leave is in `outbound_ops`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::num::NonZeroU64;

use serde::{Deserialize, Serialize};
use tabellarius_store::{
    BlobKind, BlobReference, CodecError, DatabaseKind, JournalTable, OpFamily, Prepare,
    StorageEffect, Table, TableLifecycle, Tx, TxError, Variant, decode_payload, encode_payload,
};
use tabellarius_types::family::FamilyId;
use tabellarius_types::id::{AccountId, AllocatedId, QUEUE_BLOB_ID_BYTES, QueueBlobId};
use tabellarius_types::lifecycle::{
    DeletionHook, Lifecycle, LifecycleClass, LifecycleEvent, OpLogResidue, PersonalData,
    ResidueBound, Retention,
};
use tabellarius_types::peer::OriginalClient;

use crate::bounces::{self, BounceRefused, RecordBounce};
use crate::message::{
    DropReason, Envelope, Findings, InboundId, Notify, OriginalRecipient, Outcome, Recipient,
    Returned, Target, UnknownOutcome,
};
use crate::outbound_message::DamagedRow;
use crate::outbound_ops::{self, ExpireOutbound, FinishAttempt, PruneOutbound, SubmitOutbound};
use crate::suppressed::{self, EndSuppressed, PruneSuppressed, RecordSuppressed};
use crate::unsubscribes::{self, RecordUnsubscribe};
use crate::{attempts, fallbacks, policies, sending_counts, sql};

/// The table of the records, which their positions are allocated from.
const RECORDS: &str = "inbound_records";
/// The table of the accounts each record leads to.
const TARGETS: &str = "inbound_targets";

/// Why an outcome is refused.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum OutcomeRefused {
    /// The record does not lead to this account.
    #[error("{account} is no target of inbound record {record}")]
    NotATarget {
        /// The record.
        record: InboundId,
        /// The account.
        account: AccountId,
    },
    /// The account has another outcome, which stays.
    #[error("{account} of inbound record {record} has another outcome: {outcome:?}")]
    AlreadySet {
        /// The record.
        record: InboundId,
        /// The account.
        account: AccountId,
        /// The outcome it has.
        outcome: Outcome,
    },
}

/// Why an op of the family failed.
#[derive(Debug, thiserror::Error)]
pub enum QueueOpError {
    /// A statement failed or was refused.
    #[error(transparent)]
    Tx(#[from] TxError),
    /// No record has this id, or it was pruned since.
    #[error("there is no inbound record {record}")]
    NoSuchRecord {
        /// The id.
        record: InboundId,
    },
    /// The outcome is refused.
    #[error(transparent)]
    Refused(#[from] OutcomeRefused),
    /// A row holds an outcome this build does not know.
    #[error(transparent)]
    Outcome(#[from] UnknownOutcome),
    /// A bounce changes nothing.
    #[error(transparent)]
    Bounce(#[from] BounceRefused),
    /// A row of the messages that leave cannot be read.
    #[error(transparent)]
    Damaged(#[from] DamagedRow),
    /// An envelope or what goes with it could not be encoded for its row.
    #[error("the envelope cannot be stored: {0}")]
    Envelope(#[from] CodecError),
    /// What is added reached `apply` without a position or an id `prepare`
    /// allocates.
    #[error("what is added has no position")]
    MissingPosition,
}

/// The place of an inbound record, or of a message that leaves, among all of
/// its sort, in the order they were accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Position(NonZeroU64);

impl AllocatedId for Position {
    fn from_allocated(value: NonZeroU64) -> Self {
        Self(value)
    }

    fn allocated(self) -> NonZeroU64 {
        self.0
    }
}

/// `id` as a row holds it: allocated from SQLite's high-water mark, an `i64`.
pub(crate) fn stored(id: impl AllocatedId) -> i64 {
    id.allocated().get().cast_signed()
}

/// Adds a record. [`accept`](crate::accept) makes it, for a body that is
/// durable and values within their limits.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcceptInbound {
    /// Set by `prepare`.
    pub(crate) position: Option<Position>,
    pub(crate) record: InboundId,
    pub(crate) accepted_at_unix_ms: i64,
    pub(crate) envelope: Envelope,
    /// In the order of the accounts, each once.
    pub(crate) targets: Vec<Target>,
    pub(crate) findings: Findings,
}

/// The payload of version 1, from before the findings. It never changes.
#[derive(Deserialize)]
struct AcceptInboundV1 {
    position: Option<Position>,
    record: InboundId,
    accepted_at_unix_ms: i64,
    envelope: Envelope,
    targets: Vec<Target>,
}

impl From<AcceptInboundV1> for AcceptInbound {
    fn from(old: AcceptInboundV1) -> Self {
        Self {
            position: old.position,
            record: old.record,
            accepted_at_unix_ms: old.accepted_at_unix_ms,
            envelope: old.envelope,
            targets: old.targets,
            findings: Findings::default(),
        }
    }
}

/// Says what became of the copy of one account.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetInboundOutcome {
    pub(crate) record: InboundId,
    pub(crate) account: AccountId,
    pub(crate) outcome: Outcome,
    /// Set by `prepare`: the time the record closes at, when this is its last
    /// outcome.
    pub(crate) closed_at_unix_ms: Option<i64>,
    /// Set by `prepare`: when the local recipients of the message end that
    /// waited for this outcome alone. Not in a payload of version 1, from
    /// before there were any.
    pub(crate) at_unix_ms: Option<i64>,
}

/// The payload of version 1. It never changes.
#[derive(Deserialize)]
struct SetInboundOutcomeV1 {
    record: InboundId,
    account: AccountId,
    outcome: Outcome,
    closed_at_unix_ms: Option<i64>,
}

impl From<SetInboundOutcomeV1> for SetInboundOutcome {
    fn from(old: SetInboundOutcomeV1) -> Self {
        Self {
            record: old.record,
            account: old.account,
            outcome: old.outcome,
            closed_at_unix_ms: old.closed_at_unix_ms,
            at_unix_ms: None,
        }
    }
}

impl SetInboundOutcome {
    /// Whether the op, once committed, closed its record: the body is
    /// [released](crate::delete_released_body) then.
    pub fn closed_record(&self) -> bool {
        self.closed_at_unix_ms.is_some()
    }
}

/// Deletes the closed records up to one of them, in the order they closed; an
/// open one stays. Those that closed at the same time are in the order of
/// their positions, so any number of them can be split between commits.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PruneInbound {
    /// When the last one closed, UTC Unix milliseconds.
    pub(crate) closed_at_unix_ms: i64,
    /// Its position.
    pub(crate) position: Position,
}

/// The ops of [`QueueFamily`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QueueOp {
    /// Variant 1.
    AcceptInbound(Box<AcceptInbound>),
    /// Variant 2.
    SetInboundOutcome(SetInboundOutcome),
    /// Variant 3.
    PruneInbound(PruneInbound),
    /// Variant 4.
    SubmitOutbound(Box<SubmitOutbound>),
    /// Variant 5.
    FinishAttempt(FinishAttempt),
    /// Variant 6.
    ExpireOutbound(ExpireOutbound),
    /// Variant 7.
    PruneOutbound(PruneOutbound),
    /// Variant 8.
    RecordBounce(Box<RecordBounce>),
    /// Variant 9.
    RecordSuppressed(RecordSuppressed),
    /// Variant 10.
    EndSuppressed(EndSuppressed),
    /// Variant 11.
    PruneSuppressed(PruneSuppressed),
    /// Variant 12.
    RecordUnsubscribe(RecordUnsubscribe),
}

/// The family owning the messages in transit.
pub struct QueueFamily;

const fn variant(number: u16, name: &'static str, storage: StorageEffect) -> Variant {
    Variant {
        number,
        name,
        version: 1,
        database: DatabaseKind::Queue,
        storage,
        derived: &[],
    }
}

const fn lifecycle(
    table: &'static str,
    personal_data: PersonalData,
    until: LifecycleEvent,
    residue: &'static str,
) -> TableLifecycle {
    TableLifecycle {
        table,
        database: DatabaseKind::Queue,
        class: LifecycleClass::OpLogged,
        lifecycle: Lifecycle {
            personal_data,
            retention: Retention::UntilEvent(until),
            deletion: &[DeletionHook::OwningOp, DeletionHook::RetentionPrune],
        },
        residue: Some(OpLogResidue {
            what: residue,
            bounded_by: &ResidueBound::REQUIRED,
        }),
    }
}

impl OpFamily for QueueFamily {
    const ID: FamilyId = FamilyId::QUEUE;
    const VARIANTS: &'static [Variant] = &[
        // Version 2 has the findings.
        Variant {
            version: 2,
            ..variant(1, "AcceptInbound", StorageEffect::Grows)
        },
        // The code of an outcome and the time a record closes at take less
        // room than the index entry of a target that waits, and than the
        // name of the body. The event of a local recipient of a message that
        // leaves takes more: see `FinishAttempt`. Version 2 has the time.
        Variant {
            version: 2,
            ..variant(2, "SetInboundOutcome", StorageEffect::DoesNotGrow)
        },
        variant(3, "PruneInbound", StorageEffect::DoesNotGrow),
        variant(4, "SubmitOutbound", StorageEffect::Grows),
        // An event takes room, but a message that was taken must be able to
        // end, and its body goes then.
        variant(5, "FinishAttempt", StorageEffect::DoesNotGrow),
        variant(6, "ExpireOutbound", StorageEffect::DoesNotGrow),
        variant(7, "PruneOutbound", StorageEffect::DoesNotGrow),
        // The receiver keeps the report until there is room.
        variant(8, "RecordBounce", StorageEffect::Grows),
        variant(9, "RecordSuppressed", StorageEffect::Grows),
        // As `ExpireOutbound`.
        variant(10, "EndSuppressed", StorageEffect::DoesNotGrow),
        variant(11, "PruneSuppressed", StorageEffect::DoesNotGrow),
        // It takes room, but whoever asked for no more mail is heard all the same.
        variant(12, "RecordUnsubscribe", StorageEffect::DoesNotGrow),
    ];
    const TABLES: &'static [Table] = &[
        // `body` is `id` while the record is open, and `NULL` after: the
        // collection keeps what it names. The index on `closed_at` also
        // finds the open records, by the `NULL` it has for them, in the
        // order of their positions. The first byte of `envelope` says how to
        // read the others.
        Table {
            name: RECORDS,
            database: DatabaseKind::Queue,
            schema: "CREATE TABLE inbound_records (
                         position INTEGER PRIMARY KEY AUTOINCREMENT,
                         id TEXT NOT NULL UNIQUE,
                         accepted_at INTEGER NOT NULL,
                         closed_at INTEGER,
                         body TEXT,
                         envelope BLOB,
                         CHECK ((closed_at IS NULL) = (body IS NOT NULL)),
                         CHECK ((closed_at IS NULL) = (envelope IS NOT NULL))
                     ) STRICT;
                     CREATE INDEX inbound_records_by_end ON inbound_records (closed_at);
                     CREATE INDEX inbound_records_by_body ON inbound_records (body)
                         WHERE body IS NOT NULL;",
            keyed_hash: None,
        },
        // `outcome` is 0 until there is one; the tag goes with it.
        Table {
            name: TARGETS,
            database: DatabaseKind::Queue,
            schema: "CREATE TABLE inbound_targets (
                         record INTEGER NOT NULL,
                         account INTEGER NOT NULL,
                         outcome INTEGER NOT NULL,
                         tag TEXT,
                         PRIMARY KEY (record, account)
                     ) STRICT, WITHOUT ROWID;
                     CREATE INDEX inbound_targets_waiting ON inbound_targets (record)
                         WHERE outcome = 0;",
            keyed_hash: None,
        },
        outbound_ops::MESSAGES_TABLE,
        outbound_ops::RECIPIENTS_TABLE,
        outbound_ops::ACCOUNTS_TABLE,
        outbound_ops::DELIVERIES_TABLE,
        outbound_ops::EVENTS_TABLE,
    ];
    const LIFECYCLE: &'static [TableLifecycle] = &[
        // Who writes to whom, and from which address of the network.
        lifecycle(
            RECORDS,
            PersonalData::Mixed,
            LifecycleEvent::InboundRecordClosed,
            "the op that accepted a closed or pruned message, with its envelope",
        ),
        lifecycle(
            TARGETS,
            PersonalData::Metadata,
            LifecycleEvent::InboundRecordClosed,
            "the ops that accepted a pruned message and set its outcomes, with its accounts and \
             the tags they were reached by",
        ),
        lifecycle(
            outbound_ops::MESSAGES,
            PersonalData::Mixed,
            LifecycleEvent::OutboundMessageClosed,
            "the op that added a closed or pruned message, with its envelope",
        ),
        lifecycle(
            outbound_ops::RECIPIENTS,
            PersonalData::Metadata,
            LifecycleEvent::OutboundMessageClosed,
            "the op that added the message of a recipient that ended",
        ),
        lifecycle(
            outbound_ops::ACCOUNTS,
            PersonalData::Metadata,
            LifecycleEvent::OutboundMessageClosed,
            "the op that added the message of a recipient that ended, with its accounts",
        ),
        lifecycle(
            outbound_ops::DELIVERIES,
            PersonalData::Mixed,
            LifecycleEvent::OutboundMessageClosed,
            "the op that added a pruned message, with the addresses of its recipients",
        ),
        lifecycle(
            outbound_ops::EVENTS,
            PersonalData::Metadata,
            LifecycleEvent::OutboundMessageClosed,
            "the ops of the attempts for a pruned message, of its bounces and of the \
             recipients who unsubscribed by it, with what the receivers answered",
        ),
        attempts::ATTEMPTS_LIFECYCLE,
        sending_counts::COUNTS_LIFECYCLE,
        policies::POLICIES_LIFECYCLE,
        fallbacks::FALLBACKS_LIFECYCLE,
    ];
    const JOURNAL: &'static [JournalTable] = &[
        attempts::ATTEMPTS_TABLE,
        sending_counts::COUNTS_TABLE,
        policies::POLICIES_TABLE,
        fallbacks::FALLBACKS_TABLE,
    ];
    // Both name the one body of a message with local recipients: its file goes
    // with the last of them.
    const BLOB_REFERENCES: &'static [BlobReference] = &[
        BlobReference {
            table: RECORDS,
            column: "body",
            kind: BlobKind::Queue,
        },
        BlobReference {
            table: outbound_ops::MESSAGES,
            column: "body",
            kind: BlobKind::Queue,
        },
    ];

    type Op = QueueOp;
    type Error = QueueOpError;

    fn variant(op: &QueueOp) -> u16 {
        match op {
            QueueOp::AcceptInbound(_) => 1,
            QueueOp::SetInboundOutcome(_) => 2,
            QueueOp::PruneInbound(_) => 3,
            QueueOp::SubmitOutbound(_) => 4,
            QueueOp::FinishAttempt(_) => 5,
            QueueOp::ExpireOutbound(_) => 6,
            QueueOp::PruneOutbound(_) => 7,
            QueueOp::RecordBounce(_) => 8,
            QueueOp::RecordSuppressed(_) => 9,
            QueueOp::EndSuppressed(_) => 10,
            QueueOp::PruneSuppressed(_) => 11,
            QueueOp::RecordUnsubscribe(_) => 12,
        }
    }

    fn encode(op: &QueueOp) -> Result<Vec<u8>, CodecError> {
        match op {
            QueueOp::AcceptInbound(payload) => encode_payload(payload),
            QueueOp::SetInboundOutcome(payload) => encode_payload(payload),
            QueueOp::PruneInbound(payload) => encode_payload(payload),
            QueueOp::SubmitOutbound(payload) => encode_payload(payload),
            QueueOp::FinishAttempt(payload) => encode_payload(payload),
            QueueOp::ExpireOutbound(payload) => encode_payload(payload),
            QueueOp::PruneOutbound(payload) => encode_payload(payload),
            QueueOp::RecordBounce(payload) => encode_payload(payload),
            QueueOp::RecordSuppressed(payload) => encode_payload(payload),
            QueueOp::EndSuppressed(payload) => encode_payload(payload),
            QueueOp::PruneSuppressed(payload) => encode_payload(payload),
            QueueOp::RecordUnsubscribe(payload) => encode_payload(payload),
        }
    }

    fn decode(variant: u16, version: u16, payload: &[u8]) -> Result<QueueOp, CodecError> {
        match (variant, version) {
            (1, 1) => decode_payload::<AcceptInboundV1>(payload)
                .map(|old| QueueOp::AcceptInbound(Box::new(old.into()))),
            (1, 2) => decode_payload(payload).map(QueueOp::AcceptInbound),
            (2, 1) => decode_payload::<SetInboundOutcomeV1>(payload)
                .map(|old| QueueOp::SetInboundOutcome(old.into())),
            (2, 2) => decode_payload(payload).map(QueueOp::SetInboundOutcome),
            (3, 1) => decode_payload(payload).map(QueueOp::PruneInbound),
            (4, 1) => decode_payload(payload).map(QueueOp::SubmitOutbound),
            (5, 1) => decode_payload(payload).map(QueueOp::FinishAttempt),
            (6, 1) => decode_payload(payload).map(QueueOp::ExpireOutbound),
            (7, 1) => decode_payload(payload).map(QueueOp::PruneOutbound),
            (8, 1) => decode_payload(payload).map(QueueOp::RecordBounce),
            (9, 1) => decode_payload(payload).map(QueueOp::RecordSuppressed),
            (10, 1) => decode_payload(payload).map(QueueOp::EndSuppressed),
            (11, 1) => decode_payload(payload).map(QueueOp::PruneSuppressed),
            (12, 1) => decode_payload(payload).map(QueueOp::RecordUnsubscribe),
            _ => Err(CodecError::UnknownVariant { variant, version }),
        }
    }

    fn prepare(op: QueueOp, prepare: &mut Prepare<'_>) -> Result<QueueOp, QueueOpError> {
        Ok(match op {
            QueueOp::AcceptInbound(accept) => {
                prepare.reference_queue_blob(&accept.record.body())?;
                QueueOp::AcceptInbound(Box::new(AcceptInbound {
                    position: Some(prepare.allocate(RECORDS)?),
                    ..*accept
                }))
            }
            QueueOp::SetInboundOutcome(set) => {
                let is_last = is_last_outcome(&set, prepare)?;
                QueueOp::SetInboundOutcome(SetInboundOutcome {
                    closed_at_unix_ms: is_last.then(|| prepare.at_unix_ms()),
                    at_unix_ms: Some(prepare.at_unix_ms()),
                    ..set
                })
            }
            QueueOp::SubmitOutbound(submit) => {
                QueueOp::SubmitOutbound(Box::new(outbound_ops::prepare_submit(*submit, prepare)?))
            }
            QueueOp::FinishAttempt(finish) => {
                QueueOp::FinishAttempt(outbound_ops::prepare_finish(finish, prepare)?)
            }
            QueueOp::RecordBounce(bounce) => {
                bounce.check(prepare)?;
                QueueOp::RecordBounce(bounce)
            }
            QueueOp::RecordSuppressed(record) => {
                QueueOp::RecordSuppressed(suppressed::prepare_record(record, prepare)?)
            }
            op @ (QueueOp::PruneInbound(_)
            | QueueOp::ExpireOutbound(_)
            | QueueOp::PruneOutbound(_)
            | QueueOp::EndSuppressed(_)
            | QueueOp::PruneSuppressed(_)
            | QueueOp::RecordUnsubscribe(_)) => op,
        })
    }

    fn apply(op: &QueueOp, tx: &Tx<'_>) -> Result<(), QueueOpError> {
        match op {
            QueueOp::AcceptInbound(accept) => apply_accept(accept, tx),
            QueueOp::SetInboundOutcome(set) => apply_outcome(set, tx),
            QueueOp::PruneInbound(prune) => apply_prune(*prune, tx),
            QueueOp::SubmitOutbound(submit) => outbound_ops::apply_submit(submit, tx),
            QueueOp::FinishAttempt(finish) => outbound_ops::apply_finish(finish, tx),
            QueueOp::ExpireOutbound(expire) => outbound_ops::apply_expire(expire, tx),
            QueueOp::PruneOutbound(prune) => outbound_ops::apply_prune_outbound(*prune, tx),
            QueueOp::RecordBounce(bounce) => bounce.apply(tx),
            QueueOp::RecordSuppressed(record) => suppressed::apply_record(record, tx),
            QueueOp::EndSuppressed(end) => suppressed::apply_end(end, tx),
            QueueOp::PruneSuppressed(prune) => suppressed::apply_prune(*prune, tx),
            QueueOp::RecordUnsubscribe(unsubscribe) => unsubscribe.apply(tx),
        }
    }

    fn golden_samples() -> Vec<QueueOp> {
        let record = InboundId::of_body(QueueBlobId::from_bytes([0x2d; QUEUE_BLOB_ID_BYTES]));
        let account = |number| AccountId::from_allocated(NonZeroU64::MIN.saturating_add(number));
        let of_inbound = vec![
            QueueOp::AcceptInbound(Box::new(AcceptInbound {
                position: Some(Position(NonZeroU64::MIN)),
                record,
                accepted_at_unix_ms: 1_796_515_200_000,
                envelope: Envelope {
                    peer: IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x19)),
                    hello: "mx.example.net".to_owned(),
                    client: OriginalClient {
                        address: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7))),
                        helo: Some("client.example.net".to_owned()),
                    },
                    received_id: "a2b3c4d5e6f7".to_owned(),
                    received: vec![
                        "from mx.example.net ([IPv6:2001:db8::19])".to_owned(),
                        "by mail.example.com with UTF8SMTP id a2b3c4d5e6f7;".to_owned(),
                        "Sun, 6 Dec 2026 00:00:00 +0000".to_owned(),
                    ],
                    size: 1_234,
                    sender: Some("user03@example.net".to_owned()),
                    smtputf8: true,
                    returned: Some(Returned::Headers),
                    id: Some("report-1".to_owned()),
                    recipients: vec![
                        Recipient {
                            address: "user01+shop@example.org".to_owned(),
                            notify: Some(Notify {
                                success: false,
                                failure: true,
                                delay: true,
                            }),
                            original: Some(OriginalRecipient {
                                kind: "rfc822".to_owned(),
                                address: "team@example.com".to_owned(),
                            }),
                        },
                        Recipient {
                            address: "user02@example.org".to_owned(),
                            notify: None,
                            original: None,
                        },
                    ],
                },
                targets: vec![
                    Target {
                        account: account(0),
                        tag: Some("shop".into()),
                    },
                    Target {
                        account: account(1),
                        tag: None,
                    },
                ],
                findings: Findings(vec![1, 2, 3]),
            })),
            QueueOp::SetInboundOutcome(SetInboundOutcome {
                record,
                account: account(1),
                outcome: Outcome::Dropped(DropReason::AccountClosed),
                closed_at_unix_ms: Some(1_796_515_201_000),
                at_unix_ms: Some(1_796_515_201_000),
            }),
            QueueOp::PruneInbound(PruneInbound {
                closed_at_unix_ms: 1_793_923_200_000,
                position: Position(NonZeroU64::MIN),
            }),
        ];
        [
            of_inbound,
            outbound_ops::golden_samples(),
            bounces::golden_samples(),
            unsubscribes::golden_samples(),
        ]
        .concat()
    }
}

/// Whether `set` is the last outcome its record waits for. One the account
/// has already changes nothing, and any other is refused.
fn is_last_outcome(set: &SetInboundOutcome, prepare: &Prepare<'_>) -> Result<bool, QueueOpError> {
    let (record, account) = (set.record, set.account);
    let position: i64 = prepare
        .query_optional(sql::POSITION, [record.to_string()], |row| row.get(0))?
        .ok_or(QueueOpError::NoSuchRecord { record })?;
    let target = (position, stored(account));
    let known: u8 = prepare
        .query_optional(sql::OUTCOME, target, |row| row.get(0))?
        .ok_or(OutcomeRefused::NotATarget { record, account })?;
    if known != Outcome::PENDING {
        let outcome = Outcome::try_from(known)?;
        if outcome == set.outcome {
            return Ok(false);
        }
        return Err(OutcomeRefused::AlreadySet {
            record,
            account,
            outcome,
        }
        .into());
    }
    let another_waits = prepare.query_optional(sql::ANOTHER_WAITS, target, |_| Ok(()))?;
    Ok(another_waits.is_none())
}

fn apply_accept(accept: &AcceptInbound, tx: &Tx<'_>) -> Result<(), QueueOpError> {
    let position = stored(accept.position.ok_or(QueueOpError::MissingPosition)?);
    let record = accept.record.to_string();
    let envelope = accept.envelope.to_row(&accept.findings)?;
    tx.execute(
        sql::ADD_RECORD,
        (position, &record, accept.accepted_at_unix_ms, envelope),
    )?;
    for target in &accept.targets {
        tx.execute(
            sql::ADD_TARGET,
            (
                position,
                stored(target.account),
                Outcome::PENDING,
                &target.tag,
            ),
        )?;
    }
    Ok(())
}

fn apply_outcome(set: &SetInboundOutcome, tx: &Tx<'_>) -> Result<(), QueueOpError> {
    let record = set.record.to_string();
    let outcome = u8::from(set.outcome);
    tx.execute(sql::SET_OUTCOME, (&record, stored(set.account), outcome))?;
    if let Some(at) = set.closed_at_unix_ms {
        tx.execute(sql::CLOSE_RECORD, (&record, at))?;
    }
    match set.at_unix_ms {
        Some(at) => outbound_ops::end_local_recipients(set.record, set.account, at, tx),
        None => Ok(()),
    }
}

fn apply_prune(prune: PruneInbound, tx: &Tx<'_>) -> Result<(), QueueOpError> {
    let last = (prune.closed_at_unix_ms, stored(prune.position));
    tx.execute(sql::PRUNE_TARGETS, last)?;
    tx.execute(sql::PRUNE_RECORDS, last)?;
    Ok(())
}
