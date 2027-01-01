//! The ops of the messages that leave, with their tables: what
//! [`QueueFamily`](crate::QueueFamily) has beside the inbound records.

use std::num::NonZeroU64;

use serde::{Deserialize, Serialize};
use tabellarius_identity::SuppressionCause;
use tabellarius_store::{DatabaseKind, Prepare, Table, Tx};
use tabellarius_types::address_key::AddressKey;
use tabellarius_types::clock::milliseconds;
use tabellarius_types::id::{
    AccountId, AllocatedId, DeliveryId, QUEUE_BLOB_ID_BYTES, QueueBlobId, SendingIdentityId,
};
use tabellarius_types::limits::outbound_retry_pause;

use crate::message::{
    InboundId, Notify, OriginalRecipient, OutboundId, Outcome, Recipient, Returned,
};
use crate::ops::{Position, QueueOp, QueueOpError, stored};
use crate::outbound_message::{
    Answer, AnsweredCommand, AttemptResult, DeliveryStatus, EnhancedCode, EventDetail,
    OutboundEnvelope, OwnCause, Reply, Source, TlsRequirement, parameters_to_row,
};
use crate::sql;
use crate::suppressed::{
    EndSuppressed, PruneSuppressed, RecordSuppressed, RefusedRecipient, SuppressedBy,
};

/// The table of the messages, which their positions are allocated from.
pub(crate) const MESSAGES: &str = "outbound_messages";
/// The table of the external recipients that wait.
pub(crate) const RECIPIENTS: &str = "outbound_recipients";
/// The table of the accounts the local recipients wait for.
pub(crate) const ACCOUNTS: &str = "outbound_accounts";
/// The table of the Delivery records, which their ids are allocated from.
pub(crate) const DELIVERIES: &str = "delivery_records";
/// The table of what happened to each.
pub(crate) const EVENTS: &str = "delivery_events";

const fn table(name: &'static str, schema: &'static str) -> Table {
    Table {
        name,
        database: DatabaseKind::Queue,
        schema,
        keyed_hash: None,
    }
}

/// `body` is `id` while the message is open, and `NULL` after, like
/// `closed_at` and `body` of an inbound record. The first byte of `envelope`
/// says how to read the others.
pub(crate) const MESSAGES_TABLE: Table = table(
    MESSAGES,
    "CREATE TABLE outbound_messages (
         position INTEGER PRIMARY KEY AUTOINCREMENT,
         id TEXT NOT NULL UNIQUE,
         origin INTEGER NOT NULL,
         submitter INTEGER NOT NULL,
         sender TEXT,
         received_id TEXT NOT NULL,
         size INTEGER NOT NULL,
         tls INTEGER NOT NULL,
         submitted_at INTEGER NOT NULL,
         expires_at INTEGER NOT NULL,
         closed_at INTEGER,
         body TEXT,
         envelope BLOB,
         CHECK ((closed_at IS NULL) = (body IS NOT NULL)),
         CHECK ((closed_at IS NULL) = (envelope IS NOT NULL))
     ) STRICT;
     CREATE INDEX outbound_messages_by_end ON outbound_messages (closed_at);
     CREATE INDEX outbound_messages_by_expiry ON outbound_messages (expires_at)
         WHERE closed_at IS NULL;
     CREATE INDEX outbound_messages_by_body ON outbound_messages (body)
         WHERE body IS NOT NULL;",
);

/// A row goes when its recipient ends, so none is of a closed message.
pub(crate) const RECIPIENTS_TABLE: Table = table(
    RECIPIENTS,
    "CREATE TABLE outbound_recipients (
         delivery INTEGER PRIMARY KEY,
         message INTEGER NOT NULL,
         domain TEXT NOT NULL,
         next_attempt_at INTEGER NOT NULL,
         tries INTEGER NOT NULL,
         parameters BLOB NOT NULL
     ) STRICT;
     CREATE INDEX outbound_recipients_by_message ON outbound_recipients (message, domain);
     CREATE INDEX outbound_recipients_by_domain ON outbound_recipients (domain, next_attempt_at);",
);

/// The rows of a recipient go together, when it ends.
pub(crate) const ACCOUNTS_TABLE: Table = table(
    ACCOUNTS,
    "CREATE TABLE outbound_accounts (
         delivery INTEGER NOT NULL,
         account INTEGER NOT NULL,
         PRIMARY KEY (delivery, account)
     ) STRICT, WITHOUT ROWID;",
);

/// `message` is `NULL` for a recipient that was refused with no message. SQLite
/// ends every index with the `id`, which orders the records of one moment.
pub(crate) const DELIVERIES_TABLE: Table = table(
    DELIVERIES,
    "CREATE TABLE delivery_records (
         id INTEGER PRIMARY KEY AUTOINCREMENT,
         message INTEGER,
         origin INTEGER NOT NULL,
         submitter INTEGER NOT NULL,
         recipient TEXT NOT NULL,
         recipient_key TEXT NOT NULL,
         submitted_at INTEGER NOT NULL,
         status INTEGER NOT NULL,
         status_at INTEGER NOT NULL
     ) STRICT;
     CREATE INDEX delivery_records_by_message ON delivery_records (message);
     CREATE INDEX delivery_records_by_status ON delivery_records (status, status_at);
     CREATE INDEX delivery_records_by_recipient ON delivery_records (recipient_key, submitted_at);
     CREATE INDEX delivery_records_by_submitter
         ON delivery_records (origin, submitter, submitted_at);
     CREATE INDEX delivery_records_by_time ON delivery_records (submitted_at);",
);

/// The first byte of `detail` says how to read the others.
pub(crate) const EVENTS_TABLE: Table = table(
    EVENTS,
    "CREATE TABLE delivery_events (
         delivery INTEGER NOT NULL,
         number INTEGER NOT NULL,
         kind INTEGER NOT NULL,
         at INTEGER NOT NULL,
         detail BLOB,
         PRIMARY KEY (delivery, number)
     ) STRICT, WITHOUT ROWID;",
);

/// Adds a message with its recipients and their Delivery records.
/// [`submit`](crate::submit) makes it, for a body that is durable and values
/// within their limits.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmitOutbound {
    /// Set by `prepare`.
    pub(crate) position: Option<Position>,
    pub(crate) message: OutboundId,
    pub(crate) source: Source,
    pub(crate) sender: Option<Sender>,
    pub(crate) received_id: String,
    pub(crate) size: u64,
    pub(crate) tls: TlsRequirement,
    pub(crate) submitted_at_unix_ms: i64,
    pub(crate) expires_at_unix_ms: i64,
    pub(crate) envelope: OutboundEnvelope,
    pub(crate) recipients: Vec<SubmittedRecipient>,
}

/// The sender of an envelope, which its `Debug` does not show.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub(crate) struct Sender(pub(crate) String);

impl std::fmt::Debug for Sender {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("Sender").finish_non_exhaustive()
    }
}

/// A recipient of a [`SubmitOutbound`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SubmittedRecipient {
    /// Set by `prepare`.
    pub(crate) delivery: Option<DeliveryId>,
    pub(crate) recipient: Recipient,
    pub(crate) key: AddressKey,
    /// The accounts it leads to; none for one that leaves.
    pub(crate) accounts: Vec<AccountId>,
}

/// Says what an attempt gave for the recipients of a claim.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FinishAttempt {
    pub(crate) message: OutboundId,
    /// When the attempt ended, UTC Unix milliseconds.
    pub(crate) at_unix_ms: i64,
    /// The time by which what is over has ended: that one, or an earlier one if
    /// the clock may have jumped.
    pub(crate) aged_to_unix_ms: i64,
    /// `prepare` leaves out those of a try that has its result already, and the
    /// deferrals of who unsubscribed meanwhile.
    pub(crate) results: Vec<FinishedTry>,
}

/// What a try gave for one recipient.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct FinishedTry {
    pub(crate) delivery: DeliveryId,
    /// Which try, from 1.
    pub(crate) number: u32,
    pub(crate) result: AttemptResult,
    /// Set by `prepare`, for a recipient that is tried again.
    pub(crate) next_attempt_at_unix_ms: Option<i64>,
}

/// Ends the recipients whose time in the queue is over.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpireOutbound {
    /// When they end, UTC Unix milliseconds.
    pub(crate) at_unix_ms: i64,
    pub(crate) deliveries: Vec<DeliveryId>,
}

/// Deletes the closed messages up to one of them, with their Delivery
/// records, in the order they closed, as [`PruneInbound`](crate::PruneInbound)
/// does the inbound records.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PruneOutbound {
    /// When the last one closed, UTC Unix milliseconds.
    pub(crate) closed_at_unix_ms: i64,
    /// Its position.
    pub(crate) position: Position,
}

pub(crate) fn prepare_submit(
    submit: SubmitOutbound,
    prepare: &mut Prepare<'_>,
) -> Result<SubmitOutbound, QueueOpError> {
    prepare.reference_queue_blob(&submit.message.body())?;
    let position = prepare.allocate(MESSAGES)?;
    let mut recipients = submit.recipients;
    for recipient in &mut recipients {
        recipient.delivery = Some(prepare.allocate(DELIVERIES)?);
    }
    Ok(SubmitOutbound {
        position: Some(position),
        recipients,
        ..submit
    })
}

pub(crate) fn prepare_finish(
    finish: FinishAttempt,
    prepare: &Prepare<'_>,
) -> Result<FinishAttempt, QueueOpError> {
    let (message, at) = (finish.message.to_string(), finish.at_unix_ms);
    let mut results = Vec::with_capacity(finish.results.len());
    for result in finish.results {
        let waits: Option<(u32, i64)> =
            prepare.query_optional(sql::TRIES, (stored(result.delivery), &message), |row| {
                Ok((row.get(0)?, row.get(1)?))
            })?;
        let Some((tries, expires_at)) = waits else {
            if has_come_true(&result, prepare)? {
                results.push(result);
            }
            continue;
        };
        if tries.checked_add(1) != Some(result.number) {
            continue;
        }
        let is_tried_again = matches!(result.result, AttemptResult::Deferred(_))
            && finish.aged_to_unix_ms < expires_at;
        let next = at.saturating_add(milliseconds(outbound_retry_pause(result.number)));
        results.push(FinishedTry {
            next_attempt_at_unix_ms: is_tried_again.then(|| next.min(expires_at)),
            ..result
        });
    }
    Ok(FinishAttempt { results, ..finish })
}

/// Whether `result`, of a recipient that waits no more, is that of a transaction
/// that was under way while an unsubscribe ended it. What a server said for good is
/// so then, and a deferral asks for nothing.
fn has_come_true(result: &FinishedTry, prepare: &Prepare<'_>) -> Result<bool, QueueOpError> {
    if matches!(result.result, AttemptResult::Deferred(_)) {
        return Ok(false);
    }
    let delivery = stored(result.delivery);
    let status: Option<u8> =
        prepare.query_optional(sql::SENT_DELIVERY, [delivery], |row| row.get(3))?;
    Ok(status == Some(u8::from(DeliveryStatus::Suppressed)))
}

pub(crate) fn apply_submit(submit: &SubmitOutbound, tx: &Tx<'_>) -> Result<(), QueueOpError> {
    let position = stored(submit.position.ok_or(QueueOpError::MissingPosition)?);
    let at = submit.submitted_at_unix_ms;
    let (origin, submitter) = submit.source.to_columns();
    tx.execute(
        sql::ADD_MESSAGE,
        (
            position,
            submit.message.to_string(),
            origin,
            submitter,
            submit.sender.as_ref().map(|sender| &sender.0),
            &submit.received_id,
            submit.size.cast_signed(),
            u8::from(submit.tls),
            at,
            submit.expires_at_unix_ms,
            submit.envelope.to_row()?,
        ),
    )?;
    for recipient in &submit.recipients {
        let delivery = recipient.delivery.ok_or(QueueOpError::MissingPosition)?;
        let delivery = stored(delivery);
        tx.execute(
            sql::ADD_DELIVERY,
            (
                delivery,
                position,
                origin,
                submitter,
                &recipient.recipient.address,
                recipient.key.as_str(),
                at,
                u8::from(DeliveryStatus::Submitted),
            ),
        )?;
        for kind in [DeliveryStatus::Submitted, DeliveryStatus::Queued] {
            add_event(tx, delivery, kind, at, None)?;
        }
        if recipient.accounts.is_empty() {
            let parameters = parameters_to_row(&recipient.recipient)?;
            let waiting = (delivery, position, recipient.key.domain(), at, parameters);
            tx.execute(sql::ADD_WAITING_RECIPIENT, waiting)?;
        }
        for &account in &recipient.accounts {
            tx.execute(sql::ADD_WAITING_ACCOUNT, (delivery, stored(account)))?;
        }
    }
    Ok(())
}

/// Adds an event, which is the status from then on.
pub(crate) fn add_event(
    tx: &Tx<'_>,
    delivery: i64,
    kind: DeliveryStatus,
    at: i64,
    detail: Option<&EventDetail>,
) -> Result<(), QueueOpError> {
    record_event(tx, delivery, kind, at, detail)?;
    tx.execute(sql::SET_STATUS, (delivery, u8::from(kind), at))?;
    Ok(())
}

/// Adds an event and leaves the status as it is.
pub(crate) fn record_event(
    tx: &Tx<'_>,
    delivery: i64,
    kind: DeliveryStatus,
    at: i64,
    detail: Option<&EventDetail>,
) -> Result<(), QueueOpError> {
    let detail = detail.map(EventDetail::to_row).transpose()?;
    tx.execute(sql::ADD_EVENT, (delivery, u8::from(kind), at, detail))?;
    Ok(())
}

pub(crate) fn apply_finish(finish: &FinishAttempt, tx: &Tx<'_>) -> Result<(), QueueOpError> {
    let at = finish.at_unix_ms;
    for tried in &finish.results {
        let delivery = stored(tried.delivery);
        let next = tried.next_attempt_at_unix_ms;
        let kind = match (&tried.result, next) {
            (AttemptResult::Delivered(_), _) => DeliveryStatus::Delivered,
            (AttemptResult::Refused(_), _) => DeliveryStatus::BouncedSync,
            (AttemptResult::Deferred(_), Some(_)) => DeliveryStatus::Deferred,
            (AttemptResult::Deferred(_), None) => DeliveryStatus::Expired,
        };
        let detail = EventDetail {
            number: Some(tried.number),
            answer: Some(tried.result.answer().clone()),
            next_attempt_at_unix_ms: next,
            ..EventDetail::default()
        };
        add_event(tx, delivery, kind, at, Some(&detail))?;
        match next {
            Some(next) => tx.execute(sql::DEFER, (delivery, next, tried.number))?,
            None => tx.execute(sql::END_RECIPIENT, [delivery])?,
        };
    }
    let message = finish.message.to_string();
    let position: Option<i64> = tx.query_optional(sql::MESSAGE, [message], |row| row.get(0))?;
    position.map_or(Ok(()), |position| close_if_done(tx, position, at))
}

pub(crate) fn apply_expire(expire: &ExpireOutbound, tx: &Tx<'_>) -> Result<(), QueueOpError> {
    let at = expire.at_unix_ms;
    for &delivery in &expire.deliveries {
        let delivery = stored(delivery);
        let message: Option<i64> =
            tx.query_optional(sql::WAITS_IN, [delivery], |row| row.get(0))?;
        let Some(message) = message else {
            continue;
        };
        let but = u8::from(DeliveryStatus::Unsubscribed);
        let last: Option<Vec<u8>> = tx
            .query_optional(sql::LAST_DETAIL, (delivery, but), |row| row.get(0))?
            .flatten();
        // One that cannot be read must not keep the recipient waiting for ever.
        let last = last.and_then(|row| EventDetail::from_row(&row).ok());
        let detail = last.map(|last| EventDetail {
            next_attempt_at_unix_ms: None,
            ..last
        });
        add_event(tx, delivery, DeliveryStatus::Expired, at, detail.as_ref())?;
        tx.execute(sql::END_RECIPIENT, [delivery])?;
        close_if_done(tx, message, at)?;
    }
    Ok(())
}

/// Ends the local recipients that waited for the copy of `account` alone,
/// once its outcome is set in the inbound record `record`.
pub(crate) fn end_local_recipients(
    record: InboundId,
    account: AccountId,
    at: i64,
    tx: &Tx<'_>,
) -> Result<(), QueueOpError> {
    let record = record.to_string();
    let message: Option<i64> = tx.query_optional(sql::MESSAGE, [&record], |row| row.get(0))?;
    // Most inbound records are of mail that came from elsewhere.
    let Some(message) = message else {
        return Ok(());
    };
    let account = stored(account);
    let deliveries: Vec<i64> =
        tx.query_rows(sql::WAITING_FOR, (message, account), |row| row.get(0))?;
    let delivered = u8::from(Outcome::Delivered);
    for delivery in deliveries {
        let (is_done, is_delivered) = tx
            .query_optional(sql::LOCAL_OUTCOME, (delivery, &record, delivered), |row| {
                Ok((row.get(0)?, row.get(1)?))
            })?
            .unwrap_or((false, false));
        if is_done {
            let kind = match is_delivered {
                true => DeliveryStatus::Delivered,
                false => DeliveryStatus::Dropped,
            };
            add_event(tx, delivery, kind, at, None)?;
            tx.execute(sql::END_ACCOUNTS, [delivery])?;
        }
    }
    close_if_done(tx, message, at)
}

/// Closes the message at `position` unless a recipient of it waits.
pub(crate) fn close_if_done(tx: &Tx<'_>, position: i64, at: i64) -> Result<(), QueueOpError> {
    tx.execute(sql::CLOSE_MESSAGE, (position, at))?;
    Ok(())
}

pub(crate) fn apply_prune_outbound(prune: PruneOutbound, tx: &Tx<'_>) -> Result<(), QueueOpError> {
    let last = (prune.closed_at_unix_ms, stored(prune.position));
    for statement in [
        sql::PRUNE_EVENTS,
        sql::PRUNE_DELIVERIES,
        sql::PRUNE_MESSAGES,
    ] {
        tx.execute(statement, last)?;
    }
    Ok(())
}

pub(crate) fn golden_samples() -> Vec<QueueOp> {
    const AT: i64 = 1_796_515_200_000;
    let message = OutboundId::of_body(QueueBlobId::from_bytes([0x2d; QUEUE_BLOB_ID_BYTES]));
    let delivery = |number| DeliveryId::from_allocated(NonZeroU64::MIN.saturating_add(number));
    let position = Position::from_allocated(NonZeroU64::MIN);
    let recipient = |number, address: &str, accounts: &[u64]| {
        AddressKey::of(address).map(|key| SubmittedRecipient {
            delivery: Some(delivery(number)),
            recipient: Recipient {
                address: address.to_owned(),
                notify: Some(Notify {
                    success: false,
                    failure: true,
                    delay: false,
                }),
                original: Some(OriginalRecipient {
                    kind: "rfc822".to_owned(),
                    address: address.to_owned(),
                }),
            },
            key,
            accounts: accounts
                .iter()
                .map(|&number| AccountId::from_allocated(NonZeroU64::MIN.saturating_add(number)))
                .collect(),
        })
    };
    let recipients = [
        recipient(0, "User03@example.net", &[]),
        recipient(1, "team@example.org", &[0, 1]),
    ];
    let reply = Reply {
        host: "mx.example.net".into(),
        command: AnsweredCommand::RcptTo,
        code: 451,
        enhanced: Some(EnhancedCode {
            class: 4,
            subject: 7,
            detail: 1,
        }),
        text: "come back later".to_owned(),
        remote_id: None,
    };
    let refused = "User04@example.net";
    let by = SuppressedBy {
        cause: SuppressionCause::InvalidAddress,
        failure: delivery(0),
        expires_at_unix_ms: Some(AT + 15_552_000_000),
    };
    let tried = |number, result, next_attempt_at_unix_ms| FinishedTry {
        delivery: delivery(number),
        number: 1,
        result,
        next_attempt_at_unix_ms,
    };
    vec![
        QueueOp::SubmitOutbound(Box::new(SubmitOutbound {
            position: Some(position),
            message,
            source: Source::Identity(SendingIdentityId::from_allocated(NonZeroU64::MIN)),
            sender: Some(Sender("shop@example.org".to_owned())),
            received_id: "a2b3c4d5e6f7".to_owned(),
            size: 1_234,
            tls: TlsRequirement::Opportunistic,
            submitted_at_unix_ms: AT,
            expires_at_unix_ms: AT + 432_000_000,
            envelope: OutboundEnvelope {
                smtputf8: false,
                has_eight_bit: true,
                returned: Some(Returned::Headers),
                id: Some("order-1".to_owned()),
                received: vec!["by mail.example.com with ESMTPSA id a2b3c4d5e6f7;".to_owned()],
            },
            recipients: recipients.into_iter().flatten().collect(),
        })),
        QueueOp::FinishAttempt(FinishAttempt {
            message,
            at_unix_ms: AT + 1_000,
            aged_to_unix_ms: AT,
            results: vec![
                tried(
                    0,
                    AttemptResult::Deferred(reply.clone().into()),
                    Some(AT + 301_000),
                ),
                tried(
                    2,
                    AttemptResult::Delivered(Answer::from(Reply {
                        remote_id: Some("4f1a2b".to_owned()),
                        ..reply
                    })),
                    None,
                ),
                tried(3, AttemptResult::Refused(Answer::Own(OwnCause::NoMx)), None),
            ],
        }),
        QueueOp::ExpireOutbound(ExpireOutbound {
            at_unix_ms: AT + 432_000_000,
            deliveries: vec![delivery(0), delivery(1)],
        }),
        QueueOp::PruneOutbound(PruneOutbound {
            closed_at_unix_ms: AT,
            position,
        }),
        QueueOp::RecordSuppressed(RecordSuppressed {
            message: Some(message),
            source: Source::Identity(SendingIdentityId::from_allocated(NonZeroU64::MIN)),
            at_unix_ms: AT,
            recipients: AddressKey::of(refused)
                .map(|key| RefusedRecipient {
                    delivery: Some(delivery(4)),
                    address: refused.to_owned(),
                    key,
                    by,
                })
                .into_iter()
                .collect(),
        }),
        QueueOp::EndSuppressed(EndSuppressed {
            at_unix_ms: AT + 301_000,
            recipients: vec![(
                delivery(0),
                SuppressedBy {
                    expires_at_unix_ms: None,
                    ..by
                },
            )],
        }),
        QueueOp::PruneSuppressed(PruneSuppressed {
            at_unix_ms: AT,
            delivery: delivery(4),
        }),
    ]
}
