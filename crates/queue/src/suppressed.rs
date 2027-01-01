//! The recipients a Suppression list keeps an identity from writing to (FR-50):
//! those refused as their message is submitted, and those that wait in the queue.
//! Each has its Delivery record, which says why.

use std::fmt;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tabellarius_identity::{Suppression, SuppressionCause};
use tabellarius_store::{Batch, Prepare, Rounds, Store, StoreError, Tx};
use tabellarius_types::actor::{Actor, Origin, Principal};
use tabellarius_types::address_key::AddressKey;
use tabellarius_types::clock::milliseconds;
use tabellarius_types::id::DeliveryId;
use tabellarius_types::limits::{OUTBOUND_MESSAGES_PER_PRUNE, SUPPRESSED_RECORD_INTERVAL};

use crate::inbound::QUEUE;
use crate::message::OutboundId;
use crate::ops::{QueueFamily, QueueOp, QueueOpError, stored};
use crate::outbound_message::{DeliveryStatus, EventDetail, Source, id_of};
use crate::outbound_ops::{DELIVERIES, add_event, close_if_done};
use crate::sql;

/// The entry of a Suppression list that kept a recipient from being written to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuppressedBy {
    /// Why it was there.
    pub cause: SuppressionCause,
    /// The Delivery record of the failure that put it there, or of the message by
    /// which its recipient unsubscribed.
    pub failure: DeliveryId,
    /// When it was to count no more, UTC Unix milliseconds; none for one that
    /// has no end.
    pub expires_at_unix_ms: Option<i64>,
}

impl From<&Suppression> for SuppressedBy {
    fn from(entry: &Suppression) -> Self {
        Self {
            cause: entry.cause,
            failure: entry.delivery,
            expires_at_unix_ms: entry.expires_at_unix_ms,
        }
    }
}

/// A recipient refused as its message was submitted.
#[derive(Clone, PartialEq, Eq)]
pub struct SuppressedRecipient {
    /// The recipient, as the submitter gave it.
    pub address: String,
    /// The entry that refused it.
    pub by: SuppressedBy,
}

/// Does not show the address.
impl fmt::Debug for SuppressedRecipient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SuppressedRecipient")
            .field("by", &self.by)
            .finish_non_exhaustive()
    }
}

/// Adds the Delivery records of recipients that were refused, with the message
/// the others had or without one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordSuppressed {
    /// The message, which the same batch adds.
    pub(crate) message: Option<OutboundId>,
    pub(crate) source: Source,
    /// When they were refused, UTC Unix milliseconds.
    pub(crate) at_unix_ms: i64,
    /// `prepare` leaves out those recorded so a short while ago, whatever the
    /// message: an application that goes on naming an address fills no disk.
    pub(crate) recipients: Vec<RefusedRecipient>,
}

/// A recipient of a [`RecordSuppressed`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct RefusedRecipient {
    /// Set by `prepare`.
    pub(crate) delivery: Option<DeliveryId>,
    pub(crate) address: String,
    pub(crate) key: AddressKey,
    pub(crate) by: SuppressedBy,
}

impl fmt::Debug for RefusedRecipient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RefusedRecipient")
            .field("delivery", &self.delivery)
            .field("by", &self.by)
            .finish_non_exhaustive()
    }
}

/// Ends recipients that wait, since a Suppression list has them now.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndSuppressed {
    /// When they end, UTC Unix milliseconds.
    pub(crate) at_unix_ms: i64,
    pub(crate) recipients: Vec<(DeliveryId, SuppressedBy)>,
}

/// Deletes the Delivery records without a message up to one of them, in the
/// order they were made.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PruneSuppressed {
    /// When the last one was made, UTC Unix milliseconds.
    pub(crate) at_unix_ms: i64,
    /// The last one.
    pub(crate) delivery: DeliveryId,
}

/// The op that gives each of `recipients`, which `source` may not write to, its
/// Delivery record at `at_unix_ms`, unless it has one that says so of the last
/// [`SUPPRESSED_RECORD_INTERVAL`]. No two of them are the same address.
///
/// With `message` it goes in the batch that adds that message
/// ([`submit`](crate::submit)). [`record_suppressed`] is for those without one.
pub fn suppressed_op(
    message: Option<OutboundId>,
    source: Source,
    at_unix_ms: i64,
    recipients: Vec<SuppressedRecipient>,
) -> QueueOp {
    let recipients = recipients.into_iter().filter_map(|refused| {
        Some(RefusedRecipient {
            delivery: None,
            key: AddressKey::of(&refused.address)?,
            address: refused.address,
            by: refused.by,
        })
    });
    QueueOp::RecordSuppressed(RecordSuppressed {
        message,
        source,
        at_unix_ms,
        recipients: recipients.collect(),
    })
}

/// Gives each of `recipients`, which `source` may not write to, a Delivery record
/// without a message at `at_unix_ms`, as [`suppressed_op`] says. Nothing is
/// written when each has one.
pub async fn record_suppressed(
    store: &Store,
    source: Source,
    at_unix_ms: i64,
    recipients: Vec<SuppressedRecipient>,
) -> Result<(), StoreError> {
    let op = suppressed_op(None, source, at_unix_ms, recipients);
    let QueueOp::RecordSuppressed(record) = &op else {
        return Ok(());
    };
    let keys = record.recipients.iter();
    let keys: Vec<_> = keys.map(|refused| refused.key.clone()).collect();
    let is_any_new = store.read(QUEUE, move |connection| {
        let mut recorded = connection.prepare(sql::RECORDED_SINCE)?;
        for key in &keys {
            if !recorded.exists(recent(source, at_unix_ms, key))? {
                return Ok(true);
            }
        }
        Ok(false)
    });
    if !is_any_new.await? {
        return Ok(());
    }
    let mut batch = Batch::new(Actor::new(Principal::System), Origin::Delivery, at_unix_ms);
    batch.push::<QueueFamily>(op);
    store.submit(QUEUE, batch).await?;
    Ok(())
}

/// What [`sql::RECORDED_SINCE`] looks for: a record that is not older than the
/// interval, nor from further in the future, by a clock that was wrong.
fn recent(source: Source, at: i64, key: &AddressKey) -> (String, i64, i64, u8, i64, u8) {
    let interval = milliseconds(SUPPRESSED_RECORD_INTERVAL);
    let (origin, submitter) = source.to_columns();
    let from = at.saturating_sub(interval).saturating_add(1);
    let to = at.saturating_add(interval);
    let status = u8::from(DeliveryStatus::Suppressed);
    (key.as_str().to_owned(), from, to, origin, submitter, status)
}

/// Deletes the Delivery records without a message made more than `retention`
/// before `now_unix_ms`, in commits of [`OUTBOUND_MESSAGES_PER_PRUNE`] at most.
/// The others go with their message.
pub(crate) async fn prune_suppressed(
    store: &Store,
    now_unix_ms: i64,
    retention: Duration,
) -> Result<(), StoreError> {
    let cutoff = now_unix_ms.saturating_sub(milliseconds(retention));
    let mut rounds = Rounds::default();
    loop {
        let last: Option<(i64, i64)> = store
            .read(QUEUE, move |connection| {
                let mut old = connection.prepare(sql::SUPPRESSED_BEFORE)?;
                let most = OUTBOUND_MESSAGES_PER_PRUNE as i64;
                let status = u8::from(DeliveryStatus::Suppressed);
                let rows =
                    old.query_map((status, cutoff, most), |row| Ok((row.get(0)?, row.get(1)?)))?;
                rows.last().transpose()
            })
            .await?;
        // SQLite allocates ids from 1.
        let Some((at_unix_ms, delivery)) =
            last.and_then(|(at, id)| Some((at, id_of::<DeliveryId>(id).ok()?)))
        else {
            return Ok(());
        };
        rounds.begin((at_unix_ms, delivery))?;
        let mut batch = Batch::new(Actor::new(Principal::System), Origin::System, now_unix_ms);
        batch.push::<QueueFamily>(QueueOp::PruneSuppressed(PruneSuppressed {
            at_unix_ms,
            delivery,
        }));
        store.submit(QUEUE, batch).await?;
    }
}

pub(crate) fn prepare_record(
    record: RecordSuppressed,
    prepare: &mut Prepare<'_>,
) -> Result<RecordSuppressed, QueueOpError> {
    let mut recipients = Vec::with_capacity(record.recipients.len());
    for recipient in record.recipients {
        let recent = recent(record.source, record.at_unix_ms, &recipient.key);
        let recorded = prepare.query_optional(sql::RECORDED_SINCE, recent, |_| Ok(()))?;
        if recorded.is_some() {
            continue;
        }
        recipients.push(RefusedRecipient {
            delivery: Some(prepare.allocate(DELIVERIES)?),
            ..recipient
        });
    }
    Ok(RecordSuppressed {
        recipients,
        ..record
    })
}

fn detail_of(by: SuppressedBy) -> EventDetail {
    EventDetail {
        suppressed_by: Some(by),
        ..EventDetail::default()
    }
}

pub(crate) fn apply_record(record: &RecordSuppressed, tx: &Tx<'_>) -> Result<(), QueueOpError> {
    let at = record.at_unix_ms;
    let (origin, submitter) = record.source.to_columns();
    let message: Option<i64> = match record.message {
        None => None,
        Some(message) => {
            let position =
                tx.query_optional(sql::MESSAGE, [message.to_string()], |row| row.get(0))?;
            Some(position.ok_or(QueueOpError::MissingPosition)?)
        }
    };
    let status = DeliveryStatus::Suppressed;
    for recipient in &record.recipients {
        let delivery = stored(recipient.delivery.ok_or(QueueOpError::MissingPosition)?);
        tx.execute(
            sql::ADD_DELIVERY,
            (
                delivery,
                message,
                origin,
                submitter,
                &recipient.address,
                recipient.key.as_str(),
                at,
                u8::from(status),
            ),
        )?;
        add_event(tx, delivery, status, at, Some(&detail_of(recipient.by)))?;
    }
    Ok(())
}

pub(crate) fn apply_end(end: &EndSuppressed, tx: &Tx<'_>) -> Result<(), QueueOpError> {
    let at = end.at_unix_ms;
    for &(delivery, by) in &end.recipients {
        let delivery = stored(delivery);
        let message: Option<i64> =
            tx.query_optional(sql::WAITS_IN, [delivery], |row| row.get(0))?;
        let Some(message) = message else {
            continue;
        };
        let status = DeliveryStatus::Suppressed;
        add_event(tx, delivery, status, at, Some(&detail_of(by)))?;
        tx.execute(sql::END_RECIPIENT, [delivery])?;
        close_if_done(tx, message, at)?;
    }
    Ok(())
}

pub(crate) fn apply_prune(prune: PruneSuppressed, tx: &Tx<'_>) -> Result<(), QueueOpError> {
    let status = u8::from(DeliveryStatus::Suppressed);
    let last = (status, prune.at_unix_ms, stored(prune.delivery));
    for statement in [sql::PRUNE_SUPPRESSED_EVENTS, sql::PRUNE_SUPPRESSED] {
        tx.execute(statement, last)?;
    }
    Ok(())
}
