//! The messages that leave: one queued, its body and its Delivery records
//! read, and what is over pruned. What is due is with [`Outbound`](crate::Outbound).

use std::io::{self, Read, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tabellarius_identity::{IdentityFamily, IdentityOp, KnowRecipients};
use tabellarius_mime::WithoutFields;
use tabellarius_store::{Batch, Rounds, Spooled, Store, StoreError};
use tabellarius_types::actor::{Actor, Origin, Principal};
use tabellarius_types::address_key::AddressKey;
use tabellarius_types::clock::milliseconds;
use tabellarius_types::id::DeliveryId;
use tabellarius_types::limits::{OUTBOUND_EVENTS_PER_PRUNE, OUTBOUND_MESSAGES_PER_PRUNE};
use tabellarius_types::sending::SendingIdentityType;

use crate::inbound::{QUEUE, QueueError, commit_or_release, is_open, last_to_prune, write_body};
use crate::message::{InvalidMessage, OutboundId, Recipient, Target, checked_targets};
use crate::ops::{AcceptInbound, QueueFamily, QueueOp, stored};
use crate::outbound_message::{
    DamagedRow, DeliveryEvent, DeliveryRecord, DeliveryStatus, EventDetail, OutboundEnvelope,
    OutboundMessage, OutboundRecipient, Route, Source,
};
use crate::outbound_ops::{PruneOutbound, Sender, SubmitOutbound, SubmittedRecipient};
use crate::sql;
use crate::suppressed::prune_suppressed;

/// Makes `message` durable: its body first, then in one commit the message
/// with a Delivery record for each recipient, and for the local ones the
/// inbound record their copies are made from, [`OutboundId::inbound`]. That
/// commit notes the external recipients of List mail too. Whoever
/// submitted it may be told so once this returns `Ok`.
///
/// `commit`, what an error means and what a dropped future leaves are as for
/// [`accept`](crate::accept). A message with local recipients needs the intent
/// of their flow in that commit.
pub async fn submit<S, R, C, F, T>(
    store: &Store,
    actor: Actor,
    message: OutboundMessage<S>,
    commit: C,
) -> Result<(OutboundId, T), QueueError>
where
    S: Fn() -> R,
    R: Read + Send + 'static,
    C: FnOnce(OutboundId, Batch) -> F,
    F: Future<Output = Result<T, StoreError>>,
{
    let OutboundMessage {
        source,
        kind,
        mut envelope,
        recipients,
        findings,
        tls,
        submitted_at_unix_ms,
        expires_at_unix_ms,
        body: text,
    } = message;
    envelope.recipients = given(&recipients, |_| true);
    envelope.check()?;
    findings.check()?;
    let targets = local_targets(&recipients)?;
    let Source::Identity(identity) = source;
    let known = match kind {
        SendingIdentityType::List => {
            let external = recipients
                .iter()
                .filter(|each| each.route == Route::External);
            let external = external.map(|each| each.recipient.address.as_str());
            // A clock that was set back must not have them forgotten too early.
            KnowRecipients::of(identity, store.wall_time_unix_ms()?, external)
        }
        SendingIdentityType::Transactional => None,
    };
    envelope.recipients = given(&recipients, |route| matches!(route, Route::Local(_)));
    let recipients = submitted(recipients)?;

    let has_eight_bit = Arc::new(AtomicBool::new(false));
    let seen = Arc::clone(&has_eight_bit);
    let body = write_body(store, move || EightBitSeen::new(text(), &seen)).await?;
    let id = OutboundId::of_body(body);
    let submit = SubmitOutbound {
        position: None,
        message: id,
        source,
        sender: envelope.sender.clone().map(Sender),
        received_id: envelope.received_id.clone(),
        size: envelope.size,
        tls,
        submitted_at_unix_ms,
        expires_at_unix_ms,
        envelope: OutboundEnvelope {
            smtputf8: envelope.smtputf8,
            has_eight_bit: has_eight_bit.load(Ordering::Relaxed),
            returned: envelope.returned,
            id: envelope.id.clone(),
            received: envelope.received.clone(),
        },
        recipients,
    };
    let mut batch = Batch::new(actor, Origin::Delivery, submitted_at_unix_ms);
    batch.push::<QueueFamily>(QueueOp::SubmitOutbound(Box::new(submit)));
    if let Some(known) = known {
        batch.push::<IdentityFamily>(IdentityOp::KnowRecipients(Box::new(known)));
    }
    if !targets.is_empty() {
        batch.push::<QueueFamily>(QueueOp::AcceptInbound(Box::new(AcceptInbound {
            position: None,
            record: id.inbound(),
            accepted_at_unix_ms: submitted_at_unix_ms,
            envelope,
            targets,
            findings,
        })));
    }
    let committed = commit_or_release(store, body, sql::MESSAGE_IS_OPEN, commit(id, batch)).await?;
    Ok((id, committed))
}

/// Those of `recipients` whose route `is_wanted`, as the submitter gave them.
fn given(recipients: &[OutboundRecipient], is_wanted: impl Fn(&Route) -> bool) -> Vec<Recipient> {
    let wanted = recipients.iter().filter(|each| is_wanted(&each.route));
    wanted.map(|each| each.recipient.clone()).collect()
}

/// The accounts the local ones of `recipients` lead to, each once.
fn local_targets(recipients: &[OutboundRecipient]) -> Result<Vec<Target>, InvalidMessage> {
    let mut targets = Vec::new();
    for recipient in recipients {
        if let Route::Local(accounts) = &recipient.route {
            if accounts.is_empty() {
                return Err(InvalidMessage::NoTarget);
            }
            targets.extend_from_slice(accounts);
        }
    }
    if targets.is_empty() {
        return Ok(targets);
    }
    // Those of one account stay in their order.
    targets.sort_by_key(|target| target.account);
    targets.dedup_by_key(|target| target.account);
    checked_targets(targets)
}

fn submitted(
    recipients: Vec<OutboundRecipient>,
) -> Result<Vec<SubmittedRecipient>, InvalidMessage> {
    if recipients.is_empty() {
        return Err(InvalidMessage::NoRecipient);
    }
    let each = recipients.into_iter().enumerate();
    each.map(|(place, OutboundRecipient { recipient, route })| {
        let key = AddressKey::of(&recipient.address).ok_or(InvalidMessage::Unroutable { place })?;
        Ok(SubmittedRecipient {
            delivery: None,
            recipient,
            key,
            accounts: match route {
                Route::External => Vec::new(),
                Route::Local(targets) => targets.iter().map(|target| target.account).collect(),
            },
        })
    })
    .collect()
}

/// A text that notes whether it has a byte past ASCII.
struct EightBitSeen<R> {
    text: R,
    is_seen: Arc<AtomicBool>,
}

impl<R> EightBitSeen<R> {
    /// The text from its start, whatever an earlier reading saw.
    fn new(text: R, is_seen: &Arc<AtomicBool>) -> Self {
        is_seen.store(false, Ordering::Relaxed);
        Self {
            text,
            is_seen: Arc::clone(is_seen),
        }
    }
}

impl<R: Read> Read for EightBitSeen<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let read = self.text.read(buffer)?;
        if !buffer.get(..read).unwrap_or_default().is_ascii() {
            self.is_seen.store(true, Ordering::Relaxed);
        }
        Ok(read)
    }
}

/// Writes the body of the open message `message` to `output`, as
/// [`read_body`](crate::read_body) does that of an inbound record. The
/// `Received` header of its envelope belongs above it.
pub async fn read_outbound_body<W: Write + Send + 'static>(
    store: &Store,
    message: OutboundId,
    output: W,
) -> Result<(u64, W), QueueError> {
    expect_open(store, message).await?;
    let read = store.open_queue_blob(message.body(), output).await;
    body_read(store, message, read).await
}

/// The body of the open message `message`, read whole into the spool of the mail
/// that leaves: what fails later fails before its first byte is sent. The fields
/// of its header whose names are in `left_out` are not there.
pub async fn spool_outbound_body(
    store: &Store,
    message: OutboundId,
    left_out: &'static [&'static str],
) -> Result<Spooled, QueueError> {
    expect_open(store, message).await?;
    let mut text = WithoutFields::new(left_out);
    let edit = move |piece: Option<&[u8]>, keep: &mut dyn FnMut(&[u8])| match piece {
        Some(piece) => text.push(piece, keep),
        None => text.end(keep),
    };
    let spooled = store.spool_queue_blob(message.body(), edit).await;
    body_read(store, message, spooled).await
}

/// What reading the body of `message` gave, which goes when the message closes:
/// that may have been meanwhile.
async fn body_read<T>(
    store: &Store,
    message: OutboundId,
    read: Result<T, StoreError>,
) -> Result<T, QueueError> {
    match read {
        Ok(read) => Ok(read),
        Err(source) => match expect_open(store, message).await {
            Err(gone @ (QueueError::MessageClosed { .. } | QueueError::NoSuchMessage { .. })) => {
                Err(gone)
            }
            _ => Err(QueueError::MessageBody {
                message,
                source: Box::new(source),
            }),
        },
    }
}

async fn expect_open(store: &Store, message: OutboundId) -> Result<(), QueueError> {
    match is_open(store, sql::MESSAGE_IS_OPEN, message.body()).await? {
        Some(true) => Ok(()),
        Some(false) => Err(QueueError::MessageClosed { message }),
        None => Err(QueueError::NoSuchMessage { message }),
    }
}

/// The columns of a Delivery record, but for its events.
type RecordRow = (Option<String>, u8, i64, String, i64, u8, i64);

/// The Delivery record `id` with its events, if it is still kept.
pub async fn delivery_record(
    store: &Store,
    id: DeliveryId,
) -> Result<Option<DeliveryRecord>, QueueError> {
    type EventRow = (u8, i64, Option<Vec<u8>>);
    let found = store
        .read(QUEUE, move |connection| {
            let mut statement = connection.prepare(sql::DELIVERY)?;
            let mut rows = statement.query([stored(id)])?;
            let mut found: Option<(RecordRow, Vec<EventRow>)> = None;
            while let Some(row) = rows.next()? {
                let (_, events) = match &mut found {
                    Some(found) => found,
                    None => found.insert((
                        (
                            row.get(0)?,
                            row.get(1)?,
                            row.get(2)?,
                            row.get(3)?,
                            row.get(4)?,
                            row.get(5)?,
                            row.get(6)?,
                        ),
                        Vec::new(),
                    )),
                };
                events.push((row.get(7)?, row.get(8)?, row.get(9)?));
            }
            Ok(found)
        })
        .await?;
    let Some((record, events)) = found else {
        return Ok(None);
    };
    let (message, origin, submitter, recipient, submitted_at_unix_ms, status, status_at) = record;
    let message = message.map(|id| id.parse().map_err(|_| DamagedRow::Id));
    let events = events.into_iter().map(|(kind, at_unix_ms, detail)| {
        let detail = detail.map(|row| EventDetail::from_row(&row)).transpose();
        Ok(DeliveryEvent {
            kind: DeliveryStatus::try_from(kind)?,
            at_unix_ms,
            detail: detail.map_err(DamagedRow::from)?.unwrap_or_default(),
        })
    });
    Ok(Some(DeliveryRecord {
        id,
        message: message.transpose()?,
        source: Source::from_columns(origin, submitter)?,
        recipient,
        submitted_at_unix_ms,
        status: DeliveryStatus::try_from(status)?,
        status_at_unix_ms: status_at,
        events: events.collect::<Result<_, DamagedRow>>()?,
    }))
}

/// Deletes the messages that closed more than `retention` before
/// `now_unix_ms`, with their Delivery records, in commits of
/// [`OUTBOUND_MESSAGES_PER_PRUNE`] messages and [`OUTBOUND_EVENTS_PER_PRUNE`]
/// events at most, or of one message that has more. One that waits for a
/// recipient stays, however old it is. The Delivery records without a message go
/// by their own time.
pub async fn prune_history(
    store: &Store,
    now_unix_ms: i64,
    retention: Duration,
) -> Result<(), StoreError> {
    let cutoff = now_unix_ms.saturating_sub(milliseconds(retention));
    let limits = (OUTBOUND_MESSAGES_PER_PRUNE, OUTBOUND_EVENTS_PER_PRUNE);
    let mut rounds = Rounds::default();
    while let Some(last) = last_to_prune(store, sql::MESSAGES_CLOSED_BEFORE, cutoff, limits).await?
    {
        rounds.begin(last)?;
        let (closed_at_unix_ms, position) = last;
        let mut batch = Batch::new(Actor::new(Principal::System), Origin::System, now_unix_ms);
        batch.push::<QueueFamily>(QueueOp::PruneOutbound(PruneOutbound {
            closed_at_unix_ms,
            position,
        }));
        store.submit(QUEUE, batch).await?;
    }
    prune_suppressed(store, now_unix_ms, retention).await
}
