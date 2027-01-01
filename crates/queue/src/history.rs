//! The Delivery history as people read it: the records a search finds, a page at
//! a time, and one record with its events and attempts as one sequence.

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use tabellarius_store::Store;
use tabellarius_types::address_key::AddressKey;
use tabellarius_types::id::DeliveryId;
use tabellarius_types::limits::{
    DELIVERIES_PER_PAGE, DELIVERIES_READ_PER_PAGE, DELIVERY_STEPS_PAGE_MAX_BYTES,
    DELIVERY_STEPS_PER_PAGE,
};

use crate::attempts::{Attempt, AttemptDetail};
use crate::inbound::{QUEUE, QueueError};
use crate::ops::stored;
use crate::outbound_message::{
    Answer, DamagedRow, DeliveryEvent, DeliveryStatus, EventDetail, OwnCause, Source, id_of,
};
use crate::sql;

/// Which Delivery records are looked for: those every field that is set agrees to.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct HistoryQuery {
    /// Who had them sent.
    pub source: Option<Source>,
    /// To whom.
    pub recipient: Option<AddressKey>,
    /// Submitted from this moment on, UTC Unix milliseconds.
    pub since_unix_ms: Option<i64>,
    /// Submitted before this moment, UTC Unix milliseconds.
    pub until_unix_ms: Option<i64>,
    /// Where they stand now.
    pub status: Option<DeliveryStatus>,
}

impl HistoryQuery {
    /// The statement that finds the records by the filter that leaves the fewest.
    pub(crate) const fn statement(&self) -> &'static str {
        match (&self.recipient, self.source) {
            (Some(_), _) => sql::HISTORY_OF_RECIPIENT,
            (None, Some(_)) => sql::HISTORY_OF_SUBMITTER,
            (None, None) => sql::HISTORY,
        }
    }
}

/// Shows no address.
impl fmt::Debug for HistoryQuery {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HistoryQuery")
            .field("source", &self.source)
            .field("has_recipient", &self.recipient.is_some())
            .field("since_unix_ms", &self.since_unix_ms)
            .field("until_unix_ms", &self.until_unix_ms)
            .field("status", &self.status)
            .finish()
    }
}

/// The place of a record in the history, from which the next page goes on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct HistoryPosition {
    /// When it was submitted, UTC Unix milliseconds.
    pub at_unix_ms: i64,
    /// The number of its id.
    pub id: i64,
}

/// A text is not the one of a place.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("it is not a place to go on from")]
pub struct InvalidPlace;

/// The numbers of `text`, with dots between them.
fn numbers<N: FromStr, const COUNT: usize>(text: &str) -> Result<[N; COUNT], InvalidPlace> {
    let numbers = text.split('.').map(|number| number.parse().ok());
    let numbers: Option<Vec<N>> = numbers.collect();
    let numbers = numbers.and_then(|numbers| numbers.try_into().ok());
    numbers.ok_or(InvalidPlace)
}

/// `<at>.<id>`, which needs no escape anywhere.
impl fmt::Display for HistoryPosition {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}.{}", self.at_unix_ms, self.id)
    }
}

impl FromStr for HistoryPosition {
    type Err = InvalidPlace;

    fn from_str(text: &str) -> Result<Self, InvalidPlace> {
        let [at_unix_ms, id] = numbers(text)?;
        Ok(Self { at_unix_ms, id })
    }
}

/// A Delivery record as a list shows it.
#[derive(Clone, PartialEq, Eq)]
pub struct DeliverySummary {
    /// Its id.
    pub id: DeliveryId,
    /// Who had the message sent.
    pub source: Source,
    /// The recipient, as the submitter wrote it.
    pub recipient: String,
    /// When it was submitted, UTC Unix milliseconds.
    pub submitted_at_unix_ms: i64,
    /// Where it stands.
    pub status: DeliveryStatus,
    /// Since when, UTC Unix milliseconds.
    pub status_at_unix_ms: i64,
}

/// Shows no address.
impl fmt::Debug for DeliverySummary {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DeliverySummary")
            .field("id", &self.id)
            .field("source", &self.source)
            .field("submitted_at_unix_ms", &self.submitted_at_unix_ms)
            .field("status", &self.status)
            .finish_non_exhaustive()
    }
}

/// Some records of the history.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HistoryPage {
    /// The records, the latest submission first, then the highest id:
    /// [`DELIVERIES_PER_PAGE`] at most, and perhaps none though others follow.
    pub deliveries: Vec<DeliverySummary>,
    /// Where the next page goes on; none at the end.
    pub next: Option<HistoryPosition>,
}

/// The columns of a [`DeliverySummary`].
type SummaryRow = (i64, u8, i64, String, i64, u8, i64);

fn summary_of(row: SummaryRow) -> Result<DeliverySummary, DamagedRow> {
    let (id, origin, submitter, recipient, submitted_at_unix_ms, status, status_at_unix_ms) = row;
    Ok(DeliverySummary {
        id: id_of(id)?,
        source: Source::from_columns(origin, submitter)?,
        recipient,
        submitted_at_unix_ms,
        status: DeliveryStatus::try_from(status)?,
        status_at_unix_ms,
    })
}

/// The Delivery records `query` finds, the latest first, from the first one or
/// after the place `after`.
///
/// The recipient leads, else who had them sent, else the time, each by its index;
/// what else is asked is looked at in the records found so, of which a page reads
/// [`DELIVERIES_READ_PER_PAGE`] at most.
pub async fn search_history(
    store: &Store,
    query: HistoryQuery,
    after: Option<HistoryPosition>,
) -> Result<HistoryPage, QueueError> {
    let since = query.since_unix_ms.unwrap_or(i64::MIN);
    // Before the first record of the moment that is no more asked for.
    let until = query.until_unix_ms.map(|at_unix_ms| HistoryPosition {
        at_unix_ms,
        id: i64::MIN,
    });
    let end = HistoryPosition {
        at_unix_ms: i64::MAX,
        id: i64::MAX,
    };
    let before = until.into_iter().chain(after).min().unwrap_or(end);
    let of = query.source.map(Source::to_columns);
    let status = query.status.map(u8::from);
    let (rows, next) = store
        .read(QUEUE, move |connection| {
            let times = (since, before.at_unix_ms, before.id);
            let mut select = connection.prepare(query.statement())?;
            let (since, at, id) = times;
            let mut rows = match (&query.recipient, of) {
                (Some(key), _) => select.query((since, at, id, key.as_str()))?,
                (None, Some((origin, submitter))) => {
                    select.query((since, at, id, origin, submitter))?
                }
                (None, None) => select.query(times)?,
            };
            let mut found: Vec<SummaryRow> = Vec::new();
            let mut last = None;
            let mut read = 0;
            while let Some(row) = rows.next()? {
                if read == DELIVERIES_READ_PER_PAGE || found.len() == DELIVERIES_PER_PAGE {
                    return Ok((found, last));
                }
                read += 1;
                let (id, at_unix_ms) = (row.get(0)?, row.get(4)?);
                last = Some(HistoryPosition { at_unix_ms, id });
                let (origin, submitter, now) = (row.get(1)?, row.get(2)?, row.get(5)?);
                let is_wanted = of.is_none_or(|of| of == (origin, submitter))
                    && status.is_none_or(|status| status == now);
                if is_wanted {
                    let (recipient, since) = (row.get(3)?, row.get(6)?);
                    found.push((id, origin, submitter, recipient, at_unix_ms, now, since));
                }
            }
            Ok((found, None))
        })
        .await?;
    let deliveries = rows.into_iter().map(summary_of);
    Ok(HistoryPage {
        deliveries: deliveries.collect::<Result<_, _>>()?,
        next,
    })
}

/// The place of a step in a record, from which the next page goes on: the number
/// of the event, and for an attempt, which comes before the event of its result,
/// its try and its number there.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct StepPosition {
    event: u32,
    tried: u32,
    number: u32,
}

/// `<event>.<try>.<number>`, which needs no escape anywhere.
impl fmt::Display for StepPosition {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}.{}.{}", self.event, self.tried, self.number)
    }
}

impl FromStr for StepPosition {
    type Err = InvalidPlace;

    fn from_str(text: &str) -> Result<Self, InvalidPlace> {
        let [event, tried, number] = numbers(text)?;
        Ok(Self {
            event,
            tried,
            number,
        })
    }
}

/// What happened to a message on its way to one recipient.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeliveryStep {
    /// An event.
    Event {
        /// The event.
        event: DeliveryEvent,
        /// Whether it is the result of a try that went to a server, and no row of
        /// that try is there: they are written after the result, and a server that
        /// stops in between loses them.
        misses_attempts: bool,
    },
    /// A server or an address of a try.
    Attempt(Box<Attempt>),
}

/// A Delivery record with some of its steps.
#[derive(Clone, PartialEq, Eq)]
pub struct DeliveryHistory {
    /// The record itself.
    pub summary: DeliverySummary,
    /// The message, if one was queued.
    pub message: Option<SentMessage>,
    /// What happened, in order: [`DELIVERY_STEPS_PER_PAGE`] at most.
    pub steps: Vec<DeliveryStep>,
    /// Where the next page goes on; none at the end.
    pub next: Option<StepPosition>,
}

/// Shows no address.
impl fmt::Debug for DeliveryHistory {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DeliveryHistory")
            .field("summary", &self.summary)
            .field("steps", &self.steps)
            .field("next", &self.next)
            .finish_non_exhaustive()
    }
}

/// What a record says of its message.
#[derive(Clone, PartialEq, Eq)]
pub struct SentMessage {
    /// The sender, none for the null reverse path.
    pub sender: Option<String>,
    /// The id the submitter got with the reply that took the message.
    pub received_id: String,
    /// Its size in bytes.
    pub size: u64,
}

/// Shows no address.
impl fmt::Debug for SentMessage {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SentMessage")
            .field("received_id", &self.received_id)
            .field("size", &self.size)
            .finish_non_exhaustive()
    }
}

impl OwnCause {
    /// Whether it can be what comes of a server, which then has a row among the
    /// attempts.
    const fn is_of_a_server(self) -> bool {
        match self {
            Self::MessageTooLarge
            | Self::ExtensionMissing
            | Self::ConnectionLost
            | Self::TlsFailed
            | Self::Utf8Missing
            | Self::MtaStsUnmet
            | Self::MtaStsUnknown
            | Self::DaneUnmet
            | Self::DaneUnknown => true,
            // Of a server that did not answer, or of none that could be asked: there
            // may be nothing to miss.
            Self::NotReached
            | Self::NoMx
            | Self::OnlyOurselves
            | Self::DomainAbsent
            | Self::NoAddress
            | Self::NoDnsAnswer
            | Self::Internal
            | Self::LineEnds
            | Self::DkimKeysUnusable
            | Self::NoTurn => false,
        }
    }
}

/// Whether `event` is the result of a try that went to a server.
fn is_of_a_server(event: &DeliveryEvent) -> bool {
    let is_result = matches!(
        event.kind,
        DeliveryStatus::Deferred
            | DeliveryStatus::Delivered
            | DeliveryStatus::BouncedSync
            | DeliveryStatus::Expired
    );
    is_result
        && event.detail.number.is_some()
        && match &event.detail.answer {
            Some(Answer::Reply(_)) => true,
            Some(Answer::Own(cause)) => cause.is_of_a_server(),
            None => false,
        }
}

/// A step before its attempt is read.
enum Place {
    Event(DeliveryEvent, bool, usize),
    Attempt(u32, u32),
}

/// An event with what its row takes.
type ReadEvent = (u32, DeliveryEvent, usize);

/// The steps of a record in order. The attempts of a try are before the first
/// event that names it, whatever the clock did meanwhile; those no event names are
/// last.
fn in_order(events: Vec<ReadEvent>, attempts: &[(u32, u32)]) -> Vec<(StepPosition, Place)> {
    let mut first_of = BTreeMap::new();
    for (number, event, _) in &events {
        if let Some(tried) = event.detail.number {
            first_of.entry(tried).or_insert(*number);
        }
    }
    let attempted = attempts.iter().map(|&(tried, number)| {
        let event = first_of.get(&tried).copied().unwrap_or(u32::MAX);
        let position = StepPosition {
            event,
            tried,
            number,
        };
        (position, Place::Attempt(tried, number))
    });
    let happened = events.into_iter().map(|(number, event, size)| {
        let has_attempts = attempts
            .iter()
            .any(|&(tried, _)| Some(tried) == event.detail.number);
        // The expiry of a message that waited repeats the try of the event before.
        let is_first = event
            .detail
            .number
            .is_some_and(|tried| first_of.get(&tried) == Some(&number));
        let misses_attempts = is_first && is_of_a_server(&event) && !has_attempts;
        let position = StepPosition {
            event: number,
            tried: u32::MAX,
            number: u32::MAX,
        };
        (position, Place::Event(event, misses_attempts, size))
    });
    let mut steps: Vec<_> = attempted.chain(happened).collect();
    steps.sort_by_key(|(position, _)| *position);
    steps
}

/// What is read of a record in one transaction.
struct ReadRecord {
    summary: SummaryRow,
    message: Option<(Option<String>, String, i64)>,
    steps: Vec<DeliveryStep>,
    next: Option<StepPosition>,
}

/// The Delivery record `id` from its first step, or after the place `after`, if it
/// is still kept.
///
/// The steps of a page are read only as far as [`DELIVERY_STEPS_PAGE_MAX_BYTES`]
/// go, so the record of a message that was tried for a week takes no more memory
/// than another.
pub async fn read_delivery(
    store: &Store,
    id: DeliveryId,
    after: Option<StepPosition>,
) -> Result<Option<DeliveryHistory>, QueueError> {
    let found = store
        .read(QUEUE, move |connection| {
            let mut select = connection.prepare(sql::DELIVERY_HEAD)?;
            let mut rows = select.query([stored(id)])?;
            let Some(row) = rows.next()? else {
                return Ok(Ok(None));
            };
            let summary = (
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
                row.get(5)?,
                row.get(6)?,
            );
            let received_id: Option<String> = row.get(8)?;
            let message = match received_id {
                Some(received_id) => Some((row.get(7)?, received_id, row.get(9)?)),
                None => None,
            };

            let mut events = Vec::new();
            let mut select = connection.prepare(sql::EVENTS_OF)?;
            let mut rows = select.query([stored(id)])?;
            while let Some(row) = rows.next()? {
                let detail: Option<Vec<u8>> = row.get(3)?;
                let size = detail.as_ref().map_or(0, Vec::len);
                match event_of(row.get(1)?, row.get(2)?, detail.as_deref()) {
                    Ok(event) => events.push((row.get(0)?, event, size)),
                    Err(damaged) => return Ok(Err(damaged)),
                }
            }
            let attempts: Vec<(u32, u32)> = connection
                .prepare(sql::ATTEMPT_NUMBERS_OF)?
                .query_map([stored(id)], |row| Ok((row.get(0)?, row.get(1)?)))?
                .collect::<Result<_, _>>()?;

            let mut attempt = connection.prepare(sql::ATTEMPT)?;
            let (mut steps, mut next, mut room) = (Vec::new(), None, DELIVERY_STEPS_PAGE_MAX_BYTES);
            let mut last = None;
            let places = in_order(events, &attempts).into_iter();
            for (position, place) in places.filter(|(position, _)| Some(*position) > after) {
                let (step, size) = match place {
                    Place::Event(event, misses_attempts, size) => {
                        let step = DeliveryStep::Event {
                            event,
                            misses_attempts,
                        };
                        (step, size)
                    }
                    Place::Attempt(tried, number) => {
                        let (at_unix_ms, detail): (i64, Vec<u8>) = attempt
                            .query_row((stored(id), tried, number), |row| {
                                Ok((row.get(0)?, row.get(1)?))
                            })?;
                        let step = match AttemptDetail::from_row(&detail) {
                            Ok(detail) => DeliveryStep::Attempt(Box::new(Attempt {
                                delivery: id,
                                tried,
                                at_unix_ms,
                                detail,
                            })),
                            Err(damaged) => return Ok(Err(DamagedRow::from(damaged))),
                        };
                        (step, detail.len())
                    }
                };
                if steps.len() == DELIVERY_STEPS_PER_PAGE || (size > room && !steps.is_empty()) {
                    next = last;
                    break;
                }
                room = room.saturating_sub(size);
                last = Some(position);
                steps.push(step);
            }
            Ok(Ok(Some(ReadRecord {
                summary,
                message,
                steps,
                next,
            })))
        })
        .await??;
    let Some(read) = found else {
        return Ok(None);
    };
    Ok(Some(DeliveryHistory {
        summary: summary_of(read.summary)?,
        message: read.message.map(|(sender, received_id, size)| SentMessage {
            sender,
            received_id,
            size: size.cast_unsigned(),
        }),
        steps: read.steps,
        next: read.next,
    }))
}

fn event_of(kind: u8, at_unix_ms: i64, detail: Option<&[u8]>) -> Result<DeliveryEvent, DamagedRow> {
    Ok(DeliveryEvent {
        kind: DeliveryStatus::try_from(kind)?,
        at_unix_ms,
        detail: detail
            .map(EventDetail::from_row)
            .transpose()?
            .unwrap_or_default(),
    })
}
