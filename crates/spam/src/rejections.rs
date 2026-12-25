//! The rejection log (FR-27, NFR-23): what the filter refused, so that an
//! Administrator can explain a refusal the sender complains of.
//!
//! It takes a row for each refusal, and a flood must neither fill the disk nor
//! hide what another sender suffers. So the network of a client has
//! [`REJECTIONS_PER_NETWORK_PER_HOUR`] rows an hour with their details, and all
//! of them together [`REJECTIONS_PER_HOUR`]. Past either, a row for each
//! reason counts the others. The rows of the table itself are what is counted:
//! nothing is kept in memory, and a server that starts again and again has the
//! budget of one that does not.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use tabellarius_store::{
    CodecError, DatabaseName, JournalRows, JournalTx, Store, StoreError, decode_payload,
};
use tabellarius_types::host::DomainName;
use tabellarius_types::limits::{
    INBOUND_ADDRESS_MAX_BYTES, REJECTION_DETAILS_MAX_BYTES, REJECTION_LOG_RETENTION,
    REJECTIONS_PER_HOUR, REJECTIONS_PER_NETWORK_PER_HOUR, REJECTIONS_PER_PAGE,
    REJECTIONS_PER_PRUNE, REJECTIONS_READ_PER_PAGE,
};

use crate::family::{REJECTIONS, RejectionLogError, SpamFamily};
use crate::findings::{ServerFindings, Signal};
use crate::record::{RecordError, fit, in_format};
use crate::refusal::RefusalReason;
use crate::score::Score;

const HOUR_MS: i64 = 60 * 60 * 1000;

/// The start of the hour `at` is in.
const fn start_of_hour(at_unix_ms: i64) -> i64 {
    at_unix_ms.div_euclid(HOUR_MS).saturating_mul(HOUR_MS)
}

/// The part of the details the recipients take at most.
const RECIPIENTS_MAX_BYTES: usize = REJECTION_DETAILS_MAX_BYTES / 2;

// The sender always fits beside them.
const _: () = assert!(
    RECIPIENTS_MAX_BYTES + INBOUND_ADDRESS_MAX_BYTES + 256 <= REJECTION_DETAILS_MAX_BYTES,
    "the addresses of a refusal leave no room to say why"
);

/// The details of one refusal.
///
/// `Debug` shows no address.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RejectionDetails {
    /// The pseudonym of the client that was judged, on the day the refusal is
    /// dated; none when nobody knows it.
    pub client: Option<String>,
    /// The sender, as the peer wrote it; none for the null reverse path.
    pub sender: Option<String>,
    /// The first recipients, as the peer wrote them.
    pub recipients: Vec<String>,
    /// The recipients there was no room for.
    pub recipients_left_out: u32,
    /// The score of the server layers.
    pub score: Score,
    /// What they found, those that tell the most first.
    pub signals: Vec<Signal>,
    /// The signals there was no room for.
    pub signals_left_out: u32,
}

impl fmt::Debug for RejectionDetails {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RejectionDetails")
            .field("client", &self.client)
            .field("recipients", &self.recipients.len())
            .field("score", &self.score)
            .field("signals", &self.signals)
            .finish_non_exhaustive()
    }
}

/// The format of the details, which is the struct as it stands: another one
/// has another number, and this one is then read as it was.
const DETAILS_V1: u8 = 1;

/// A refusal to log.
pub struct Rejection<'a> {
    /// When, UTC Unix milliseconds.
    pub at_unix_ms: i64,
    /// Why.
    pub reason: RefusalReason,
    /// The pseudonym of the client that was judged; none when nobody knows it.
    pub client: Option<String>,
    /// A pseudonym of its [network](tabellarius_types::peer::source_network),
    /// the same for all the refusals dated that day: two of one hour are of one
    /// day.
    pub network: Option<String>,
    /// The sender, as the peer wrote it.
    pub sender: Option<&'a str>,
    /// The recipients, as the peer wrote them.
    pub recipients: Vec<&'a str>,
    /// What the server layers found.
    pub findings: &'a ServerFindings,
}

impl Rejection<'_> {
    /// Its details, in the room they may take.
    fn details(&self) -> Result<Vec<u8>, CodecError> {
        let mut recipients = Vec::new();
        let mut size = 0;
        for recipient in &self.recipients {
            // With its length.
            size += recipient.len() + 2;
            if size > RECIPIENTS_MAX_BYTES {
                break;
            }
            recipients.push((*recipient).to_owned());
        }
        let left_out = self.recipients.len() - recipients.len();
        let mut details = RejectionDetails {
            client: self.client.clone(),
            sender: self.sender.map(str::to_owned),
            recipients,
            recipients_left_out: u32::try_from(left_out).unwrap_or(u32::MAX),
            score: self.findings.score(),
            signals: Vec::new(),
            signals_left_out: u32::MAX,
        };
        let taken = in_format(DETAILS_V1, &details)?.len();
        details.signals = self.findings.signals().to_vec();
        let left_out = fit(
            &mut details.signals,
            REJECTION_DETAILS_MAX_BYTES.saturating_sub(taken),
        )?;
        details.signals_left_out = self.findings.found.left_out.saturating_add(left_out);
        in_format(DETAILS_V1, &details)
    }
}

/// Has `rejection` written with the next journal rows of `global.db`.
pub async fn log_rejection(store: &Store, rejection: Rejection<'_>) -> Result<(), StoreError> {
    let details = rejection.details();
    let (at, reason) = (rejection.at_unix_ms, rejection.reason.code());
    let network = rejection.network;
    let rows = JournalRows::new::<SpamFamily>(REJECTIONS, move |tx| {
        let hour = start_of_hour(at);
        if has_room(tx, hour, network.as_deref())? {
            tx.execute(
                "INSERT INTO spam_rejections (at, reason, count, network, details)
                 VALUES (?1, ?2, 1, ?3, ?4)",
                (at, reason, network, details?),
            )?;
            return Ok(());
        }
        let counted = tx.execute(
            "UPDATE spam_rejections SET count = count + 1
             WHERE at = ?1 AND reason = ?2 AND details IS NULL",
            (hour, reason),
        )?;
        if counted == 0 {
            tx.execute(
                "INSERT INTO spam_rejections (at, reason, count) VALUES (?1, ?2, 1)",
                (hour, reason),
            )?;
        }
        Ok(())
    });
    store.journal(DatabaseName::Global, rows).await
}

/// Whether one more refusal of a client in `network` may have its details in
/// the hour from `hour` on. Those of which nobody knows the network share one
/// budget.
fn has_room(
    tx: &JournalTx<'_>,
    hour: i64,
    network: Option<&str>,
) -> Result<bool, RejectionLogError> {
    let rows: Option<(u32, u32)> = tx.query_optional(
        "SELECT count(*), count(*) FILTER (WHERE network IS ?3) FROM spam_rejections
         WHERE at >= ?1 AND at < ?2 AND details IS NOT NULL",
        (hour, hour.saturating_add(HOUR_MS), network),
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    let (in_all, of_network) = rows.unwrap_or_default();
    Ok(in_all < REJECTIONS_PER_HOUR && of_network < REJECTIONS_PER_NETWORK_PER_HOUR)
}

/// Deletes the rows older than [`REJECTION_LOG_RETENTION`] at `now_unix_ms`
/// with the next journal rows, the oldest first and [`REJECTIONS_PER_PRUNE`] of
/// them. Nothing is written when there is none.
pub async fn prune_rejections(store: &Store, now_unix_ms: i64) -> Result<(), StoreError> {
    let retention = i64::try_from(REJECTION_LOG_RETENTION.as_millis()).unwrap_or(i64::MAX);
    let last = now_unix_ms.saturating_sub(retention);
    let is_due = store.read(DatabaseName::Global, move |connection| {
        let due = "SELECT EXISTS (SELECT 1 FROM spam_rejections WHERE at <= ?1)";
        connection.query_row(due, [last], |row| row.get(0))
    });
    if !is_due.await? {
        return Ok(());
    }
    let rows = JournalRows::new::<SpamFamily>(REJECTIONS, move |tx| {
        tx.execute(
            "DELETE FROM spam_rejections WHERE id IN (
                 SELECT id FROM spam_rejections WHERE at <= ?1 ORDER BY at LIMIT ?2)",
            (last, REJECTIONS_PER_PRUNE),
        )?;
        Ok(())
    });
    store.journal(DatabaseName::Global, rows).await
}

/// Which refusals are looked for: those every field that is set agrees to.
///
/// A row that counts others, or cannot be read, says nothing of a sender or a
/// recipient, so it is not found by one. One that counts others is of a whole
/// hour: it is found from any moment of that hour on.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct RejectionQuery {
    /// From this moment on, UTC Unix milliseconds.
    pub since_unix_ms: Option<i64>,
    /// Before this moment, UTC Unix milliseconds.
    pub until_unix_ms: Option<i64>,
    /// The domain of the sender, in either of its forms and whatever its case.
    pub sender_domain: Option<String>,
    /// A recipient, whatever its case.
    pub recipient: Option<String>,
    /// The code of the reason.
    pub reason: Option<String>,
}

/// Shows no address.
impl fmt::Debug for RejectionQuery {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RejectionQuery")
            .field("since_unix_ms", &self.since_unix_ms)
            .field("until_unix_ms", &self.until_unix_ms)
            .field("reason", &self.reason)
            .finish_non_exhaustive()
    }
}

fn is_same(one: &str, other: &str) -> bool {
    one.to_lowercase() == other.to_lowercase()
}

/// Whether both name one domain, each in its Unicode form or in the one the
/// DNS holds.
fn is_same_domain(one: &str, other: &str) -> bool {
    let name = |text| DomainName::parse_typed(text).ok();
    is_same(one, other) || name(one).is_some_and(|one| Some(one) == name(other))
}

fn is_same_address(one: &str, other: &str) -> bool {
    match (one.rsplit_once('@'), other.rsplit_once('@')) {
        (Some((one, of_one)), Some((other, of_other))) => {
            is_same(one, other) && is_same_domain(of_one, of_other)
        }
        _ => is_same(one, other),
    }
}

impl RejectionQuery {
    fn finds(&self, logged: &Logged) -> bool {
        let details = match logged {
            Logged::One(details) => Some(&**details),
            Logged::Unreadable | Logged::Others => None,
        };
        let is_from = |domain: &String| {
            let sender = details.and_then(|details| details.sender.as_deref());
            let of_sender = sender.and_then(|sender| sender.rsplit_once('@'));
            of_sender.is_some_and(|(_, of_sender)| is_same_domain(of_sender, domain))
        };
        let is_to = |wanted: &String| {
            let mut recipients = details.into_iter().flat_map(|details| &details.recipients);
            recipients.any(|recipient| is_same_address(recipient, wanted))
        };
        self.sender_domain.as_ref().is_none_or(is_from) && self.recipient.as_ref().is_none_or(is_to)
    }
}

/// The place of a row in the log, from which the next page goes on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Position {
    /// When it is dated.
    pub at_unix_ms: i64,
    /// Its number.
    pub id: i64,
}

/// A row of the log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoggedRejection {
    /// When, UTC Unix milliseconds: the start of the hour, for a row that
    /// counts others.
    pub at_unix_ms: i64,
    /// The code of the reason.
    pub reason: String,
    /// How many refusals it stands for.
    pub count: u64,
    /// What it says of them.
    pub of: Logged,
}

/// What a row of the log says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Logged {
    /// The details of one refusal.
    One(Box<RejectionDetails>),
    /// One refusal whose details this build cannot read: a later one wrote
    /// them, or they are damaged.
    Unreadable,
    /// Refusals past the budget of their hour, which it only counts.
    Others,
}

impl Logged {
    fn of(details: Option<&[u8]>) -> Self {
        match details.map(details_of) {
            Some(Ok(details)) => Self::One(Box::new(details)),
            Some(Err(_)) => Self::Unreadable,
            None => Self::Others,
        }
    }
}

/// `<at>.<id>`, which needs no escape anywhere.
impl fmt::Display for Position {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}.{}", self.at_unix_ms, self.id)
    }
}

/// The text is not that of a [`Position`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("it is not the place of a row of the rejection log")]
pub struct InvalidPosition;

impl FromStr for Position {
    type Err = InvalidPosition;

    fn from_str(text: &str) -> Result<Self, InvalidPosition> {
        let (at, id) = text.split_once('.').ok_or(InvalidPosition)?;
        let number = |text: &str| text.parse().map_err(|_| InvalidPosition);
        Ok(Self {
            at_unix_ms: number(at)?,
            id: number(id)?,
        })
    }
}

/// Some rows of the log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RejectionPage {
    /// The rows, the latest first: [`REJECTIONS_PER_PAGE`] at most, and perhaps
    /// none though others follow.
    pub rejections: Vec<LoggedRejection>,
    /// Where the next page goes on; none at the end.
    pub next: Option<Position>,
}

fn details_of(bytes: &[u8]) -> Result<RejectionDetails, RecordError> {
    match bytes.split_first() {
        None => Err(RecordError::Empty),
        Some((&DETAILS_V1, details)) => Ok(decode_payload(details)?),
        Some((&format, _)) => Err(RecordError::LaterFormat(format)),
    }
}

/// The rows `query` finds, the latest first, from the first one or after the
/// place `after`. One page looks at [`REJECTIONS_READ_PER_PAGE`] rows at most.
///
/// The rows of the last second may not be written yet.
pub async fn rejections(
    store: &Store,
    query: RejectionQuery,
    after: Option<Position>,
) -> Result<RejectionPage, StoreError> {
    store
        .read(DatabaseName::Global, move |connection| {
            let mut select = connection.prepare(
                "SELECT id, at, reason, count, details FROM spam_rejections
                 WHERE at >= ?6 AND (at >= ?1 OR details IS NULL)
                       AND at < ?2 AND (?3 IS NULL OR reason = ?3)
                       AND (at, id) < (?4, ?5)
                 ORDER BY at DESC, id DESC",
            )?;
            let since = query.since_unix_ms.unwrap_or(i64::MIN);
            let after = after.unwrap_or(Position {
                at_unix_ms: i64::MAX,
                id: i64::MAX,
            });
            let mut rows = select.query((
                since,
                query.until_unix_ms.unwrap_or(i64::MAX),
                &query.reason,
                after.at_unix_ms,
                after.id,
                start_of_hour(since),
            ))?;
            let mut page = RejectionPage {
                rejections: Vec::new(),
                next: None,
            };
            let mut read = 0;
            while let Some(row) = rows.next()? {
                read += 1;
                let position = Position {
                    id: row.get(0)?,
                    at_unix_ms: row.get(1)?,
                };
                let details: Option<Vec<u8>> = row.get(4)?;
                let of = Logged::of(details.as_deref());
                if query.finds(&of) {
                    page.rejections.push(LoggedRejection {
                        at_unix_ms: position.at_unix_ms,
                        reason: row.get(2)?,
                        count: row.get::<_, i64>(3)?.cast_unsigned(),
                        of,
                    });
                }
                if read == REJECTIONS_READ_PER_PAGE || page.rejections.len() == REJECTIONS_PER_PAGE
                {
                    page.next = Some(position);
                    break;
                }
            }
            Ok(page)
        })
        .await
}

#[cfg(test)]
#[path = "rejections_tests.rs"]
mod tests;
