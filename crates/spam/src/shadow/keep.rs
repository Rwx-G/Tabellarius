//! What is written of a copy: its counts, and its message when it is drawn.

use std::collections::BTreeMap;
use std::io;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use tabellarius_store::{
    CodecError, DatabaseName, JournalTx, MessageDetails, MessageMetadata, Store, StoreError,
    TxError, decode_payload,
};
use tabellarius_types::limits::{
    SHADOW_SAMPLE_BYTES, SHADOW_SAMPLE_CAUGHT_MESSAGES, SHADOW_SAMPLE_MESSAGE_MAX_BYTES,
    SHADOW_SAMPLE_MESSAGES,
};

use super::proof;
use super::report::Counted;
use super::week_of;
use crate::decision::Decision;
use crate::family::{RejectionLogError, SpamFamily};
use crate::findings::ServerFindings;
use crate::record::{RecordError, VerdictRecord, in_format};
use crate::refusal::RefusalReason;
use crate::standing::Standing;

/// What would have become of a message for some of its recipients.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Outcome {
    /// It would have been filed there.
    Filed(Decision),
    /// It would have been refused.
    Refused,
}

impl Outcome {
    /// Every one of them.
    pub const ALL: [Self; 3] = [
        Self::Filed(Decision::Inbox),
        Self::Filed(Decision::Junk),
        Self::Refused,
    ];

    /// Its name in the records, the metrics and the commands, which never
    /// changes.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Filed(decision) => decision.name(),
            Self::Refused => "refused",
        }
    }

    /// The outcome with this name.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|outcome| outcome.name() == name)
    }

    /// Whether it keeps the message out of the Inbox.
    pub fn is_caught(self) -> bool {
        self != Self::Filed(Decision::Inbox)
    }
}

/// An answer that would have had the sender come back.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WithheldAnswer {
    /// The client is new to the greylist.
    Wait,
    /// A layer defers the message.
    Deferral,
}

impl WithheldAnswer {
    /// Its name in the counts, which never changes.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Wait => "wait",
            Self::Deferral => "deferral",
        }
    }
}

/// The verdict for the recipients that lead to one account, or for those that
/// lead to none.
///
/// `Debug` shows no address.
#[derive(Clone)]
pub struct Verdict {
    /// The recipients, without the mark of the copies.
    pub recipients: Vec<String>,
    /// What would have become of the message.
    pub outcome: Outcome,
    /// Why.
    pub record: VerdictRecord,
}

impl Verdict {
    /// Whether the author is a Known correspondent of the account, proven or not.
    fn is_of_known(&self) -> bool {
        matches!(self.record.standing, Some(Standing::Known(_)))
    }
}

impl std::fmt::Debug for Verdict {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Verdict")
            .field("recipients", &self.recipients.len())
            .field("outcome", &self.outcome)
            .field("record", &self.record)
            .finish()
    }
}

/// A copy that was judged.
pub struct Judged<'a> {
    /// When it came (UTC Unix milliseconds).
    pub at_unix_ms: i64,
    /// The length of its message, in bytes.
    pub size: u64,
    /// The version of the server that judged it.
    pub server_version: &'a str,
    /// The reverse path, none when it is empty.
    pub sender: Option<&'a str>,
    /// The client that brought the message to the live server, when that one
    /// said it.
    pub client: Option<IpAddr>,
    /// What the server layers found.
    pub findings: &'a ServerFindings,
    /// The refusal that would have been made.
    pub refusal: Option<RefusalReason>,
    /// The other answers that would have been given.
    pub withheld: Vec<WithheldAnswer>,
    /// The verdicts, one for each account and one for no account.
    pub verdicts: Vec<Verdict>,
    /// What the message says of itself, by which it is shown: its parts are
    /// those of the bytes that are kept.
    pub said: &'a MessageMetadata,
}

/// Why the message of a copy that is counted is not in the sample.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NotKept {
    /// It is not of the draw: the sample is full.
    Full,
    /// It is longer than the sample takes.
    TooLarge,
    /// The disk is full.
    NoRoom,
    /// It could not be written.
    Failed,
}

impl NotKept {
    /// Every one of them.
    pub const ALL: [Self; 4] = [Self::Full, Self::TooLarge, Self::NoRoom, Self::Failed];

    /// Its name in the counts and the metrics, which never changes.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::TooLarge => "too-large",
            Self::NoRoom => "no-room",
            Self::Failed => "failed",
        }
    }
}

/// What became of the message of a copy that is counted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kept {
    /// It is in the sample, with this id.
    InTheSample(i64),
    /// It is not.
    Not(NotKept),
}

/// The first format of what is written beside a message. It never changes.
#[derive(Serialize, Deserialize)]
struct DetailsV1 {
    sender: Option<String>,
    client: Option<IpAddr>,
    verdicts: Vec<VerdictV1>,
    /// The bytes of the message.
    length: u64,
    /// [`MessageDetails::to_stored`].
    said: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
struct VerdictV1 {
    recipients: Vec<String>,
    outcome: String,
    /// A record in a format of its own.
    record: Vec<u8>,
}

const DETAILS_V1: u8 = 1;

/// What is written beside a message, read back.
pub(super) struct Details {
    pub(super) sender: Option<String>,
    pub(super) client: Option<IpAddr>,
    pub(super) verdicts: Vec<Verdict>,
    pub(super) length: u64,
    pub(super) said: MessageDetails,
}

impl Details {
    fn to_bytes(judged: &Judged<'_>) -> Result<Vec<u8>, CodecError> {
        let verdicts = judged.verdicts.iter().map(|verdict| {
            Ok(VerdictV1 {
                recipients: verdict.recipients.clone(),
                outcome: verdict.outcome.name().to_owned(),
                record: verdict.record.to_bytes()?,
            })
        });
        let details = DetailsV1 {
            sender: judged.sender.map(str::to_owned),
            client: judged.client,
            verdicts: verdicts.collect::<Result<_, CodecError>>()?,
            length: judged.size,
            said: judged.said.fields().details.to_stored()?,
        };
        in_format(DETAILS_V1, &details)
    }

    pub(super) fn from_bytes(bytes: &[u8]) -> Result<Self, RecordError> {
        let details: DetailsV1 = match bytes.split_first() {
            None => return Err(RecordError::Empty),
            Some((&DETAILS_V1, details)) => decode_payload(details)?,
            Some((&format, _)) => return Err(RecordError::LaterFormat(format)),
        };
        let verdicts = details.verdicts.into_iter().map(|verdict| {
            let outcome = Outcome::from_name(&verdict.outcome);
            Ok(Verdict {
                recipients: verdict.recipients,
                outcome: outcome.ok_or(RecordError::NoOutcome)?,
                record: VerdictRecord::from_bytes(&verdict.record)?,
            })
        });
        Ok(Self {
            sender: details.sender,
            client: details.client,
            verdicts: verdicts.collect::<Result<_, RecordError>>()?,
            length: details.length,
            said: MessageDetails::from_stored(&details.said)?,
        })
    }
}

/// What a copy adds to the counts of its week.
type Counts = BTreeMap<(Counted, String), i64>;

/// Everything `judged` counts for, but for what becomes of its message.
fn counts_of(judged: &Judged<'_>) -> Counts {
    let mut counts = Counts::new();
    let mut count = |what: Counted, name: &str| {
        *counts.entry((what, name.to_owned())).or_default() += 1;
    };
    count(Counted::Message, "");
    count(Counted::ServerVersion, judged.server_version);
    if judged.client.is_none() {
        count(Counted::WithoutClient, "");
    }
    if let Some(reason) = judged.refusal {
        count(Counted::RefusalWithheld, reason.code());
    }
    for withheld in &judged.withheld {
        count(Counted::AnswerWithheld, withheld.name());
    }
    // Those of the server are in each verdict, and judged once.
    let of_the_server = &judged.findings.found.layers;
    let of_the_accounts = judged.verdicts.iter().flat_map(|verdict| {
        let layers = verdict.record.layers.iter();
        layers.skip(of_the_server.len())
    });
    for layer in of_the_server.iter().chain(of_the_accounts) {
        match &layer.not_evaluated {
            None => count(Counted::Evaluated, &layer.name),
            Some(cause) => count(Counted::NotEvaluated, &format!("{} {cause}", layer.name)),
        }
    }
    for verdict in &judged.verdicts {
        count(Counted::Verdict, verdict.outcome.name());
        let thresholds = verdict.record.thresholds;
        let thresholds = format!("{} {}", thresholds.junk, thresholds.refusal);
        count(Counted::Thresholds, &thresholds);
        if verdict.is_of_known() {
            count(Counted::KnownCorrespondent, verdict.outcome.name());
        }
    }
    counts
}

/// The room of the sample.
#[derive(Clone, Copy)]
pub(super) struct Room {
    pub(super) messages: i64,
    pub(super) bytes: i64,
    /// What the kind of the messages that are caught has of `messages`, and the
    /// same part of `bytes`, when both kinds want more than there is.
    pub(super) caught_messages: i64,
}

impl Room {
    // The limits are far below the largest number of a database.
    pub(super) const SAMPLE: Self = Self {
        messages: SHADOW_SAMPLE_MESSAGES as i64,
        bytes: SHADOW_SAMPLE_BYTES as i64,
        caught_messages: SHADOW_SAMPLE_CAUGHT_MESSAGES as i64,
    };

    /// The messages and the bytes `is_caught` has a right to.
    fn share(self, is_caught: bool) -> Taken {
        let caught = Taken {
            messages: self.caught_messages,
            bytes: self.bytes / self.messages * self.caught_messages,
        };
        if is_caught {
            return caught;
        }
        Taken {
            messages: self.messages - caught.messages,
            bytes: self.bytes - caught.bytes,
        }
    }
}

/// How much something takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Taken {
    messages: i64,
    bytes: i64,
}

/// One kind of message in the sample.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Kind {
    taken: Taken,
    /// The lowest number that left: no message from there on comes in.
    limit: i64,
}

/// The row of what is known of the sample.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct State {
    /// The rest, then those that are caught.
    kinds: [Kind; 2],
}

impl State {
    const EMPTY: Self = Self {
        kinds: [Kind {
            taken: Taken {
                messages: 0,
                bytes: 0,
            },
            limit: i64::MAX,
        }; 2],
    };

    /// None when there is no row, which the mode began with: a backup was restored.
    fn read(tx: &JournalTx<'_>) -> Result<Option<Self>, TxError> {
        let read = tx.query_optional(
            "SELECT rest_messages, rest_bytes, rest_limit,
                    caught_messages, caught_bytes, caught_limit
             FROM spam_shadow_state",
            [],
            |row| {
                let mut columns = [0; 6];
                for (index, column) in columns.iter_mut().enumerate() {
                    *column = row.get(index)?;
                }
                Ok(columns)
            },
        )?;
        let kind = |messages, bytes, limit| Kind {
            taken: Taken { messages, bytes },
            limit,
        };
        Ok(read.map(
            |[messages, bytes, limit, c_messages, c_bytes, c_limit]| Self {
                kinds: [
                    kind(messages, bytes, limit),
                    kind(c_messages, c_bytes, c_limit),
                ],
            },
        ))
    }

    /// Writes it with the time of the copy that changed it. When the mode began
    /// stays as it is.
    fn write(&self, tx: &JournalTx<'_>, at_unix_ms: i64) -> Result<(), TxError> {
        let [rest, caught] = self.kinds;
        tx.execute(
            "INSERT INTO spam_shadow_state
                 (id, first_at, last_at, rest_messages, rest_bytes, rest_limit,
                  caught_messages, caught_bytes, caught_limit)
             VALUES (1, ?1, ?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT (id) DO UPDATE SET
                 last_at = excluded.last_at,
                 rest_messages = excluded.rest_messages,
                 rest_bytes = excluded.rest_bytes,
                 rest_limit = excluded.rest_limit,
                 caught_messages = excluded.caught_messages,
                 caught_bytes = excluded.caught_bytes,
                 caught_limit = excluded.caught_limit",
            (
                at_unix_ms,
                rest.taken.messages,
                rest.taken.bytes,
                rest.limit,
                caught.taken.messages,
                caught.taken.bytes,
                caught.limit,
            ),
        )?;
        Ok(())
    }

    fn kind(&mut self, is_caught: bool) -> &mut Kind {
        &mut self.kinds[usize::from(is_caught)]
    }

    /// The kind that has to leave some of its room, when there is not enough.
    fn over(&self, room: Room) -> Option<bool> {
        let [rest, caught] = self.kinds.map(|kind| kind.taken);
        let share = room.share(true);
        if rest.messages + caught.messages > room.messages {
            Some(caught.messages > share.messages)
        } else if rest.bytes + caught.bytes > room.bytes {
            Some(caught.bytes > share.bytes)
        } else {
            None
        }
    }
}

/// A message that may come into the sample.
pub(super) struct Drawn {
    /// Drawn, so that what names a message of one mode names none of the next.
    pub(super) id: i64,
    pub(super) draw: i64,
    pub(super) is_caught: bool,
    pub(super) is_inboxed: bool,
    /// Whether it is caught where its author is a Known correspondent.
    pub(super) is_known: bool,
    /// Its bytes and those of `details`.
    pub(super) size: i64,
    pub(super) blob: String,
    pub(super) details: Vec<u8>,
}

/// What a write changed in the sample.
pub(super) struct Placed {
    pub(super) kept: Kept,
    /// The blobs that no row names any more.
    pub(super) released: Vec<String>,
}

/// Has `drawn` come in, and those leave that there is no room for.
fn place(
    tx: &JournalTx<'_>,
    state: &mut State,
    at_unix_ms: i64,
    drawn: Drawn,
    room: Room,
) -> Result<Placed, TxError> {
    let kind = state.kind(drawn.is_caught);
    let mut placed = Placed {
        kept: Kept::Not(NotKept::Full),
        released: Vec::new(),
    };
    if drawn.draw >= kind.limit {
        placed.released.push(drawn.blob);
        return Ok(placed);
    }
    let id = drawn.id;
    tx.execute(
        "INSERT INTO spam_shadow_messages
             (id, at, draw, is_caught, is_inboxed, is_known, size, blob, details)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        (
            drawn.id,
            at_unix_ms,
            drawn.draw,
            drawn.is_caught,
            drawn.is_inboxed,
            drawn.is_known,
            drawn.size,
            drawn.blob,
            drawn.details,
        ),
    )?;
    placed.kept = Kept::InTheSample(id);
    kind.taken.messages += 1;
    kind.taken.bytes += drawn.size;
    while let Some(over) = state.over(room) {
        // One that has none to leave, for all are labeled, leaves it to the other.
        let mut left = false;
        for is_caught in [over, !over] {
            let highest = tx.query_optional(
                "SELECT id, draw, size, blob FROM spam_shadow_messages
                 WHERE label IS NULL AND is_caught = ?1 ORDER BY draw DESC LIMIT 1",
                [is_caught],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, String>(3)?,
                    ))
                },
            )?;
            let Some((leaves, draw, size, blob)) = highest else {
                continue;
            };
            tx.execute("DELETE FROM spam_shadow_messages WHERE id = ?1", [leaves])?;
            let kind = state.kind(is_caught);
            kind.taken.messages -= 1;
            kind.taken.bytes -= size;
            kind.limit = kind.limit.min(draw);
            placed.released.push(blob);
            if leaves == id {
                placed.kept = Kept::Not(NotKept::Full);
            }
            left = true;
            break;
        }
        if !left {
            break;
        }
    }
    Ok(placed)
}

/// Adds `count` to that of `what` in `week`.
pub(super) fn add(
    tx: &JournalTx<'_>,
    week: i64,
    what: Counted,
    name: &str,
    count: i64,
) -> Result<(), TxError> {
    tx.execute(
        "INSERT INTO spam_shadow_counts (week, what, name, count) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT (week, what, name) DO UPDATE SET count = count + excluded.count",
        (week, what.name(), name, count),
    )?;
    Ok(())
}

/// Writes the counts of a copy, and its message when there is one to write.
pub(super) fn write(
    tx: &JournalTx<'_>,
    at_unix_ms: i64,
    counts: &Counts,
    message: Result<Drawn, NotKept>,
    room: Room,
) -> Result<Placed, RejectionLogError> {
    let week = week_of(at_unix_ms);
    let mut state = match State::read(tx)? {
        Some(state) => state,
        None => {
            add(tx, week, Counted::Restored, "", 1)?;
            State::EMPTY
        }
    };
    let placed = match message {
        Ok(drawn) => place(tx, &mut state, at_unix_ms, drawn, room)?,
        Err(why) => Placed {
            kept: Kept::Not(why),
            released: Vec::new(),
        },
    };
    state.write(tx, at_unix_ms)?;
    for ((what, name), count) in counts {
        add(tx, week, *what, name, *count)?;
    }
    if let Kept::Not(why) = placed.kept {
        add(tx, week, Counted::NotKept, why.name(), 1)?;
    }
    Ok(placed)
}

/// Why a message whose blob was not written is not in the sample.
pub(super) fn not_written(error: &StoreError) -> NotKept {
    if error.is_disk_full() {
        NotKept::NoRoom
    } else {
        NotKept::Failed
    }
}

/// Counts `judged`, and keeps its message, which `body` gives, when it is drawn.
/// When it returns, what it says is committed.
///
/// An error means that nothing is: the sample could not be written to. It says
/// nothing of the message, and its sender has nothing to do about it.
/// [`StoreError::NoShadowSample`] when the mode did not begin.
pub async fn keep(
    store: &Store,
    judged: Judged<'_>,
    body: impl io::Read + Send + 'static,
) -> Result<Kept, StoreError> {
    let at_unix_ms = judged.at_unix_ms;
    let mut counts = counts_of(&judged);
    let mut outcomes = judged.verdicts.iter().map(|verdict| verdict.outcome);
    let is_caught = outcomes.clone().any(Outcome::is_caught);
    let is_inboxed = outcomes.any(|outcome| !outcome.is_caught());
    let mut verdicts = judged.verdicts.iter();
    let is_known = verdicts.any(|verdict| verdict.outcome.is_caught() && verdict.is_of_known());
    let message = if judged.size > SHADOW_SAMPLE_MESSAGE_MAX_BYTES {
        Err(NotKept::TooLarge)
    } else {
        let draw = Store::shadow_draw()?;
        // Above zero, and a number JavaScript holds.
        let id = (Store::shadow_draw()? >> 11) + 1;
        // One that has no chance is not written. The transaction looks again.
        let is_out = store.read(DatabaseName::Shadow, move |connection| {
            connection.query_row(
                "SELECT EXISTS (SELECT 1 FROM spam_shadow_state
                     WHERE CASE WHEN ?1 THEN caught_limit ELSE rest_limit END <= ?2)",
                (is_caught, draw),
                |row| row.get::<_, bool>(0),
            )
        });
        if is_out.await? {
            Err(NotKept::Full)
        } else if let Ok(details) = Details::to_bytes(&judged) {
            match store.write_shadow_blob(body).await {
                // It is not the message that was judged.
                Ok(blob) if blob.length != judged.size => Err(NotKept::Failed),
                Ok(blob) => Ok(Drawn {
                    id,
                    draw,
                    is_caught,
                    is_inboxed,
                    is_known,
                    size: i64::try_from(blob.length + details.len() as u64).unwrap_or(i64::MAX),
                    blob: blob.id.to_string(),
                    details,
                }),
                Err(StoreError::NoShadowSample) => return Err(StoreError::NoShadowSample),
                Err(error) => Err(not_written(&error)),
            }
        } else {
            Err(NotKept::Failed)
        }
    };
    let written_blob = message.as_ref().ok().map(|drawn| drawn.blob.clone());
    let drawn = match message {
        Ok(_) | Err(NotKept::Full) => Counted::Drawn,
        Err(NotKept::TooLarge | NotKept::NoRoom | NotKept::Failed) => Counted::NotDrawn,
    };
    let kind = proof::Kind::of(is_caught, is_inboxed);
    counts.insert((drawn, kind.name().to_owned()), 1);
    let write = store.write_shadow::<SpamFamily, _>(move |tx| {
        write(tx, at_unix_ms, &counts, message, Room::SAMPLE)
    });
    let (released, kept) = match write.await {
        Ok(placed) => (placed.released, Ok(placed.kept)),
        // No row names it, unless the commit is unknown: that is looked at first.
        Err(error) => (written_blob.into_iter().collect(), Err(error)),
    };
    for blob in released {
        if let Ok(blob) = blob.parse() {
            // One that stays is collected later.
            let _ = store.delete_shadow_blob(blob).await;
        }
    }
    kept
}
