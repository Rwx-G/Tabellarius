//! The messages that are kept, and their labels.

use std::io;
use std::net::IpAddr;

use tabellarius_store::{DatabaseName, MessageDetails, Store, StoreError};
use tabellarius_types::limits::SHADOW_SAMPLE_PER_PAGE;

use super::keep::{Details, Verdict};
use crate::family::SpamFamily;
use crate::record::RecordError;

/// What an Administrator says of a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Label {
    /// It belongs in Junk.
    Spam,
    /// It belongs in the Inbox.
    Wanted,
}

impl Label {
    /// Each of them.
    pub const ALL: [Self; 2] = [Self::Spam, Self::Wanted];

    /// Its name in the sample, the reports and the commands, which never
    /// changes.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Spam => "spam",
            Self::Wanted => "wanted",
        }
    }

    /// The label with this name.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|label| label.name() == name)
    }
}

/// A message of the sample, in a list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sampled {
    /// Its id in the sample, which no other message has after it.
    pub id: i64,
    /// Its number in the draw.
    pub draw: i64,
    /// When it came (UTC Unix milliseconds).
    pub at_unix_ms: i64,
    /// Whether Junk or a refusal would have kept it from somebody.
    pub is_caught: bool,
    /// Whether it would have come to the Inbox of somebody.
    pub is_inboxed: bool,
    /// What it was labeled.
    pub label: Option<Label>,
}

/// A message of the sample, with its verdicts.
///
/// `Debug` shows no address.
pub struct SampledMessage {
    /// What the list says of it.
    pub sampled: Sampled,
    /// The id of its blob in the sample.
    pub blob: String,
    /// Who it was from, by whom it was brought and what became of it, or why
    /// this build cannot tell.
    pub verdict: Result<SampledVerdict, RecordError>,
}

/// What is known of a message of the sample.
#[derive(Clone)]
pub struct SampledVerdict {
    /// The reverse path, none when it was empty.
    pub sender: Option<String>,
    /// The client that brought it to the live server, when that one said it.
    pub client: Option<IpAddr>,
    /// Its verdicts.
    pub verdicts: Vec<Verdict>,
    /// The bytes of the message, those the server puts above it included.
    pub length: u64,
    /// What it says of itself.
    pub said: MessageDetails,
}

/// Reads a [`Sampled`] of the first columns of a row.
macro_rules! sampled {
    ($row:expr) => {
        Sampled {
            id: $row.get(0)?,
            draw: $row.get(1)?,
            at_unix_ms: $row.get(2)?,
            is_caught: $row.get(3)?,
            is_inboxed: $row.get(4)?,
            label: $row
                .get::<_, Option<String>>(5)?
                .and_then(|label| Label::from_name(&label)),
        }
    };
}

/// The messages that are caught, or the rest, in the order of the draw: those
/// after the number `after`, [`SHADOW_SAMPLE_PER_PAGE`] at most. Only those
/// nobody labeled when `unlabeled`.
///
/// However many of them are labeled in this order, they are an even draw of
/// their kind.
pub async fn sample(
    store: &Store,
    is_caught: bool,
    unlabeled: bool,
    after: Option<i64>,
) -> Result<Vec<Sampled>, StoreError> {
    let read = store.read(DatabaseName::Shadow, move |connection| {
        let mut select = connection.prepare(
            "SELECT id, draw, at, is_caught, is_inboxed, label FROM spam_shadow_messages
             WHERE is_caught = ?1 AND draw > ?2 AND (label IS NULL OR NOT ?3)
             ORDER BY draw LIMIT ?4",
        )?;
        let most = SHADOW_SAMPLE_PER_PAGE as i64;
        let mut rows = select.query((is_caught, after.unwrap_or(-1), unlabeled, most))?;
        let mut found = Vec::new();
        while let Some(row) = rows.next()? {
            found.push(sampled!(row));
        }
        Ok(found)
    });
    read.await
}

/// The message `id`, if it is in the sample.
pub async fn message(store: &Store, id: i64) -> Result<Option<SampledMessage>, StoreError> {
    let read = store.read(DatabaseName::Shadow, move |connection| {
        let mut select = connection.prepare(
            "SELECT id, draw, at, is_caught, is_inboxed, label, blob, details
             FROM spam_shadow_messages WHERE id = ?1",
        )?;
        let mut rows = select.query([id])?;
        let Some(row) = rows.next()? else {
            return Ok(None);
        };
        Ok(Some((
            sampled!(row),
            row.get::<_, String>(6)?,
            row.get::<_, Vec<u8>>(7)?,
        )))
    });
    Ok(read.await?.map(|(sampled, blob, details)| SampledMessage {
        sampled,
        blob,
        verdict: Details::from_bytes(&details).map(|details| SampledVerdict {
            sender: details.sender,
            client: details.client,
            verdicts: details.verdicts,
            length: details.length,
            said: details.said,
        }),
    }))
}

/// Writes the text of the message `id` to `output`, and gives its length: none
/// when it is not in the sample.
pub async fn text<W: io::Write + Send + 'static>(
    store: &Store,
    id: i64,
    output: W,
) -> Result<Option<(u64, W)>, StoreError> {
    let Some(message) = message(store, id).await? else {
        return Ok(None);
    };
    let Ok(blob) = message.blob.parse() else {
        return Ok(None);
    };
    store.open_shadow_blob(blob, output).await.map(Some)
}

/// Labels the message `id`, or takes its label away, and says whether it is in
/// the sample. One that has a label stays there.
pub async fn label(store: &Store, id: i64, label: Option<Label>) -> Result<bool, StoreError> {
    let write = store.write_shadow::<SpamFamily, _>(move |tx| {
        Ok(tx.execute(
            "UPDATE spam_shadow_messages SET label = ?2 WHERE id = ?1",
            (id, label.map(Label::name)),
        )?)
    });
    Ok(write.await? > 0)
}
