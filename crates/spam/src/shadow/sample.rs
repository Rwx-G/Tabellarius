//! The messages that are kept, and their labels.

use std::net::IpAddr;

use tabellarius_store::{DatabaseName, MessageDetails, Store, StoreError};

use super::keep::{Details, Verdict};
use crate::record::RecordError;

/// What an Administrator says of a message. That of an example of an account is another
/// type ([`crate::statistics::Label`]): each is stored in a format of its own, which the
/// other may not change.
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

/// What the sample has of a message beside its text and its verdicts.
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
            Sampled {
                id: row.get(0)?,
                draw: row.get(1)?,
                at_unix_ms: row.get(2)?,
                is_caught: row.get(3)?,
                is_inboxed: row.get(4)?,
                label: row
                    .get::<_, Option<String>>(5)?
                    .and_then(|label| Label::from_name(&label)),
            },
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
