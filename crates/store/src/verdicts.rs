//! Reads why a message is where it is: the verdict beside it.

use tabellarius_types::id::{AccountId, MessageId};
use tabellarius_types::limits::VERDICTS_SHOWN_MAX;

use crate::Store;
use crate::database::DatabaseName;
use crate::error::StoreError;
use crate::mail_change::{id_at, number};
use crate::mailbox_name::MailboxName;

/// How a message whose verdict is looked for is named.
#[derive(Clone, PartialEq, Eq)]
pub enum WhichMessage {
    /// By its `Message-ID`, without angle brackets. Several may have it.
    Identifier(String),
    /// By its place.
    Place {
        /// The Mailbox.
        mailbox: MailboxName,
        /// Its UID there.
        uid: u32,
    },
}

/// A message, for whoever asks why it is where it is.
#[derive(Clone, PartialEq, Eq)]
pub struct JudgedMessage {
    /// The message.
    pub id: MessageId,
    /// When the server received it (UTC Unix milliseconds).
    pub received_at_unix_ms: i64,
    /// The Mailboxes it is in now, by name, with its UID in each.
    pub places: Vec<(MailboxName, u32)>,
    /// The bytes of its verdict, or none when it was not judged.
    pub verdict: Option<Vec<u8>>,
}

impl Store {
    /// The messages of `account` that `which` names, the latest first and
    /// [`VERDICTS_SHOWN_MAX`] of them at most, each with its verdict. One more
    /// than that says that there are others.
    pub async fn judged_messages(
        &self,
        account: AccountId,
        which: WhichMessage,
    ) -> Result<Vec<JudgedMessage>, StoreError> {
        const FOUND: &str = "SELECT id, messages.received_at, verdict FROM messages
             LEFT JOIN verdicts ON verdicts.message_id = messages.id";
        self.read(DatabaseName::Account(account), move |connection| {
            let read = |row: &rusqlite::Row<'_>| {
                Ok(JudgedMessage {
                    id: id_at(row, 0)?,
                    received_at_unix_ms: row.get(1)?,
                    places: Vec::new(),
                    verdict: row.get(2)?,
                })
            };
            let mut found: Vec<JudgedMessage> = match &which {
                WhichMessage::Identifier(identifier) => {
                    let sql =
                        format!("{FOUND} WHERE header_message_id = ?1 ORDER BY id DESC LIMIT ?2");
                    let most = i64::try_from(VERDICTS_SHOWN_MAX + 1).unwrap_or(i64::MAX);
                    let mut select = connection.prepare(&sql)?;
                    let rows = select.query_map((identifier, most), read)?;
                    rows.collect::<Result<_, _>>()?
                }
                WhichMessage::Place { mailbox, uid } => {
                    let sql = format!(
                        "{FOUND} WHERE id = (SELECT message_id FROM memberships WHERE uid = ?2
                             AND mailbox_id = (SELECT id FROM mailboxes WHERE name = ?1))"
                    );
                    let mut select = connection.prepare(&sql)?;
                    let rows = select.query_map((mailbox.as_str(), uid), read)?;
                    rows.collect::<Result<_, _>>()?
                }
            };
            let mut places = connection.prepare(
                "SELECT name, uid FROM memberships CROSS JOIN mailboxes ON id = mailbox_id
                 WHERE message_id = ?1 ORDER BY name",
            )?;
            for message in &mut found {
                let rows = places.query_map([number(message.id)], |row| {
                    Ok((MailboxName::from_stored(row.get(0)?), row.get(1)?))
                })?;
                message.places = rows.collect::<Result<_, _>>()?;
            }
            Ok(found)
        })
        .await
    }
}
