//! Reads why a message is where it is: the verdict beside it.

use std::collections::BTreeSet;

use rusqlite::types::Type;
use rusqlite::{Connection, OptionalExtension};
use tabellarius_types::id::{AccountId, MailboxId, MessageId};
use tabellarius_types::limits::VERDICTS_SHOWN_MAX;

use crate::Store;
use crate::database::DatabaseName;
use crate::error::StoreError;
use crate::mail_change::{id_at, number};
use crate::mail_reads::{MAILBOX, Mailbox, mailbox};
use crate::mailbox::MailboxRole;
use crate::mailbox_name::{MailboxName, is_below};
use crate::message::MessageDetails;

/// How a message whose verdict is looked for is named.
#[derive(Clone, PartialEq, Eq)]
pub enum WhichMessage {
    /// By its `Message-ID`, without angle brackets. Several may have it.
    Identifier(String),
    /// By what the store calls it.
    Message(MessageId),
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

/// Where a message is.
#[derive(Clone, PartialEq, Eq)]
pub struct Place {
    /// The Mailbox.
    pub mailbox: MailboxId,
    /// What it is for, if the server gives it a use.
    pub role: Option<MailboxRole>,
    /// Its name.
    pub name: MailboxName,
    /// Whether it is Trash or below it.
    pub is_trash: bool,
    /// Whether the message is marked `\Deleted` there.
    pub is_deleted: bool,
}

/// A message as it is now, with what the filter said of it when it came.
#[derive(Clone, PartialEq, Eq)]
pub struct JudgedCopy {
    /// The message.
    pub id: MessageId,
    /// How long it is.
    pub size: u64,
    /// The address its `From` names, when that is one mailbox.
    pub from: Option<String>,
    /// Where it is.
    pub places: Vec<Place>,
    /// Its keywords, in lower case.
    pub keywords: Vec<String>,
    /// The bytes of its verdict, or none when it was not judged.
    pub verdict: Option<Vec<u8>>,
}

/// A place among the messages of an account, by when the server received them: a
/// moment (UTC Unix milliseconds), then a message among those of that moment.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Received {
    /// When.
    pub at_unix_ms: i64,
    /// The message.
    pub message: MessageId,
}

fn role_of(stored: &str) -> Option<MailboxRole> {
    let mut roles = MailboxRole::ALL.into_iter();
    roles.find(|role| role.as_str() == stored)
}

fn copy_of(connection: &Connection, id: MessageId) -> rusqlite::Result<Option<JudgedCopy>> {
    let message = connection
        .prepare(
            "SELECT size, details, verdict FROM messages
             LEFT JOIN verdicts ON message_id = id WHERE id = ?1",
        )?
        .query_row([number(id)], |row| {
            let details = MessageDetails::from_stored(&row.get::<_, Vec<u8>>(1)?);
            let details = details.map_err(|error| {
                rusqlite::Error::FromSqlConversionFailure(1, Type::Blob, Box::new(error))
            })?;
            Ok((row.get::<_, i64>(0)?.cast_unsigned(), details, row.get(2)?))
        })
        .optional()?;
    let Some((size, details, verdict)) = message else {
        return Ok(None);
    };
    let mut from = details.from.into_iter().flat_map(|group| group.members);
    let from = match (from.next(), from.next()) {
        (Some(author), None) => author.address,
        _ => None,
    };
    let trash: Option<String> = connection
        .prepare("SELECT name FROM mailboxes WHERE role = ?1")?
        .query_row([MailboxRole::Trash.as_str()], |row| row.get(0))
        .optional()?;
    let mut places = connection.prepare(
        "SELECT mailbox_id, role, name, deleted
         FROM memberships CROSS JOIN mailboxes ON id = mailbox_id WHERE message_id = ?1",
    )?;
    let places = places.query_map([number(id)], |row| {
        let role: Option<String> = row.get(1)?;
        let role = role.as_deref().and_then(role_of);
        let name: String = row.get(2)?;
        let is_below_trash = trash.as_deref().is_some_and(|trash| is_below(&name, trash));
        Ok(Place {
            mailbox: id_at(row, 0)?,
            role,
            is_trash: role == Some(MailboxRole::Trash) || is_below_trash,
            name: MailboxName::from_stored(name),
            is_deleted: row.get(3)?,
        })
    })?;
    let mut keywords = connection.prepare("SELECT keyword FROM keywords WHERE message_id = ?1")?;
    let keywords = keywords.query_map([number(id)], |row| row.get(0))?;
    Ok(Some(JudgedCopy {
        id,
        size,
        from,
        places: places.collect::<Result<_, _>>()?,
        keywords: keywords.collect::<Result<_, _>>()?,
        verdict,
    }))
}

impl Store {
    /// The Mailboxes of `account`, by name. Asking is no use of the account.
    pub async fn mailboxes(&self, account: AccountId) -> Result<Vec<Mailbox>, StoreError> {
        self.read_aside(DatabaseName::Account(account), |connection| {
            connection
                .prepare(&format!("{MAILBOX} ORDER BY name"))?
                .query_map([], mailbox)?
                .collect()
        })
        .await
    }

    /// The message `id` of `account` as it is now, or none when it is gone. Asking
    /// is no use of the account.
    pub async fn judged_copy(
        &self,
        account: AccountId,
        id: MessageId,
    ) -> Result<Option<JudgedCopy>, StoreError> {
        let name = DatabaseName::Account(account);
        self.read_aside(name, move |connection| copy_of(connection, id))
            .await
    }

    /// The messages of `account` that were judged and that the server received from
    /// `from` on and before `until` (UTC Unix milliseconds), the latest first, and
    /// `limit` of them at most: those before `before`, when there is one, which is
    /// the last of the answer before. Asking is no use of the account.
    pub async fn judged_between(
        &self,
        account: AccountId,
        (from, until): (i64, i64),
        before: Option<Received>,
        limit: usize,
    ) -> Result<Vec<(Received, JudgedCopy)>, StoreError> {
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        let before = before.map_or((until, 0), |last| (last.at_unix_ms, number(last.message)));
        self.read_aside(DatabaseName::Account(account), move |connection| {
            let mut select = connection.prepare(JUDGED_BETWEEN)?;
            let rows = select.query_map((from, before.0, before.1, limit), |row| {
                Ok(Received {
                    at_unix_ms: row.get(0)?,
                    message: id_at(row, 1)?,
                })
            })?;
            let mut found = Vec::new();
            for received in rows {
                let received = received?;
                let copy = copy_of(connection, received.message)?;
                found.extend(copy.map(|copy| (received, copy)));
            }
            Ok(found)
        })
        .await
    }

    /// Those of `messages` that `account` still has. Asking is no use of the account.
    pub async fn still_there(
        &self,
        account: AccountId,
        messages: Vec<MessageId>,
    ) -> Result<BTreeSet<MessageId>, StoreError> {
        self.read_aside(DatabaseName::Account(account), move |connection| {
            let mut select = connection.prepare("SELECT 1 FROM messages WHERE id = ?1")?;
            let mut there = BTreeSet::new();
            for id in messages {
                if select.exists([number(id)])? {
                    there.insert(id);
                }
            }
            Ok(there)
        })
        .await
    }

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
                WhichMessage::Message(id) => {
                    let mut select = connection.prepare(&format!("{FOUND} WHERE id = ?1"))?;
                    let rows = select.query_map([number(*id)], read)?;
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

/// The index of each Mailbox by date finds them: a message is in one at least.
pub(crate) const JUDGED_BETWEEN: &str = "SELECT DISTINCT memberships.received_at, message_id
     FROM mailboxes CROSS JOIN memberships ON mailbox_id = mailboxes.id
     WHERE memberships.received_at >= ?1
       AND (memberships.received_at < ?2 OR memberships.received_at = ?2 AND message_id < ?3)
       AND EXISTS (SELECT 1 FROM verdicts WHERE verdicts.message_id = memberships.message_id)
     ORDER BY memberships.received_at DESC, message_id DESC LIMIT ?4";
