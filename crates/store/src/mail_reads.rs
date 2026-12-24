//! What the reads of the mail of an account share: a Mailbox, a place in its
//! changes, what left it, and how much mail there is.

use rusqlite::{Connection, OptionalExtension, Row};
use tabellarius_types::id::{AccountId, MailboxId};
use tabellarius_types::limits::MAIL_PAGE_MESSAGES_MAX;

use crate::Store;
use crate::database::DatabaseName;
use crate::error::StoreError;
use crate::mail_change::{id_at, number};
use crate::mailbox::MailboxRole;
use crate::mailbox_name::MailboxName;

/// A Mailbox.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mailbox {
    /// Its id, which a rename does not change.
    pub id: MailboxId,
    /// Its name.
    pub name: MailboxName,
    /// What it is for, when it has a role.
    pub role: Option<MailboxRole>,
    /// Its UIDVALIDITY.
    pub uid_validity: u32,
    /// The UID the next message gets.
    pub uid_next: u32,
    /// The MODSEQ of the latest change of a message in it.
    pub highest_modseq: u64,
    /// Whether the User wants to see it in lists.
    pub subscribed: bool,
}

/// A message that left a Mailbox.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VanishedUid {
    /// The UID it had there.
    pub uid: u32,
    /// The MODSEQ of its removal.
    pub modseq: u64,
}

/// A place in the changes of a Mailbox, which are in the order of their
/// MODSEQs, then of their UIDs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ChangePosition {
    modseq: u64,
    uid: u32,
}

impl ChangePosition {
    /// After every change of `modseq`: what comes next is what a client that
    /// knows this MODSEQ lacks.
    pub fn after_modseq(modseq: u64) -> Self {
        Self {
            modseq,
            uid: u32::MAX,
        }
    }

    /// Right after the change of `uid` at `modseq`.
    pub(crate) fn at(modseq: u64, uid: u32) -> Self {
        Self { modseq, uid }
    }

    /// The MODSEQ it is at.
    pub fn modseq(self) -> u64 {
        self.modseq
    }

    /// The highest MODSEQ whose changes all come before this place.
    pub fn complete_modseq(self) -> u64 {
        if self.uid == u32::MAX {
            self.modseq
        } else {
            self.modseq.saturating_sub(1)
        }
    }

    /// The parameters of the page that comes next. A client chose the MODSEQ,
    /// which may be above any there is.
    pub(crate) fn page_of(self, mailbox: MailboxId) -> (i64, i64, u32, i64) {
        let modseq = i64::try_from(self.modseq).unwrap_or(i64::MAX);
        (number(mailbox), modseq, self.uid, PAGE)
    }
}

impl From<&VanishedUid> for ChangePosition {
    fn from(vanished: &VanishedUid) -> Self {
        Self {
            modseq: vanished.modseq,
            uid: vanished.uid,
        }
    }
}

pub(crate) fn mailbox(row: &Row<'_>) -> rusqlite::Result<Mailbox> {
    let role: Option<String> = row.get(2)?;
    Ok(Mailbox {
        id: id_at(row, 0)?,
        name: MailboxName::from_stored(row.get(1)?),
        role: role.and_then(|role| {
            let mut roles = MailboxRole::ALL.into_iter();
            roles.find(|known| known.as_str() == role)
        }),
        uid_validity: row.get(3)?,
        uid_next: row.get(4)?,
        highest_modseq: row.get::<_, i64>(5)?.cast_unsigned(),
        subscribed: row.get(6)?,
    })
}

pub(crate) const MAILBOX: &str = "SELECT id, name, role, uid_validity, uid_next, highest_modseq,
            NOT EXISTS (SELECT 1 FROM unsubscribed WHERE mailbox_id = id)
     FROM mailboxes";

/// The columns [`MessageFlags`](crate::MessageFlags) reads. No keyword holds a
/// space, so one separates them.
macro_rules! membership_columns {
    () => {
        "SELECT uid, message_id, modseq, deleted, memberships.received_at, size,
                (SELECT group_concat(keyword, ' ') FROM keywords
                 WHERE keywords.message_id = memberships.message_id)
         FROM memberships CROSS JOIN messages ON id = message_id"
    };
}

#[cfg(any(test, feature = "test-families"))]
pub(crate) use membership_columns;

pub(crate) const CHANGED: &str = concat!(
    membership_columns!(),
    " WHERE mailbox_id = ?1 AND (modseq, uid) > (?2, ?3) ORDER BY modseq, uid LIMIT ?4"
);
pub(crate) const VANISHED: &str = "SELECT uid, modseq FROM vanished
     WHERE mailbox_id = ?1 AND (modseq, uid) > (?2, ?3) ORDER BY modseq, uid LIMIT ?4";

/// The most rows a page has.
pub(crate) const PAGE: i64 = MAIL_PAGE_MESSAGES_MAX as i64;

pub(crate) fn vanished(
    connection: &Connection,
    mailbox: MailboxId,
    after: ChangePosition,
) -> rusqlite::Result<Vec<VanishedUid>> {
    connection
        .prepare(VANISHED)?
        .query_map(after.page_of(mailbox), |row| {
            Ok(VanishedUid {
                uid: row.get(0)?,
                modseq: row.get::<_, i64>(1)?.cast_unsigned(),
            })
        })?
        .collect()
}

impl Store {
    /// The bytes of the messages of `account`, each counted once whatever the
    /// Mailboxes it is in.
    pub async fn mail_usage(&self, account: AccountId) -> Result<u64, StoreError> {
        self.read(DatabaseName::Account(account), |connection| {
            let snapshot = connection.unchecked_transaction()?;
            let counted: Option<i64> = snapshot
                .query_row("SELECT bytes FROM mail_usage", [], |row| row.get(0))
                .optional()?;
            let bytes = match counted {
                Some(bytes) => bytes,
                // No op changed it since the build that counts it.
                None => snapshot.query_row(
                    "SELECT coalesce(sum(size), 0) FROM messages",
                    [],
                    |row| row.get(0),
                )?,
            };
            Ok(bytes.cast_unsigned())
        })
        .await
    }
}
