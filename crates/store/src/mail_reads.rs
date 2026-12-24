//! What a session reads of the mail of an account: its Mailboxes, the
//! messages in one with their flags, what changed there since a MODSEQ, and
//! how much there is.

use std::collections::BTreeSet;
use std::ops::RangeInclusive;

use rusqlite::{Connection, OptionalExtension, Row};
use tabellarius_types::id::{AccountId, MailboxId, MessageId};
use tabellarius_types::limits::MAIL_PAGE_MESSAGES_MAX;

use crate::Store;
use crate::database::DatabaseName;
use crate::error::StoreError;
use crate::keyword::Keyword;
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

/// How many messages a Mailbox has.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct MailboxCounts {
    /// All of them.
    pub messages: u32,
    /// Those without `$seen`.
    pub unseen: u32,
    /// Those marked `\Deleted`.
    pub deleted: u32,
    /// The sum of their sizes, in bytes.
    pub bytes: u64,
}

/// A message in a Mailbox.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Membership {
    /// Its UID there.
    pub uid: u32,
    /// The message.
    pub message: MessageId,
    /// The MODSEQ of the latest change of its flags.
    pub modseq: u64,
    /// Whether it is marked `\Deleted` there.
    pub deleted: bool,
    /// When the server received it (UTC Unix milliseconds).
    pub received_at_unix_ms: i64,
    /// Its size, in bytes.
    pub size: u64,
    /// Its other flags.
    pub keywords: BTreeSet<Keyword>,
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

impl From<&Membership> for ChangePosition {
    fn from(membership: &Membership) -> Self {
        Self {
            modseq: membership.modseq,
            uid: membership.uid,
        }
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

/// Reads the memberships of one Mailbox, and one row of two tables for each.
pub(crate) const COUNTS: &str = "SELECT count(*),
            coalesce(sum(NOT EXISTS (SELECT 1 FROM keywords
                                     WHERE keywords.message_id = memberships.message_id
                                       AND keyword = ?2)), 0),
            coalesce(sum(deleted), 0),
            coalesce(sum((SELECT size FROM messages WHERE id = message_id)), 0)
     FROM memberships WHERE mailbox_id = ?1";

fn counts(connection: &Connection, mailbox: MailboxId) -> rusqlite::Result<MailboxCounts> {
    let mut statement = connection.prepare(COUNTS)?;
    statement.query_row((number(mailbox), Keyword::SEEN.as_str()), |row| {
        Ok(MailboxCounts {
            messages: row.get(0)?,
            unseen: row.get(1)?,
            deleted: row.get(2)?,
            bytes: row.get::<_, i64>(3)?.cast_unsigned(),
        })
    })
}

/// No keyword holds a space, so one separates them.
macro_rules! membership_columns {
    () => {
        "SELECT uid, message_id, modseq, deleted, memberships.received_at, size,
                (SELECT group_concat(keyword, ' ') FROM keywords
                 WHERE keywords.message_id = memberships.message_id)
         FROM memberships CROSS JOIN messages ON id = message_id"
    };
}

pub(crate) const BY_UID: &str = concat!(
    membership_columns!(),
    " WHERE mailbox_id = ?1 AND uid BETWEEN ?2 AND ?3 ORDER BY uid LIMIT ?4"
);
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

fn membership(row: &Row<'_>) -> rusqlite::Result<Membership> {
    let keywords: Option<String> = row.get(6)?;
    let keywords = keywords.unwrap_or_default();
    Ok(Membership {
        uid: row.get(0)?,
        message: id_at(row, 1)?,
        modseq: row.get::<_, i64>(2)?.cast_unsigned(),
        deleted: row.get(3)?,
        received_at_unix_ms: row.get(4)?,
        size: row.get::<_, i64>(5)?.cast_unsigned(),
        keywords: keywords
            .split_ascii_whitespace()
            .map(|keyword| Keyword::from_stored(keyword.to_owned()))
            .collect(),
    })
}

impl Store {
    /// Every Mailbox of `account`, in the order of their names.
    pub async fn mailboxes(&self, account: AccountId) -> Result<Vec<Mailbox>, StoreError> {
        self.read(DatabaseName::Account(account), |connection| {
            connection
                .prepare(&format!("{MAILBOX} ORDER BY name"))?
                .query_map([], mailbox)?
                .collect()
        })
        .await
    }

    /// Every Mailbox of `account` with its counts, all of one moment. It
    /// reads every message of the account, so a list that shows no count is
    /// for [`Store::mailboxes`].
    pub async fn mailboxes_with_counts(
        &self,
        account: AccountId,
    ) -> Result<Vec<(Mailbox, MailboxCounts)>, StoreError> {
        self.read(DatabaseName::Account(account), |connection| {
            let snapshot = connection.unchecked_transaction()?;
            let mailboxes: Vec<Mailbox> = snapshot
                .prepare(&format!("{MAILBOX} ORDER BY name"))?
                .query_map([], mailbox)?
                .collect::<Result<_, _>>()?;
            let with_counts = |mailbox: Mailbox| {
                let counts = counts(&snapshot, mailbox.id)?;
                Ok((mailbox, counts))
            };
            mailboxes.into_iter().map(with_counts).collect()
        })
        .await
    }

    /// Mailbox `id` of `account` with its counts, of one moment, or `None`
    /// when there is no such Mailbox.
    pub async fn mailbox_with_counts(
        &self,
        account: AccountId,
        id: MailboxId,
    ) -> Result<Option<(Mailbox, MailboxCounts)>, StoreError> {
        self.read(DatabaseName::Account(account), move |connection| {
            let snapshot = connection.unchecked_transaction()?;
            let found = snapshot
                .query_row(&format!("{MAILBOX} WHERE id = ?1"), [number(id)], mailbox)
                .optional()?;
            found
                .map(|mailbox| Ok((mailbox, counts(&snapshot, id)?)))
                .transpose()
        })
        .await
    }

    /// The messages of a Mailbox whose UIDs are in `uids`, in their order: at
    /// most [`MAIL_PAGE_MESSAGES_MAX`]. The caller goes on from the UID after
    /// the last one until it gets none.
    pub async fn memberships(
        &self,
        account: AccountId,
        mailbox: MailboxId,
        uids: RangeInclusive<u32>,
    ) -> Result<Vec<Membership>, StoreError> {
        let (first, last) = uids.into_inner();
        self.read(DatabaseName::Account(account), move |connection| {
            connection
                .prepare(BY_UID)?
                .query_map((number(mailbox), first, last, PAGE), membership)?
                .collect()
        })
        .await
    }

    /// The messages of a Mailbox that came or changed past `after`, in the
    /// order of their changes: at most [`MAIL_PAGE_MESSAGES_MAX`]. The caller
    /// goes on from the last one until it gets none, and reads
    /// [`Store::vanished`] next: a message that left meanwhile is there, and
    /// one that changed meanwhile comes again.
    pub async fn changed(
        &self,
        account: AccountId,
        mailbox: MailboxId,
        after: ChangePosition,
    ) -> Result<Vec<Membership>, StoreError> {
        let from = after.page_of(mailbox);
        self.read(DatabaseName::Account(account), move |connection| {
            connection
                .prepare(CHANGED)?
                .query_map(from, membership)?
                .collect()
        })
        .await
    }

    /// The UIDs that left a Mailbox past `after`, in the order they left: at
    /// most [`MAIL_PAGE_MESSAGES_MAX`], as for [`Store::changed`]. What left
    /// long ago is no longer recorded, and only [`Store::departed`] says so.
    pub async fn vanished(
        &self,
        account: AccountId,
        mailbox: MailboxId,
        after: ChangePosition,
    ) -> Result<Vec<VanishedUid>, StoreError> {
        self.read(DatabaseName::Account(account), move |connection| {
            vanished(connection, mailbox, after)
        })
        .await
    }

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
