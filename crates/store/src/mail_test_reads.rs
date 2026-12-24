//! Reads of the whole state of the mail, for tests to hold against what the
//! reads of a session say. Nothing else needs them.

use std::collections::BTreeSet;
use std::ops::RangeInclusive;

use rusqlite::Row;
use tabellarius_types::id::{AccountId, MailboxId, MessageId};

use crate::Store;
use crate::database::DatabaseName;
use crate::error::StoreError;
use crate::keyword::Keyword;
use crate::mail_change::{id_at, number};
use crate::mail_reads::{
    ChangePosition, MAILBOX, Mailbox, PAGE, VanishedUid, mailbox, membership_columns, vanished,
};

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

pub(crate) const BY_UID: &str = concat!(
    membership_columns!(),
    " WHERE mailbox_id = ?1 AND uid BETWEEN ?2 AND ?3 ORDER BY uid LIMIT ?4"
);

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

    /// The messages of a Mailbox whose UIDs are in `uids`, in their order: a
    /// page of them. The caller goes on from the UID after the last one until
    /// it gets none.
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

    /// The UIDs that left a Mailbox past `after`, in the order they left: a
    /// page of them, and the caller goes on from the last one until it gets
    /// none. What left long ago is no longer recorded, and only
    /// [`Store::departed`] says so.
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
}
