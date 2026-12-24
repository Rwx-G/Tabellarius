//! What a client that was away is told of the messages that left a Mailbox:
//! from the records of them, or, where these no longer tell all, by naming
//! every UID that has no message.

use std::ops::RangeInclusive;

use rusqlite::{Connection, OptionalExtension};
use tabellarius_types::id::{AccountId, MailboxId};

use crate::Store;
use crate::database::DatabaseName;
use crate::error::StoreError;
use crate::mail_change::number;
use crate::mail_reads::{ChangePosition, PAGE, VanishedUid, vanished};

/// What the records tell of the messages that left a Mailbox
/// ([`Store::departed`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Departed {
    /// The next ones, in the order they left: none once all were read.
    Recorded(Vec<VanishedUid>),
    /// Some records are gone, or an import never had them: only
    /// [`Store::absent_uids`] tells which messages are not there.
    Unknown,
    /// The Mailbox was deleted, and every message left it.
    Gone,
}

/// UIDs of a Mailbox that have no message ([`Store::absent_uids`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AbsentUids {
    /// The UIDs, in ascending order; no two ranges touch.
    pub ranges: Vec<RangeInclusive<u32>>,
    /// The UID to go on from, unless this was all.
    pub next: Option<u32>,
}

impl Store {
    /// The UIDs that left a Mailbox past `after`, at most
    /// [`MAIL_PAGE_MESSAGES_MAX`](tabellarius_types::limits::MAIL_PAGE_MESSAGES_MAX), if the records of them are all there. That is
    /// judged for each page, in the same moment as it is read: a prune may
    /// come between two.
    pub async fn departed(
        &self,
        account: AccountId,
        mailbox: MailboxId,
        after: ChangePosition,
    ) -> Result<Departed, StoreError> {
        self.read(DatabaseName::Account(account), move |connection| {
            let snapshot = connection.unchecked_transaction()?;
            if uid_next(&snapshot, mailbox)?.is_none() {
                return Ok(Departed::Gone);
            }
            let floor: Option<i64> = snapshot
                .query_row(FLOOR, [number(mailbox)], |row| row.get(0))
                .optional()?;
            let floor = floor.unwrap_or_default().cast_unsigned();
            if after < ChangePosition::after_modseq(floor) {
                return Ok(Departed::Unknown);
            }
            vanished(&snapshot, mailbox, after).map(Departed::Recorded)
        })
        .await
    }

    /// The UIDs in `uids` that have no message in the Mailbox and never will
    /// again: those below its UIDNEXT. It reads a page of the messages there,
    /// however long `uids` is, and the caller goes on from
    /// [`AbsentUids::next`]. `None` is for a Mailbox that was deleted.
    ///
    /// UIDNEXT grows between two pages: a caller that announced one ends
    /// `uids` below it, or names messages its client was not told of.
    pub async fn absent_uids(
        &self,
        account: AccountId,
        mailbox: MailboxId,
        uids: RangeInclusive<u32>,
    ) -> Result<Option<AbsentUids>, StoreError> {
        self.read(DatabaseName::Account(account), move |connection| {
            let snapshot = connection.unchecked_transaction()?;
            let Some(uid_next) = uid_next(&snapshot, mailbox)? else {
                return Ok(None);
            };
            // No UID is 0.
            let first = (*uids.start()).max(1);
            let last = (*uids.end()).min(uid_next - 1);
            let present: Vec<u32> = snapshot
                .prepare(PRESENT)?
                .query_map((number(mailbox), first, last, PAGE), |row| row.get(0))?
                .collect::<Result<_, _>>()?;
            Ok(Some(absent(first..=last, &present)))
        })
        .await
    }
}

/// The UIDNEXT of a Mailbox, unless it was deleted.
fn uid_next(connection: &Connection, mailbox: MailboxId) -> rusqlite::Result<Option<u32>> {
    let sql = "SELECT uid_next FROM mailboxes WHERE id = ?1";
    let found = connection.query_row(sql, [number(mailbox)], |row| row.get(0));
    found.optional()
}

/// What `uids` has beside `present`, the first messages there. A full page of
/// them may not be all.
fn absent(uids: RangeInclusive<u32>, present: &[u32]) -> AbsentUids {
    let (first, last) = uids.into_inner();
    let mut absent = AbsentUids::default();
    let mut from = Some(first);
    for &uid in present {
        if let Some(from) = from.filter(|&from| from < uid) {
            absent.ranges.push(from..=uid - 1);
        }
        from = uid.checked_add(1);
    }
    let rest = from.filter(|&from| from <= last);
    if i64::try_from(present.len()).is_ok_and(|read| read < PAGE) {
        absent.ranges.extend(rest.map(|from| from..=last));
    } else {
        absent.next = rest;
    }
    absent
}

pub(crate) const FLOOR: &str =
    "SELECT max(vanished_floor, import_modseq) FROM mailbox_floors WHERE mailbox_id = ?1";
pub(crate) const PRESENT: &str = "SELECT uid FROM memberships
     WHERE mailbox_id = ?1 AND uid BETWEEN ?2 AND ?3 ORDER BY uid LIMIT ?4";
