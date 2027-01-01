//! `PruneChanges`, the op that forgets what changed long ago: the UIDs that
//! left a Mailbox, and the entries of the change log. Where a record was
//! removed, a floor says from where the records are whole again: below it
//! they tell nothing, and at it or above they tell all.
//!
//! The floors are in tables of their own, not in columns of `mailboxes`: a
//! database an older build made gets the tables it lacks, never a column.

use rusqlite::OptionalExtension;
use serde::{Deserialize, Serialize};
use tabellarius_types::actor::{Actor, Origin, Principal};
use tabellarius_types::clock::milliseconds;
use tabellarius_types::id::{AccountId, AllocatedId, MailboxId};
use tabellarius_types::lifecycle::Lifecycle;
use tabellarius_types::limits::{CHANGE_LOG_RETENTION, CHANGE_RECORDS_PER_PRUNE};

use crate::Store;
use crate::database::DatabaseName;
use crate::deliver_message::op_logged;
use crate::error::StoreError;
use crate::lifecycle::TableLifecycle;
use crate::mail_change::{id_at, number};
use crate::mailbox::{MailboxError, MailboxFamily, MailboxOp};
use crate::ops::{DatabaseKind, Table};
use crate::rounds::Rounds;
use crate::stage::Stage;
use crate::tx::{Prepare, Tx};
use crate::writer::Batch;

/// Removes the records of changes made before a time, up to a position.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct PruneChanges(Stage<Slice, Slice>);

/// The old records one op removes. One below a position that is not old, as
/// after a clock that went back, stays until it is.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Slice {
    cutoff_unix_ms: i64,
    /// The position of the last entry of the change log that goes.
    changelog_through: Option<u64>,
    /// The Mailboxes, each with the MODSEQ of the last record that goes.
    mailboxes: Vec<(MailboxId, u64)>,
}

impl PruneChanges {
    /// The Mailboxes may have gone since the slice was read.
    pub(crate) fn prepare(self, prepare: &mut Prepare<'_>) -> Result<Self, MailboxError> {
        let mut slice = self.0.asked()?;
        let mut mailbox = prepare.statement("SELECT 1 FROM mailboxes WHERE id = ?1")?;
        let mut left = Vec::with_capacity(slice.mailboxes.len());
        for (id, through) in slice.mailboxes {
            let is_there = mailbox.query_optional([number(id)], |_| Ok(()))?;
            if is_there.is_some() {
                left.push((id, through));
            }
        }
        slice.mailboxes = left;
        Ok(Self(Stage::Prepared(slice)))
    }

    /// It is no change of the mail: no MODSEQ moves and nothing is logged.
    pub(crate) fn apply(&self, tx: &Tx<'_>) -> Result<(), MailboxError> {
        let Slice {
            cutoff_unix_ms,
            changelog_through,
            mailboxes,
        } = self.0.prepared()?;
        let mut forget = tx.statement(FORGET_VANISHED)?;
        let mut raise = tx.statement(
            "INSERT INTO mailbox_floors (mailbox_id, vanished_floor) VALUES (?1, ?2)
             ON CONFLICT (mailbox_id)
             DO UPDATE SET vanished_floor = max(vanished_floor, excluded.vanished_floor)",
        )?;
        for &(mailbox, through) in mailboxes {
            let (mailbox, through) = (number(mailbox), through.cast_signed());
            forget.execute((mailbox, through, cutoff_unix_ms))?;
            raise.execute((mailbox, through))?;
        }
        if let Some(through) = changelog_through {
            let through = through.cast_signed();
            tx.execute(FORGET_CHANGELOG, (through, cutoff_unix_ms))?;
            tx.execute(
                "INSERT INTO changelog_floor (id, seq) VALUES (1, ?1)
                 ON CONFLICT (id) DO UPDATE SET seq = max(seq, excluded.seq)",
                [through],
            )?;
        }
        Ok(())
    }

    pub(crate) fn golden_sample() -> Self {
        let first = MailboxId::from_allocated(std::num::NonZeroU64::MIN);
        Self(Stage::Prepared(Slice {
            cutoff_unix_ms: 1_796_515_200_000,
            changelog_through: Some(9),
            mailboxes: vec![(first, 8)],
        }))
    }
}

/// The next old records of an account: none once all are gone.
fn next_slice(
    connection: &rusqlite::Connection,
    cutoff_unix_ms: i64,
) -> rusqlite::Result<Option<Slice>> {
    let snapshot = connection.unchecked_transaction()?;
    let from = (cutoff_unix_ms, CHANGE_RECORDS_PER_PRUNE);
    let mut mailboxes: Vec<(MailboxId, u64)> = Vec::new();
    let mut old_records = snapshot.prepare(OLD_VANISHED)?;
    let mut rows = old_records.query(from)?;
    while let Some(row) = rows.next()? {
        let (mailbox, modseq) = (id_at(row, 0)?, row.get::<_, i64>(1)?.cast_unsigned());
        match mailboxes.last_mut() {
            Some((last, through)) if *last == mailbox => *through = modseq,
            _ => mailboxes.push((mailbox, modseq)),
        }
    }
    let changelog_through: Option<i64> =
        snapshot.query_row(OLD_CHANGELOG, from, |row| row.get(0))?;
    let slice = Slice {
        cutoff_unix_ms,
        changelog_through: changelog_through.map(i64::cast_unsigned),
        mailboxes,
    };
    Ok((slice.changelog_through.is_some() || !slice.mailboxes.is_empty()).then_some(slice))
}

impl Store {
    /// Removes the records of the changes `account` made more than
    /// [`CHANGE_LOG_RETENTION`] before `now_unix_ms`, an op for each slice of
    /// them. It is no use of the account, which still closes once idle. One
    /// whose database is not there yet has nothing to prune.
    pub async fn prune_changes(
        &self,
        account: AccountId,
        now_unix_ms: i64,
    ) -> Result<(), StoreError> {
        if !self.is_account_stored(account).await? {
            return Ok(());
        }
        let retention = milliseconds(CHANGE_LOG_RETENTION);
        let cutoff_unix_ms = now_unix_ms.saturating_sub(retention);
        let name = DatabaseName::Account(account);
        let mut rounds = Rounds::default();
        loop {
            let database = self.database_counted(name, false).await?;
            let next =
                move |connection: &rusqlite::Connection| next_slice(connection, cutoff_unix_ms);
            let Some(slice) = self.read_uncounted(database, next).await? else {
                return Ok(());
            };
            rounds.begin(slice.clone())?;
            let op = MailboxOp::PruneChanges(PruneChanges(Stage::Asked(slice)));
            let mut batch = Batch::new(Actor::new(Principal::System), Origin::System, now_unix_ms);
            batch.push::<MailboxFamily>(op);
            self.submit_counted(name, batch, false).await?;
        }
    }

    /// The op that forgets the oldest records of what left `mailbox`, before
    /// its deletion forgets the rest: none once that is less than an op may
    /// take. They need not be old, since the Mailbox is to be gone; a client
    /// that has it open is told what left it all the same, by what is there.
    pub async fn next_records_to_forget(
        &self,
        account: AccountId,
        mailbox: MailboxId,
    ) -> Result<Option<MailboxOp>, StoreError> {
        let last = (number(mailbox), CHANGE_RECORDS_PER_PRUNE - 1);
        let through: Option<i64> = self
            .read(DatabaseName::Account(account), move |connection| {
                let mut statement = connection.prepare(LAST_OF_A_SLICE)?;
                statement.query_row(last, |row| row.get(0)).optional()
            })
            .await?;
        Ok(through.map(|through| {
            MailboxOp::PruneChanges(PruneChanges(Stage::Asked(Slice {
                cutoff_unix_ms: i64::MAX,
                changelog_through: None,
                mailboxes: vec![(mailbox, through.cast_unsigned())],
            })))
        }))
    }
}

/// These two read every record that is kept, once a day.
const OLD_VANISHED: &str = "SELECT mailbox_id, modseq FROM vanished
     WHERE vanished_at < ?1 ORDER BY mailbox_id, modseq LIMIT ?2";
const OLD_CHANGELOG: &str = "SELECT max(seq) FROM
     (SELECT seq FROM changelog WHERE changed_at < ?1 ORDER BY seq LIMIT ?2)";
pub(crate) const LAST_OF_A_SLICE: &str =
    "SELECT modseq FROM vanished WHERE mailbox_id = ?1 ORDER BY modseq LIMIT 1 OFFSET ?2";
pub(crate) const FORGET_VANISHED: &str =
    "DELETE FROM vanished WHERE mailbox_id = ?1 AND modseq <= ?2 AND vanished_at < ?3";
pub(crate) const FORGET_CHANGELOG: &str =
    "DELETE FROM changelog WHERE seq <= ?1 AND changed_at < ?2";
pub(crate) const FORGET_FLOORS: &str = "DELETE FROM mailbox_floors WHERE mailbox_id = ?1";

const MAILBOX_FLOORS: &str = "mailbox_floors";
const CHANGELOG_FLOOR: &str = "changelog_floor";

pub(crate) const TABLES: [Table; 2] = [
    // From where the records of `vanished` are whole: the highest MODSEQ that
    // was pruned, and the one below which an import knows nothing of what
    // left. No row is a Mailbox where neither happened.
    Table {
        name: MAILBOX_FLOORS,
        database: DatabaseKind::Account,
        schema: "CREATE TABLE mailbox_floors (
                     mailbox_id INTEGER PRIMARY KEY REFERENCES mailboxes (id),
                     vanished_floor INTEGER NOT NULL DEFAULT 0 CHECK (vanished_floor >= 0),
                     import_modseq INTEGER NOT NULL DEFAULT 0 CHECK (import_modseq >= 0)
                 ) STRICT;",
        keyed_hash: None,
    },
    // One row, once entries were pruned: the highest position that was, below
    // which a state string of JMAP is too old to be answered.
    Table {
        name: CHANGELOG_FLOOR,
        database: DatabaseKind::Account,
        schema: "CREATE TABLE changelog_floor (
                     id INTEGER PRIMARY KEY CHECK (id = 1),
                     seq INTEGER NOT NULL CHECK (seq > 0)
                 ) STRICT;",
        keyed_hash: None,
    },
];

pub(crate) const LIFECYCLE: [TableLifecycle; 2] = [
    op_logged(MAILBOX_FLOORS, Lifecycle::NO_PERSONAL_DATA, None),
    op_logged(CHANGELOG_FLOOR, Lifecycle::NO_PERSONAL_DATA, None),
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MailboxRole;
    use crate::mail_test_support::{AT, Site, run};

    /// The records are read before the op runs, and a Mailbox may be deleted
    /// meanwhile: it gets no floor.
    #[test]
    fn a_mailbox_deleted_since_the_slice_was_read_is_passed_over() {
        run(async {
            let site = Site::open("prune-deleted").await;
            let work = site.create("Work").await;
            let archive = site.role(MailboxRole::Archive).await;
            let delete = MailboxOp::delete_mailbox(work);
            site.act(AT, delete).await.expect("deleted");
            let slice = Slice {
                cutoff_unix_ms: AT,
                changelog_through: Some(3),
                mailboxes: vec![(archive, 2), (work, 3)],
            };
            let prune = MailboxOp::PruneChanges(PruneChanges(Stage::Asked(slice)));
            site.act(AT, prune).await.expect("pruned");
            let floors = site.rows("SELECT mailbox_id FROM mailbox_floors").await;
            assert_eq!(floors, [[number(archive).to_string()]]);
            // Nor does a later op with less take a floor down.
            let slice = Slice {
                cutoff_unix_ms: AT,
                changelog_through: Some(2),
                mailboxes: vec![(archive, 1)],
            };
            let prune = MailboxOp::PruneChanges(PruneChanges(Stage::Asked(slice)));
            site.act(AT, prune).await.expect("pruned");
            let floors = site.rows("SELECT vanished_floor FROM mailbox_floors").await;
            assert_eq!(floors, [["2"]]);
            let floor = site.rows("SELECT seq FROM changelog_floor").await;
            assert_eq!(floor, [["3"]]);
            site.assert_replays("prune-deleted-replayed").await;
        });
    }
}
