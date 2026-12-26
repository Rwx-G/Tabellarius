//! What the ops of the mailbox family have in common: how their `prepare`
//! finds Mailboxes and gives UIDs, how their `apply` records what changed,
//! and the tables that changes other than a delivery need.

use std::collections::{BTreeMap, BTreeSet};

use tabellarius_types::id::{AllocatedId, MailboxId, MessageId, ThreadId};
use tabellarius_types::lifecycle::{DeletionHook, Lifecycle, PersonalData, Retention};
use tabellarius_types::limits::{CHANGE_LOG_RETENTION, MAIL_OP_MESSAGES_MAX};

use crate::deliver_message::{mail, op_logged};
use crate::lifecycle::TableLifecycle;
use crate::mailbox::{MailboxError, MailboxRole};
use crate::ops::{DatabaseKind, Table};
use crate::tx::{Prepare, Tx};

pub(crate) fn number(id: impl AllocatedId) -> i64 {
    id.allocated().get().cast_signed()
}

pub(crate) fn id_at<Id: AllocatedId>(
    row: &rusqlite::Row<'_>,
    index: usize,
) -> rusqlite::Result<Id> {
    row.get::<_, i64>(index).and_then(|value| {
        std::num::NonZeroU64::new(value.cast_unsigned())
            .map(Id::from_allocated)
            .ok_or(rusqlite::Error::IntegralValueOutOfRange(index, value))
    })
}

/// A Mailbox as a `prepare` finds it.
pub(crate) struct FoundMailbox {
    pub(crate) id: MailboxId,
    pub(crate) name: String,
    role: Option<String>,
    uid_next: u32,
    pub(crate) highest_modseq: u64,
}

const FOUND_COLUMNS: &str = "SELECT id, name, role, uid_next, highest_modseq FROM mailboxes";

impl FoundMailbox {
    fn read(row: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            id: id_at(row, 0)?,
            name: row.get(1)?,
            role: row.get(2)?,
            uid_next: row.get(3)?,
            highest_modseq: row.get::<_, i64>(4)?.cast_unsigned(),
        })
    }

    /// The Mailbox `id`, which a caller named earlier and may be gone.
    pub(crate) fn find(prepare: &Prepare<'_>, id: MailboxId) -> Result<Self, MailboxError> {
        let sql = format!("{FOUND_COLUMNS} WHERE id = ?1");
        prepare
            .query_optional(&sql, [number(id)], Self::read)?
            .ok_or(MailboxError::NoSuchMailbox { mailbox: id })
    }

    /// The one Mailbox of `role`, which every account has.
    pub(crate) fn of_role(prepare: &Prepare<'_>, role: MailboxRole) -> Result<Self, MailboxError> {
        let sql = format!("{FOUND_COLUMNS} WHERE role = ?1");
        prepare
            .query_optional(&sql, [role.as_str()], Self::read)?
            .ok_or(MailboxError::NoMailboxes)
    }

    pub(crate) fn role(&self) -> Option<&str> {
        self.role.as_deref()
    }

    pub(crate) fn has_a_role(&self) -> bool {
        self.role.is_some()
    }

    pub(crate) fn is(&self, role: MailboxRole) -> bool {
        self.role.as_deref() == Some(role.as_str())
    }

    /// The UIDs the next `count` messages get here, in order. The last value
    /// stays the next UID of a full Mailbox: giving it would leave none to
    /// announce.
    pub(crate) fn next_uids(&self, count: usize) -> Result<std::ops::Range<u32>, MailboxError> {
        let end = u32::try_from(count)
            .ok()
            .and_then(|count| self.uid_next.checked_add(count))
            .ok_or(MailboxError::UidsExhausted)?;
        Ok(self.uid_next..end)
    }
}

/// The messages one op is about, each named once and in the order of their
/// UIDs, which a client expects the new ones to follow.
pub(crate) fn distinct(mut uids: Vec<u32>) -> Result<Vec<u32>, MailboxError> {
    uids.sort_unstable();
    uids.dedup();
    if uids.len() > MAIL_OP_MESSAGES_MAX {
        return Err(MailboxError::TooManyMessages);
    }
    Ok(uids)
}

/// The types of object the change log names, as JMAP calls them (RFC 8621).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum ObjectType {
    Email,
    Thread,
    Mailbox,
}

impl ObjectType {
    const fn as_str(self) -> &'static str {
        match self {
            ObjectType::Email => "Email",
            ObjectType::Thread => "Thread",
            ObjectType::Mailbox => "Mailbox",
        }
    }
}

/// What happened to an object, in the words of RFC 8620 (section 5.2). The
/// last one that happened in an op is the one it logs.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Change {
    Updated,
    Created,
    Destroyed,
}

impl Change {
    const fn as_str(self) -> &'static str {
        match self {
            Change::Updated => "updated",
            Change::Created => "created",
            Change::Destroyed => "destroyed",
        }
    }
}

/// What one op changes, written once at its end: an object changed twice has
/// one entry in the change log. Every Mailbox whose memberships changed gets
/// the MODSEQ of the op and an entry, so whoever reads either misses nothing.
pub(crate) struct Changes {
    modseq: i64,
    changed_at_unix_ms: i64,
    entries: BTreeMap<(ObjectType, i64), Change>,
    mailboxes: BTreeSet<i64>,
}

impl Changes {
    pub(crate) fn new(modseq: u64, changed_at_unix_ms: i64) -> Self {
        Self {
            modseq: modseq.cast_signed(),
            changed_at_unix_ms,
            entries: BTreeMap::new(),
            mailboxes: BTreeSet::new(),
        }
    }

    pub(crate) fn modseq(&self) -> i64 {
        self.modseq
    }

    pub(crate) fn changed_at_unix_ms(&self) -> i64 {
        self.changed_at_unix_ms
    }

    fn note(&mut self, kind: ObjectType, id: i64, change: Change) {
        let noted = self.entries.entry((kind, id)).or_insert(change);
        *noted = change.max(*noted);
    }

    pub(crate) fn message(&mut self, id: MessageId, change: Change) {
        self.note(ObjectType::Email, number(id), change);
    }

    pub(crate) fn thread(&mut self, id: ThreadId, change: Change) {
        self.note(ObjectType::Thread, number(id), change);
    }

    /// The Mailbox itself changed, not its messages.
    pub(crate) fn mailbox(&mut self, id: MailboxId, change: Change) {
        self.note(ObjectType::Mailbox, number(id), change);
    }

    /// A membership of the Mailbox came, went or changed.
    pub(crate) fn memberships_of(&mut self, id: MailboxId) {
        self.mailboxes.insert(number(id));
        self.mailbox(id, Change::Updated);
    }

    pub(crate) fn write(self, tx: &Tx<'_>) -> Result<(), MailboxError> {
        for mailbox in self.mailboxes {
            tx.execute(
                "UPDATE mailboxes SET highest_modseq = ?2 WHERE id = ?1",
                (mailbox, self.modseq),
            )?;
        }
        let mut insert = tx.statement(
            "INSERT INTO changelog (seq, type, object_id, change, changed_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
        )?;
        for ((kind, object), change) in self.entries {
            insert.execute((
                self.modseq,
                kind.as_str(),
                object,
                change.as_str(),
                self.changed_at_unix_ms,
            ))?;
        }
        Ok(())
    }
}

/// Puts messages in a Mailbox under UIDs its `prepare` gave.
pub(crate) struct Additions<'tx> {
    insert: crate::tx::Statement<'tx>,
    mailbox: MailboxId,
    last_uid: Option<u32>,
}

impl<'tx> Additions<'tx> {
    pub(crate) fn new(tx: &'tx Tx<'_>, mailbox: MailboxId) -> Result<Self, MailboxError> {
        let insert = tx.statement(
            "INSERT INTO memberships (mailbox_id, uid, message_id, modseq, received_at, deleted)
             SELECT ?1, ?2, id, ?3, received_at, ?4 FROM messages WHERE id = ?5",
        )?;
        Ok(Self {
            insert,
            mailbox,
            last_uid: None,
        })
    }

    pub(crate) fn add(
        &mut self,
        message: MessageId,
        uid: u32,
        deleted: bool,
        changes: &mut Changes,
    ) -> Result<(), MailboxError> {
        self.insert.execute((
            number(self.mailbox),
            uid,
            changes.modseq(),
            deleted,
            number(message),
        ))?;
        self.last_uid = self.last_uid.max(Some(uid));
        changes.memberships_of(self.mailbox);
        Ok(())
    }

    /// Records that the UIDs were given.
    pub(crate) fn finish(self, tx: &Tx<'_>) -> Result<(), MailboxError> {
        if let Some(last) = self.last_uid {
            tx.execute(
                "UPDATE mailboxes SET uid_next = ?2 + 1 WHERE id = ?1",
                (number(self.mailbox), last),
            )?;
        }
        Ok(())
    }
}

/// Takes memberships out of a Mailbox, which remembers their UIDs.
pub(crate) struct Departures<'tx> {
    delete: crate::tx::Statement<'tx>,
    remember: crate::tx::Statement<'tx>,
    mailbox: MailboxId,
}

impl<'tx> Departures<'tx> {
    pub(crate) fn new(tx: &'tx Tx<'_>, mailbox: MailboxId) -> Result<Self, MailboxError> {
        Ok(Self {
            delete: tx.statement("DELETE FROM memberships WHERE mailbox_id = ?1 AND uid = ?2")?,
            remember: tx.statement(
                "INSERT INTO vanished (mailbox_id, uid, modseq, vanished_at)
                 VALUES (?1, ?2, ?3, ?4)",
            )?,
            mailbox,
        })
    }

    pub(crate) fn take(&mut self, uid: u32, changes: &mut Changes) -> Result<(), MailboxError> {
        let mailbox = number(self.mailbox);
        self.delete.execute((mailbox, uid))?;
        let vanished = (mailbox, uid, changes.modseq(), changes.changed_at_unix_ms());
        self.remember.execute(vanished)?;
        changes.memberships_of(self.mailbox);
        Ok(())
    }
}

/// Counts `by` more bytes of messages, once their rows are there or gone. The
/// first change in an account that older builds wrote counts every message.
pub(crate) fn change_usage(tx: &Tx<'_>, by: i64) -> Result<(), MailboxError> {
    if tx.execute("UPDATE mail_usage SET bytes = bytes + ?1", [by])? == 0 {
        tx.execute(
            "INSERT INTO mail_usage (id, bytes) SELECT 1, coalesce(sum(size), 0) FROM messages",
            [],
        )?;
    }
    Ok(())
}

/// Notes that a client saved a draft in the Drafts Mailbox, under `uid`.
pub(crate) fn note_draft_save(
    tx: &Tx<'_>,
    mailbox: MailboxId,
    uid: u32,
    changes: &Changes,
) -> Result<(), MailboxError> {
    tx.execute(
        "INSERT INTO draft_saves (mailbox_id, uid, saved_at) VALUES (?1, ?2, ?3)
         ON CONFLICT (mailbox_id)
         DO UPDATE SET uid = excluded.uid, saved_at = excluded.saved_at",
        (number(mailbox), uid, changes.changed_at_unix_ms()),
    )?;
    Ok(())
}

const VANISHED: &str = "vanished";
const DRAFT_SAVES: &str = "draft_saves";
const MAIL_USAGE: &str = "mail_usage";
const UNSUBSCRIBED: &str = "unsubscribed";

pub(crate) const TABLES: [Table; 4] = [
    // The UIDs a Mailbox no longer has. They go with it.
    Table {
        name: VANISHED,
        database: DatabaseKind::Account,
        schema: "CREATE TABLE vanished (
                     mailbox_id INTEGER NOT NULL REFERENCES mailboxes (id),
                     uid INTEGER NOT NULL CHECK (uid BETWEEN 1 AND 4294967295),
                     modseq INTEGER NOT NULL CHECK (modseq > 0),
                     vanished_at INTEGER NOT NULL,
                     PRIMARY KEY (mailbox_id, uid)
                 ) STRICT, WITHOUT ROWID;
                 CREATE INDEX vanished_by_modseq ON vanished (mailbox_id, modseq);",
        keyed_hash: None,
    },
    // The latest save of a draft, by the UID it got in the Drafts Mailbox,
    // until a draft is removed there: it replaces one draft at most.
    Table {
        name: DRAFT_SAVES,
        database: DatabaseKind::Account,
        schema: "CREATE TABLE draft_saves (
                     mailbox_id INTEGER PRIMARY KEY REFERENCES mailboxes (id),
                     uid INTEGER NOT NULL CHECK (uid BETWEEN 1 AND 4294967295),
                     saved_at INTEGER NOT NULL
                 ) STRICT;",
        keyed_hash: None,
    },
    // One row, the sum of the sizes of the messages, each once whatever the
    // Mailboxes it is in. There is none until an op changes it.
    Table {
        name: MAIL_USAGE,
        database: DatabaseKind::Account,
        schema: "CREATE TABLE mail_usage (
                     id INTEGER PRIMARY KEY CHECK (id = 1),
                     bytes INTEGER NOT NULL CHECK (bytes >= 0)
                 ) STRICT;",
        keyed_hash: None,
    },
    // The absence of a row is the subscription a Mailbox starts with.
    Table {
        name: UNSUBSCRIBED,
        database: DatabaseKind::Account,
        schema: "CREATE TABLE unsubscribed (
                     mailbox_id INTEGER PRIMARY KEY REFERENCES mailboxes (id)
                 ) STRICT;",
        keyed_hash: None,
    },
];

pub(crate) const LIFECYCLE: [TableLifecycle; 4] = [
    op_logged(
        VANISHED,
        Lifecycle {
            personal_data: PersonalData::Metadata,
            retention: Retention::Fixed(CHANGE_LOG_RETENTION),
            deletion: &[
                DeletionHook::RetentionPrune,
                DeletionHook::OwningOp,
                DeletionHook::AccountDestruction,
            ],
        },
        Some("the ops that removed messages from a Mailbox, by their ids and UIDs"),
    ),
    op_logged(
        DRAFT_SAVES,
        mail(PersonalData::Metadata),
        Some("the ops that saved and removed drafts, with their time"),
    ),
    op_logged(
        MAIL_USAGE,
        mail(PersonalData::Metadata),
        Some("the ops that added and destroyed messages, with the size of the added ones"),
    ),
    op_logged(
        UNSUBSCRIBED,
        mail(PersonalData::Metadata),
        Some("the ops that changed the subscription of a deleted Mailbox"),
    ),
];
