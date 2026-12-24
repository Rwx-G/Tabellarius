//! What a protocol that shows a Mailbox to a client for long reads of it:
//! the list of the Mailboxes and their counts, the UIDs of one, and what
//! changes there, in slices small enough for every session to hold one.

use std::cell::RefCell;

use rusqlite::{Connection, OptionalExtension};
use tabellarius_types::id::{AccountId, MailboxId};
use tabellarius_types::limits::{
    FIRST_UNSEEN_LOOKED_AT_MAX, MAIL_OP_MESSAGES_MAX, MAIL_SLICE_ROWS_MAX, MAIL_SLICE_TEXT_BYTES,
};

use crate::Store;
use crate::database::DatabaseName;
use crate::error::StoreError;
use crate::keyword::Keyword;
use crate::mail_change::number;
use crate::mail_reads::{CHANGED, ChangePosition, MAILBOX, Mailbox, mailbox};
use crate::mailbox::MailboxRole;
use crate::mailbox_name::{MailboxName, bounds_below};

/// What tells a Mailbox from the others of its account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MailboxKey {
    /// Its id, for whoever found it before: a rename does not change it.
    Id(MailboxId),
    /// Its name, as a client gives it.
    Name(MailboxName),
}

impl MailboxKey {
    fn find(&self, connection: &Connection) -> rusqlite::Result<Option<Mailbox>> {
        let found = match self {
            Self::Id(id) => {
                let sql = format!("{MAILBOX} WHERE id = ?1");
                connection.query_row(&sql, [number(*id)], mailbox)
            }
            Self::Name(name) => {
                let sql = format!("{MAILBOX} WHERE name = ?1");
                connection.query_row(&sql, [name.as_str()], mailbox)
            }
        };
        found.optional()
    }
}

/// Declares [`StatusItem`] with the list of its values, which cannot miss one.
macro_rules! status_items {
    ($($(#[$about:meta])* $item:ident = $sql:expr,)*) => {
        /// Something to count of the messages of a Mailbox.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum StatusItem {
            $($(#[$about])* $item,)*
        }

        impl StatusItem {
            /// Every one of them.
            pub const ALL: &[Self] = &[$(Self::$item,)*];

            /// The expression that counts it over the memberships.
            const fn sql(self) -> &'static str {
                match self {
                    $(Self::$item => $sql,)*
                }
            }
        }
    };
}

status_items! {
    /// How many there are.
    Messages = "count(*)",
    /// Those without `$seen`.
    Unseen = "coalesce(sum(NOT EXISTS (SELECT 1 FROM keywords
                  WHERE keywords.message_id = memberships.message_id
                    AND keyword = ?2)), 0)",
    /// Those marked `\Deleted`.
    Deleted = "coalesce(sum(deleted), 0)",
    /// The sum of their sizes, in bytes.
    Bytes = "coalesce(sum((SELECT size FROM messages WHERE id = message_id)), 0)",
    /// The sum of the sizes of those marked `\Deleted`.
    DeletedBytes = "coalesce(sum(CASE WHEN deleted
                        THEN (SELECT size FROM messages WHERE id = message_id) END), 0)",
}

/// The items to count: each has a cost for every message, so nobody pays for
/// one that was not asked for.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Asked([bool; StatusItem::ALL.len()]);

impl Asked {
    /// Asks for `item` too.
    pub fn add(&mut self, item: StatusItem) {
        self.0[item as usize] = true;
    }

    /// Whether `item` was asked for.
    pub fn has(&self, item: StatusItem) -> bool {
        self.0[item as usize]
    }

    /// One statement for all of them: they are of one moment, and the
    /// messages are gone through once. Nothing when none is asked for.
    pub(crate) fn sql(&self) -> Option<String> {
        let asked = StatusItem::ALL.iter().filter(|item| self.has(**item));
        let columns: Vec<_> = asked.map(|item| item.sql()).collect();
        if columns.is_empty() {
            return None;
        }
        // The two values are named whatever the columns, so both can always be
        // bound.
        Some(format!(
            "SELECT {} FROM memberships WHERE mailbox_id = ?1 AND ?2 IS NOT NULL",
            columns.join(", ")
        ))
    }
}

/// What was counted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StatusCounts([Option<u64>; StatusItem::ALL.len()]);

impl StatusCounts {
    /// The count of `item`, if it was asked for.
    pub fn of(&self, item: StatusItem) -> Option<u64> {
        self.0[item as usize]
    }

    fn read(connection: &Connection, id: MailboxId, asked: &Asked) -> rusqlite::Result<Self> {
        let mut counts = Self::default();
        let Some(sql) = asked.sql() else {
            return Ok(counts);
        };
        let seen = Keyword::SEEN;
        connection.query_row(&sql, (number(id), seen.as_str()), |row| {
            let asked = StatusItem::ALL.iter().filter(|item| asked.has(**item));
            for (column, item) in asked.enumerate() {
                let count: i64 = row.get(column)?;
                counts.0[*item as usize] = Some(count.cast_unsigned());
            }
            Ok(())
        })?;
        Ok(counts)
    }
}

/// A Mailbox as it is when a session selects it, all of one moment.
#[derive(Debug)]
pub struct OpenedMailbox<R> {
    /// The Mailbox.
    pub mailbox: Mailbox,
    /// The UIDs of its messages, in order.
    pub uids: Vec<u32>,
    /// The place in `uids` of the first message without `$seen`, when it is
    /// among the first [`FIRST_UNSEEN_LOOKED_AT_MAX`].
    pub first_unseen: Option<usize>,
    /// What the caller reserved for the UIDs.
    pub room: R,
}

/// What came of opening a Mailbox.
#[derive(Debug)]
pub enum Selecting<R> {
    /// It is open.
    Opened(OpenedMailbox<R>),
    /// There is no such Mailbox.
    NotFound,
    /// The caller has no room for its UIDs, and none was read.
    NoRoom,
}

pub(crate) const MARKED: &str = "SELECT uid FROM memberships
     WHERE mailbox_id = ?1 AND uid > ?2 AND deleted = 1 ORDER BY uid LIMIT ?3";

pub(crate) const HIGHEST_UID: &str = "SELECT max(uid) FROM memberships WHERE mailbox_id = ?1";
pub(crate) const UIDS: &str = "SELECT uid FROM memberships WHERE mailbox_id = ?1 ORDER BY uid";
pub(crate) const FIRST_UNSEEN: &str = "SELECT uid FROM memberships
     WHERE mailbox_id = ?1 AND uid <= ?2
       AND NOT EXISTS (SELECT 1 FROM keywords
                       WHERE keywords.message_id = memberships.message_id AND keyword = ?3)
     ORDER BY uid LIMIT 1";

/// The flags of a message in a Mailbox.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MessageFlags {
    /// Its UID there.
    pub uid: u32,
    /// The MODSEQ of the latest change of its flags.
    pub modseq: u64,
    /// Whether it is marked `\Deleted` there.
    pub deleted: bool,
    /// Its keywords, with a space between two.
    keywords: String,
}

impl MessageFlags {
    /// Those of a row whose first columns are the UID, the message, the MODSEQ
    /// and the mark, and whose seventh has the keywords.
    pub(crate) fn read(row: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
        let keywords: Option<String> = row.get(6)?;
        Ok(Self {
            uid: row.get(0)?,
            modseq: row.get::<_, i64>(2)?.cast_unsigned(),
            deleted: row.get(3)?,
            keywords: keywords.unwrap_or_default(),
        })
    }

    /// The bytes its keywords take.
    pub(crate) fn text_len(&self) -> usize {
        self.keywords.len()
    }

    /// Its other flags, each in the form of [`Keyword`].
    pub fn keywords(&self) -> impl Iterator<Item = &str> {
        self.keywords.split_ascii_whitespace()
    }
}

impl From<&MessageFlags> for ChangePosition {
    fn from(flags: &MessageFlags) -> Self {
        Self::at(flags.modseq, flags.uid)
    }
}

/// Some of the rows that were asked for, and whether more follow.
#[derive(Debug)]
pub struct Slice<T> {
    /// At most [`MAIL_SLICE_ROWS_MAX`], and no more once their text reaches
    /// [`MAIL_SLICE_TEXT_BYTES`].
    pub rows: Vec<T>,
    /// Whether the slice was full before the rows ended.
    pub has_more: bool,
}

/// Counts what a slice holds.
struct Room {
    rows: usize,
    text: usize,
}

impl Room {
    const fn new() -> Self {
        Self {
            rows: MAIL_SLICE_ROWS_MAX,
            text: MAIL_SLICE_TEXT_BYTES,
        }
    }

    fn take(&mut self, text: usize) {
        self.rows = self.rows.saturating_sub(1);
        self.text = self.text.saturating_sub(text);
    }

    fn is_full(&self) -> bool {
        self.rows == 0 || self.text == 0
    }
}

/// A Mailbox in the list of those of an account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MailboxRow {
    /// Its id.
    pub id: MailboxId,
    /// Its name.
    pub name: MailboxName,
    /// What it is for, when it has a role.
    pub role: Option<MailboxRole>,
    /// Whether the User wants to see it in lists.
    pub subscribed: bool,
    /// Whether there are Mailboxes below it.
    pub has_children: bool,
}

pub(crate) const LISTED: &str = "SELECT id, name, role, uid_validity, uid_next, highest_modseq,
            NOT EXISTS (SELECT 1 FROM unsubscribed WHERE mailbox_id = id),
            EXISTS (SELECT 1 FROM mailboxes AS child
                    WHERE child.name > mailboxes.name || '/' AND child.name < mailboxes.name || '0')
     FROM mailboxes";

fn listed(row: &rusqlite::Row<'_>) -> rusqlite::Result<MailboxRow> {
    let has_children = row.get(7)?;
    let Mailbox {
        id,
        name,
        role,
        subscribed,
        ..
    } = mailbox(row)?;
    Ok(MailboxRow {
        id,
        name,
        role,
        subscribed,
        has_children,
    })
}

/// The Mailboxes below one, for whoever has to look at them to tell whether
/// to list it.
pub struct Below<'a> {
    connection: &'a Connection,
    parent: &'a MailboxName,
    /// The first failure, which whoever looks is not told: the read fails with
    /// it.
    failure: &'a RefCell<Option<rusqlite::Error>>,
}

impl Below<'_> {
    /// Whether one is `wanted`, at any level: the search ends with it.
    pub fn any(&self, mut wanted: impl FnMut(&MailboxRow) -> bool) -> bool {
        let mut find = || {
            let sql = format!("{LISTED} WHERE name > ?1 AND name < ?2 ORDER BY name");
            let mut statement = self.connection.prepare(&sql)?;
            let mut rows = statement.query(bounds_below(self.parent.as_str()))?;
            while let Some(row) = rows.next()? {
                if wanted(&listed(row)?) {
                    return Ok(true);
                }
            }
            Ok(false)
        };
        find().unwrap_or_else(|error| {
            self.failure.borrow_mut().get_or_insert(error);
            false
        })
    }
}

/// What becomes of a Mailbox in a list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Listed<T> {
    /// It is in the list, as `T`.
    Kept(T),
    /// It is not.
    Skipped,
    /// The list ends before it.
    Stopped,
}

impl Store {
    /// The Mailbox `key` names in `account`, if there is one.
    pub async fn mailbox(
        &self,
        account: AccountId,
        key: MailboxKey,
    ) -> Result<Option<Mailbox>, StoreError> {
        self.read(DatabaseName::Account(account), move |connection| {
            key.find(connection)
        })
        .await
    }

    /// The Mailbox `key` names in `account` as a list has it, if there is one.
    pub async fn listed_mailbox(
        &self,
        account: AccountId,
        key: MailboxKey,
    ) -> Result<Option<MailboxRow>, StoreError> {
        self.read(DatabaseName::Account(account), move |connection| {
            let row = match key {
                MailboxKey::Id(id) => {
                    let sql = format!("{LISTED} WHERE id = ?1");
                    connection.query_row(&sql, [number(id)], listed)
                }
                MailboxKey::Name(name) => {
                    let sql = format!("{LISTED} WHERE name = ?1");
                    connection.query_row(&sql, [name.as_str()], listed)
                }
            };
            row.optional()
        })
        .await
    }

    /// The Mailbox `key` names in `account`, if there is one, with the counts
    /// `asked` for and no other, of one moment.
    pub async fn mailbox_status(
        &self,
        account: AccountId,
        key: MailboxKey,
        asked: Asked,
    ) -> Result<Option<(Mailbox, StatusCounts)>, StoreError> {
        self.read(DatabaseName::Account(account), move |connection| {
            let snapshot = connection.unchecked_transaction()?;
            let Some(mailbox) = key.find(&snapshot)? else {
                return Ok(None);
            };
            let counts = StatusCounts::read(&snapshot, mailbox.id, &asked)?;
            Ok(Some((mailbox, counts)))
        })
        .await
    }

    /// Opens the Mailbox `name` of `account` for a session, which holds its
    /// UIDs. `reserve` is told how many there are before they are read, and
    /// gives nothing when there is no room for them.
    pub async fn open_mailbox<R: Send + 'static>(
        &self,
        account: AccountId,
        name: MailboxName,
        reserve: impl FnOnce(usize) -> Option<R> + Send + 'static,
    ) -> Result<Selecting<R>, StoreError> {
        self.read(DatabaseName::Account(account), move |connection| {
            let snapshot = connection.unchecked_transaction()?;
            let Some(mailbox) = MailboxKey::Name(name).find(&snapshot)? else {
                return Ok(Selecting::NotFound);
            };
            let mut asked = Asked::default();
            asked.add(StatusItem::Messages);
            let counts = StatusCounts::read(&snapshot, mailbox.id, &asked)?;
            let count = counts.of(StatusItem::Messages).unwrap_or_default();
            let count = usize::try_from(count).unwrap_or(usize::MAX);
            let Some(room) = reserve(count) else {
                return Ok(Selecting::NoRoom);
            };
            // Exactly: a vector that grows takes up to twice its room.
            let mut uids = Vec::with_capacity(count);
            for uid in snapshot
                .prepare(UIDS)?
                .query_map([number(mailbox.id)], |row| row.get::<_, u32>(0))?
            {
                uids.push(uid?);
            }
            let last_looked_at = uids
                .get(..FIRST_UNSEEN_LOOKED_AT_MAX)
                .unwrap_or(&uids)
                .last();
            let seen = Keyword::SEEN;
            let first_unseen = snapshot
                .query_row(
                    FIRST_UNSEEN,
                    (number(mailbox.id), last_looked_at, seen.as_str()),
                    |row| row.get::<_, u32>(0),
                )
                .optional()?
                .and_then(|uid| uids.binary_search(&uid).ok());
            Ok(Selecting::Opened(OpenedMailbox {
                mailbox,
                uids,
                first_unseen,
                room,
            }))
        })
        .await
    }

    /// The flags of the messages of a Mailbox that came or changed past
    /// `after`, in the order of their changes. A slice without more holds
    /// every such message there is at that moment.
    pub async fn changed_flags(
        &self,
        account: AccountId,
        mailbox: MailboxId,
        after: ChangePosition,
    ) -> Result<Slice<MessageFlags>, StoreError> {
        let from = after.page_of(mailbox);
        self.read(DatabaseName::Account(account), move |connection| {
            let mut statement = connection.prepare(CHANGED)?;
            let mut found = statement.query(from)?;
            let mut rows = Vec::with_capacity(MAIL_SLICE_ROWS_MAX);
            let mut room = Room::new();
            while let Some(row) = found.next()? {
                if room.is_full() {
                    return Ok(Slice {
                        rows,
                        has_more: true,
                    });
                }
                let flags = MessageFlags::read(row)?;
                room.take(flags.keywords.len());
                rows.push(flags);
            }
            Ok(Slice {
                rows,
                has_more: false,
            })
        })
        .await
    }

    /// The highest UID of the messages a Mailbox has now, if it has any.
    pub async fn highest_uid(
        &self,
        account: AccountId,
        mailbox: MailboxId,
    ) -> Result<Option<u32>, StoreError> {
        self.read(DatabaseName::Account(account), move |connection| {
            connection.query_row(HIGHEST_UID, [number(mailbox)], |row| row.get(0))
        })
        .await
    }

    /// The UIDs of a Mailbox above `after` that are marked `\Deleted`, in
    /// order: at most [`MAIL_OP_MESSAGES_MAX`], as many as one op removes. A
    /// slice without more has the last of them.
    pub async fn marked_uids(
        &self,
        account: AccountId,
        mailbox: MailboxId,
        after: u32,
    ) -> Result<Slice<u32>, StoreError> {
        self.read(DatabaseName::Account(account), move |connection| {
            let most = MAIL_OP_MESSAGES_MAX as i64;
            let rows: Vec<u32> = connection
                .prepare(MARKED)?
                .query_map((number(mailbox), after, most), |row| row.get(0))?
                .collect::<Result<_, _>>()?;
            let has_more = rows.len() == MAIL_OP_MESSAGES_MAX;
            Ok(Slice { rows, has_more })
        })
        .await
    }

    /// The Mailboxes of `account` past the name `after`, in the order of their
    /// names, as `list` has them: it is given each one with those below it,
    /// and has `state` to itself, which comes back with the slice. It runs on
    /// the blocking pool, where it may take a while.
    ///
    /// Each slice is of one moment. A Mailbox renamed between two of them may
    /// be in both, or in none.
    pub async fn list_mailboxes<S, T>(
        &self,
        account: AccountId,
        after: Option<MailboxName>,
        mut state: S,
        list: impl Fn(&mut S, &MailboxRow, &Below<'_>) -> Listed<T> + Send + 'static,
    ) -> Result<(S, MailboxSlice<T>), StoreError>
    where
        S: Send + 'static,
        T: Send + 'static,
    {
        self.read(DatabaseName::Account(account), move |connection| {
            let snapshot = connection.unchecked_transaction()?;
            let failure = RefCell::new(None);
            let mut statement =
                snapshot.prepare(&format!("{LISTED} WHERE name > ?1 ORDER BY name"))?;
            // No name is empty.
            let after = after.as_ref().map_or("", MailboxName::as_str);
            let mut found = statement.query([after])?;
            let mut slice = MailboxSlice {
                rows: Vec::with_capacity(MAIL_SLICE_ROWS_MAX),
                last: None,
            };
            let mut room = Room::new();
            while let Some(row) = found.next()? {
                let row = listed(row)?;
                let below = Below {
                    connection: &snapshot,
                    parent: &row.name,
                    failure: &failure,
                };
                let listed = list(&mut state, &row, &below);
                if let Some(error) = failure.take() {
                    return Err(error);
                }
                match listed {
                    Listed::Kept(kept) => {
                        room.take(row.name.as_str().len());
                        slice.rows.push(kept);
                    }
                    Listed::Skipped => {}
                    Listed::Stopped => return Ok((state, slice)),
                }
                if room.is_full() {
                    slice.last = Some(row.name);
                    return Ok((state, slice));
                }
            }
            Ok((state, slice))
        })
        .await
    }
}

/// Some of the Mailboxes of a list.
#[derive(Debug)]
pub struct MailboxSlice<T> {
    /// Those that are kept.
    pub rows: Vec<T>,
    /// The name of the last one when the slice is full, for the next one to go
    /// on after it. None when the list is over, or was stopped.
    pub last: Option<MailboxName>,
}
