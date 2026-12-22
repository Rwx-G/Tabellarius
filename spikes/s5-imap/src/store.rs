//! Scratch store with the AD-7 mail data model, one SQLite file per account.
//!
//! Messages are immutable rows; a message has one or more memberships
//! `(mailbox_id, uid, message_id, modseq)`. `\Seen`, `\Answered`,
//! `\Flagged`, `\Draft` and keywords live on the message, `\Deleted` on the
//! membership. COPY adds a membership (at most one per mailbox and
//! message, as a JMAP `mailboxIds` set), MOVE changes it. Expunging the last
//! membership outside Trash moves the message to Trash under a new UID;
//! expunging it from Trash destroys it; a superseded draft is destroyed
//! instead. The account `seq` is the only change counter (AD-6): every
//! operation takes the next value and stamps it on each membership it
//! touches, so a flag change through one mailbox raises the MODSEQ of the
//! message's memberships in every mailbox.
//!
//! UIDVALIDITY values come from a per-account counter stored in the
//! database, so they survive restarts and a re-created name gets a new one.

use std::collections::BTreeSet;
use std::fmt;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, OptionalExtension, Transaction, params};

/// AD-7 superseded-draft window.
pub const DRAFT_WINDOW_MS: i64 = 60_000;

pub const SEEN: &str = "\\Seen";
pub const ANSWERED: &str = "\\Answered";
pub const FLAGGED: &str = "\\Flagged";
pub const DRAFT: &str = "\\Draft";
pub const DELETED: &str = "\\Deleted";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Inbox,
    Junk,
    Sent,
    Drafts,
    Trash,
    Archive,
}

impl Role {
    pub const ALL: [Role; 6] = [
        Role::Inbox,
        Role::Junk,
        Role::Sent,
        Role::Drafts,
        Role::Trash,
        Role::Archive,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Role::Inbox => "inbox",
            Role::Junk => "junk",
            Role::Sent => "sent",
            Role::Drafts => "drafts",
            Role::Trash => "trash",
            Role::Archive => "archive",
        }
    }

    fn parse(value: &str) -> Option<Role> {
        Role::ALL.into_iter().find(|role| role.as_str() == value)
    }

    /// The name the mailbox gets when the account is created.
    pub fn default_name(self) -> &'static str {
        match self {
            Role::Inbox => "INBOX",
            Role::Junk => "Junk",
            Role::Sent => "Sent",
            Role::Drafts => "Drafts",
            Role::Trash => "Trash",
            Role::Archive => "Archive",
        }
    }

    /// The RFC 6154 attribute, none for the Inbox.
    pub fn special_use(self) -> Option<&'static str> {
        match self {
            Role::Inbox => None,
            Role::Junk => Some("Junk"),
            Role::Sent => Some("Sent"),
            Role::Drafts => Some("Drafts"),
            Role::Trash => Some("Trash"),
            Role::Archive => Some("Archive"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailboxInfo {
    pub id: i64,
    pub name: String,
    pub role: Option<Role>,
    pub uidvalidity: u32,
    pub uidnext: u32,
    pub highestmodseq: u64,
}

/// One membership as a session sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    pub uid: u32,
    pub message_id: i64,
    pub modseq: u64,
    /// Message flags and keywords, plus `\Deleted` when the membership
    /// carries it. Never `\Recent`, which belongs to a session.
    pub flags: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreOp {
    Replace,
    Add,
    Remove,
}

/// What happened to a message whose membership an expunge removed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fate {
    /// Other memberships remain.
    Kept,
    /// Last membership outside Trash: the message now lives in Trash.
    MovedToTrash { trash_uid: u32 },
    /// Last membership, in Trash.
    Destroyed,
    /// A draft superseded within the AD-7 window, destroyed.
    DraftSuperseded,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expunged {
    pub uid: u32,
    pub message_id: i64,
    pub fate: Fate,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreOutcome {
    /// UIDs whose flags changed.
    pub changed: Vec<u32>,
    /// UIDs refused by UNCHANGEDSINCE.
    pub modified: Vec<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CopyOutcome {
    /// `(source uid, destination uid)`, in source UID order.
    pub mapping: Vec<(u32, u32)>,
    /// Destination UIDs that already existed (the message was already a
    /// member of the destination, so no membership was added).
    pub existing: Vec<u32>,
    /// MOVE only: what happened at the source.
    pub removed: Vec<u32>,
}

#[derive(Debug)]
pub enum StoreError {
    NoSuchMailbox,
    AlreadyExists,
    SpecialUse,
    InvalidName,
    Sql(rusqlite::Error),
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StoreError::NoSuchMailbox => f.write_str("no such mailbox"),
            StoreError::AlreadyExists => f.write_str("mailbox already exists"),
            StoreError::SpecialUse => f.write_str("special-use mailbox"),
            StoreError::InvalidName => f.write_str("invalid mailbox name"),
            StoreError::Sql(error) => write!(f, "store: {error}"),
        }
    }
}

impl From<rusqlite::Error> for StoreError {
    fn from(error: rusqlite::Error) -> Self {
        StoreError::Sql(error)
    }
}

pub type Result<T> = std::result::Result<T, StoreError>;

pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or(0)
}

/// Canonical spelling of a flag: system flags in RFC case, keywords as
/// given.
pub fn canonical_flag(flag: &str) -> String {
    for system in [SEEN, ANSWERED, FLAGGED, DRAFT, DELETED] {
        if flag.eq_ignore_ascii_case(system) {
            return system.to_owned();
        }
    }
    flag.to_owned()
}

fn is_deleted(flag: &str) -> bool {
    flag.eq_ignore_ascii_case(DELETED)
}

fn parse_flags(text: &str) -> Vec<String> {
    text.split(' ')
        .filter(|flag| !flag.is_empty())
        .map(str::to_owned)
        .collect()
}

fn join_flags(flags: &[String]) -> String {
    flags.join(" ")
}

fn contains_flag(flags: &[String], flag: &str) -> bool {
    flags.iter().any(|have| have.eq_ignore_ascii_case(flag))
}

/// `flags` after applying `op` with `operand` (case-insensitive, order
/// kept, no duplicates).
fn apply(op: StoreOp, flags: &[String], operand: &[String]) -> Vec<String> {
    let mut result: Vec<String> = match op {
        StoreOp::Replace => Vec::new(),
        StoreOp::Add | StoreOp::Remove => flags.to_vec(),
    };
    match op {
        StoreOp::Replace | StoreOp::Add => {
            for flag in operand {
                if !contains_flag(&result, flag) {
                    result.push(flag.clone());
                }
            }
        }
        StoreOp::Remove => result.retain(|flag| !contains_flag(operand, flag)),
    }
    result
}

fn same_flags(a: &[String], b: &[String]) -> bool {
    a.len() == b.len() && a.iter().all(|flag| contains_flag(b, flag))
}

pub struct Store {
    conn: Connection,
}

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS mailbox (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    role TEXT UNIQUE,
    uidvalidity INTEGER NOT NULL,
    uidnext INTEGER NOT NULL,
    highestmodseq INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS subscription (name TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS message (
    id INTEGER PRIMARY KEY,
    body BLOB NOT NULL,
    internal_date INTEGER NOT NULL,
    flags TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS membership (
    mailbox_id INTEGER NOT NULL REFERENCES mailbox(id),
    uid INTEGER NOT NULL,
    message_id INTEGER NOT NULL REFERENCES message(id),
    modseq INTEGER NOT NULL,
    deleted INTEGER NOT NULL,
    recent INTEGER NOT NULL,
    added_at INTEGER NOT NULL,
    PRIMARY KEY (mailbox_id, uid),
    UNIQUE (mailbox_id, message_id)
);
CREATE INDEX IF NOT EXISTS membership_message ON membership(message_id);
";

impl Store {
    pub fn open(path: &Path) -> Result<Store> {
        let conn = Connection::open(path)?;
        Store::init(conn)
    }

    #[cfg(test)]
    pub fn open_in_memory() -> Result<Store> {
        Store::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> Result<Store> {
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "FULL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.execute_batch(SCHEMA)?;
        let mut store = Store { conn };
        let tx = store.conn.transaction()?;
        let initialized: Option<i64> = tx
            .query_row("SELECT value FROM meta WHERE key = 'seq'", [], |row| {
                row.get(0)
            })
            .optional()?;
        if initialized.is_none() {
            // UIDVALIDITY starts from the creation second, as Dovecot does,
            // so a re-created account does not reuse old values.
            let first = (now_ms() / 1000).clamp(1, i64::from(u32::MAX / 2));
            tx.execute("INSERT INTO meta VALUES ('seq', 1)", [])?;
            tx.execute("INSERT INTO meta VALUES ('uidvalidity', ?1)", [first])?;
            for role in Role::ALL {
                create_mailbox_tx(&tx, role.default_name(), Some(role))?;
                tx.execute(
                    "INSERT OR IGNORE INTO subscription VALUES (?1)",
                    [role.default_name()],
                )?;
            }
        }
        tx.commit()?;
        Ok(store)
    }

    pub fn mailboxes(&self) -> Result<Vec<MailboxInfo>> {
        let mut statement = self.conn.prepare(
            "SELECT id, name, role, uidvalidity, uidnext, highestmodseq FROM mailbox ORDER BY name",
        )?;
        let rows = statement.query_map([], mailbox_row)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// The mailbox named `name`; `INBOX` matches case-insensitively.
    pub fn mailbox(&self, name: &str) -> Result<Option<MailboxInfo>> {
        mailbox_tx(&self.conn, name)
    }

    #[cfg(test)]
    pub fn mailbox_by_role(&self, role: Role) -> Result<Option<MailboxInfo>> {
        Ok(self
            .conn
            .query_row(
                "SELECT id, name, role, uidvalidity, uidnext, highestmodseq FROM mailbox WHERE role = ?1",
                [role.as_str()],
                mailbox_row,
            )
            .optional()?)
    }

    pub fn create_mailbox(&mut self, name: &str) -> Result<()> {
        if name.is_empty() || name.eq_ignore_ascii_case("INBOX") {
            return Err(StoreError::AlreadyExists);
        }
        let tx = self.conn.transaction()?;
        if mailbox_tx(&tx, name)?.is_some() {
            return Err(StoreError::AlreadyExists);
        }
        // Superior names are created too (RFC 3501 6.3.3).
        let mut prefix = String::new();
        for (index, part) in name.split('/').enumerate() {
            if part.is_empty() {
                return Err(StoreError::InvalidName);
            }
            if index > 0 {
                prefix.push('/');
            }
            prefix.push_str(part);
            if prefix.len() < name.len() && mailbox_tx(&tx, &prefix)?.is_some() {
                continue;
            }
            if prefix.len() < name.len() || mailbox_tx(&tx, &prefix)?.is_none() {
                create_mailbox_tx(&tx, &prefix, None)?;
            }
        }
        bump_seq(&tx)?;
        tx.commit()?;
        Ok(())
    }

    /// Deletes a mailbox. Its memberships are removed with the AD-7
    /// lifecycle, so a message whose last membership it held moves to
    /// Trash. Role mailboxes cannot be deleted.
    pub fn delete_mailbox(&mut self, name: &str) -> Result<Vec<Expunged>> {
        let tx = self.conn.transaction()?;
        let mailbox = mailbox_tx(&tx, name)?.ok_or(StoreError::NoSuchMailbox)?;
        if mailbox.role.is_some() {
            return Err(StoreError::SpecialUse);
        }
        let seq = bump_seq(&tx)?;
        let uids: Vec<u32> = members_tx(&tx, mailbox.id)?.iter().map(|m| m.uid).collect();
        let expunged = remove_memberships(&tx, &mailbox, &uids, seq, now_ms())?;
        tx.execute("DELETE FROM mailbox WHERE id = ?1", [mailbox.id])?;
        tx.execute("DELETE FROM subscription WHERE name = ?1", [&mailbox.name])?;
        tx.commit()?;
        Ok(expunged)
    }

    /// Renames a mailbox and its inferiors; UIDVALIDITY and UIDs stay.
    pub fn rename_mailbox(&mut self, from: &str, to: &str) -> Result<()> {
        if to.is_empty() || to.eq_ignore_ascii_case("INBOX") || to.split('/').any(str::is_empty) {
            return Err(StoreError::InvalidName);
        }
        let tx = self.conn.transaction()?;
        let mailbox = mailbox_tx(&tx, from)?.ok_or(StoreError::NoSuchMailbox)?;
        if mailbox.role == Some(Role::Inbox) {
            return Err(StoreError::SpecialUse);
        }
        if mailbox_tx(&tx, to)?.is_some() {
            return Err(StoreError::AlreadyExists);
        }
        // Inferiors by exact, case-sensitive prefix (LIKE would fold ASCII
        // case and take `foo/x` along with `Foo`).
        let prefix = format!("{}/", mailbox.name);
        let children: Vec<(i64, String)> = {
            let mut statement =
                tx.prepare("SELECT id, name FROM mailbox WHERE substr(name, 1, length(?1)) = ?1")?;
            statement
                .query_map([&prefix], |row| Ok((row.get(0)?, row.get(1)?)))?
                .collect::<rusqlite::Result<_>>()?
        };
        let subscribed: Vec<String> = {
            let mut statement = tx.prepare(
                "SELECT name FROM subscription WHERE name = ?1 OR substr(name, 1, length(?2)) = ?2",
            )?;
            statement
                .query_map(params![&mailbox.name, &prefix], |row| row.get(0))?
                .collect::<rusqlite::Result<_>>()?
        };
        for name in subscribed {
            let renamed = format!("{to}{}", &name[mailbox.name.len()..]);
            tx.execute(
                "UPDATE OR REPLACE subscription SET name = ?1 WHERE name = ?2",
                params![renamed, name],
            )?;
        }
        tx.execute(
            "UPDATE mailbox SET name = ?1 WHERE id = ?2",
            params![to, mailbox.id],
        )?;
        for (id, child) in children {
            let renamed = format!("{to}{}", &child[mailbox.name.len()..]);
            tx.execute(
                "UPDATE mailbox SET name = ?1 WHERE id = ?2",
                params![renamed, id],
            )?;
        }
        if let Some((parent, _)) = to.rsplit_once('/')
            && mailbox_tx(&tx, parent)?.is_none()
        {
            let mut prefix = String::new();
            for part in parent.split('/') {
                if !prefix.is_empty() {
                    prefix.push('/');
                }
                prefix.push_str(part);
                if mailbox_tx(&tx, &prefix)?.is_none() {
                    create_mailbox_tx(&tx, &prefix, None)?;
                }
            }
        }
        bump_seq(&tx)?;
        tx.commit()?;
        Ok(())
    }

    pub fn subscribe(&mut self, name: &str, subscribed: bool) -> Result<()> {
        if subscribed {
            self.conn
                .execute("INSERT OR IGNORE INTO subscription VALUES (?1)", [name])?;
        } else {
            self.conn
                .execute("DELETE FROM subscription WHERE name = ?1", [name])?;
        }
        Ok(())
    }

    pub fn subscriptions(&self) -> Result<Vec<String>> {
        let mut statement = self
            .conn
            .prepare("SELECT name FROM subscription ORDER BY name")?;
        let rows = statement.query_map([], |row| row.get(0))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn members(&self, mailbox_id: i64) -> Result<Vec<Member>> {
        members_tx(&self.conn, mailbox_id)
    }

    pub fn recent_count(&self, mailbox_id: i64) -> Result<u32> {
        Ok(self.conn.query_row(
            "SELECT count(*) FROM membership WHERE mailbox_id = ?1 AND recent = 1",
            [mailbox_id],
            |row| row.get(0),
        )?)
    }

    /// Takes the `\Recent` flag of the memberships above `above_uid` for
    /// one session: each UID is returned to exactly one caller.
    pub fn claim_recent(&mut self, mailbox_id: i64, above_uid: u32) -> Result<BTreeSet<u32>> {
        let mut statement = self.conn.prepare(
            "UPDATE membership SET recent = 0 WHERE mailbox_id = ?1 AND uid > ?2 AND recent = 1 RETURNING uid",
        )?;
        let rows = statement.query_map(params![mailbox_id, above_uid], |row| row.get(0))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn body(&self, message_id: i64) -> Result<Option<Vec<u8>>> {
        Ok(self
            .conn
            .query_row(
                "SELECT body FROM message WHERE id = ?1",
                [message_id],
                |row| row.get(0),
            )
            .optional()?)
    }

    /// `(internal date in ms, size in bytes, flags)` of a message.
    pub fn message_meta(&self, message_id: i64) -> Result<Option<(i64, u32, Vec<String>)>> {
        Ok(self
            .conn
            .query_row(
                "SELECT internal_date, length(body), flags FROM message WHERE id = ?1",
                [message_id],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get::<_, i64>(1)? as u32,
                        parse_flags(&row.get::<_, String>(2)?),
                    ))
                },
            )
            .optional()?)
    }

    #[cfg(test)]
    pub fn message_exists(&self, message_id: i64) -> Result<bool> {
        Ok(self.message_meta(message_id)?.is_some())
    }

    #[cfg(test)]
    /// Memberships of a message: `(mailbox name, uid, deleted)`.
    pub fn memberships_of(&self, message_id: i64) -> Result<Vec<(String, u32, bool)>> {
        let mut statement = self.conn.prepare(
            "SELECT mailbox.name, membership.uid, membership.deleted FROM membership
             JOIN mailbox ON mailbox.id = membership.mailbox_id
             WHERE membership.message_id = ?1 ORDER BY mailbox.name",
        )?;
        let rows = statement.query_map([message_id], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get::<_, i64>(2)? != 0))
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Appends a new message; returns its UID and message id.
    pub fn append(
        &mut self,
        mailbox_id: i64,
        body: &[u8],
        flags: &[String],
        internal_date_ms: i64,
    ) -> Result<(u32, i64)> {
        let tx = self.conn.transaction()?;
        let mailbox = mailbox_by_id_tx(&tx, mailbox_id)?.ok_or(StoreError::NoSuchMailbox)?;
        let seq = bump_seq(&tx)?;
        let deleted = flags.iter().any(|flag| is_deleted(flag));
        let message_flags: Vec<String> = apply(
            StoreOp::Replace,
            &[],
            &flags
                .iter()
                .filter(|flag| !is_deleted(flag))
                .map(|flag| canonical_flag(flag))
                .collect::<Vec<_>>(),
        );
        tx.execute(
            "INSERT INTO message (body, internal_date, flags) VALUES (?1, ?2, ?3)",
            params![body, internal_date_ms, join_flags(&message_flags)],
        )?;
        let message_id = tx.last_insert_rowid();
        let uid = add_membership(&tx, &mailbox, message_id, seq, deleted, now_ms())?;
        tx.commit()?;
        Ok((uid, message_id))
    }

    /// STORE on `uids` of a mailbox. Message flags change for every
    /// membership of the message; `\Deleted` only for this membership.
    pub fn store(
        &mut self,
        mailbox_id: i64,
        uids: &[u32],
        op: StoreOp,
        flags: &[String],
        unchanged_since: Option<u64>,
    ) -> Result<StoreOutcome> {
        let tx = self.conn.transaction()?;
        let seq = bump_seq(&tx)?;
        let operand: Vec<String> = flags.iter().map(|flag| canonical_flag(flag)).collect();
        let message_operand: Vec<String> = operand
            .iter()
            .filter(|flag| !is_deleted(flag))
            .cloned()
            .collect();
        let deleted_operand = operand.iter().any(|flag| is_deleted(flag));
        let mut outcome = StoreOutcome {
            changed: Vec::new(),
            modified: Vec::new(),
        };
        for &uid in uids {
            let Some((message_id, modseq, deleted, message_flags)) = tx
                .query_row(
                    "SELECT membership.message_id, membership.modseq, membership.deleted, message.flags
                     FROM membership JOIN message ON message.id = membership.message_id
                     WHERE membership.mailbox_id = ?1 AND membership.uid = ?2",
                    params![mailbox_id, uid],
                    |row| {
                        Ok((
                            row.get::<_, i64>(0)?,
                            row.get::<_, i64>(1)? as u64,
                            row.get::<_, i64>(2)? != 0,
                            parse_flags(&row.get::<_, String>(3)?),
                        ))
                    },
                )
                .optional()?
            else {
                continue;
            };
            if unchanged_since.is_some_and(|limit| modseq > limit) {
                outcome.modified.push(uid);
                continue;
            }
            let new_flags = apply(op, &message_flags, &message_operand);
            let new_deleted = match op {
                StoreOp::Replace => deleted_operand,
                StoreOp::Add => deleted || deleted_operand,
                StoreOp::Remove => deleted && !deleted_operand,
            };
            let flags_changed = !same_flags(&new_flags, &message_flags);
            if flags_changed {
                tx.execute(
                    "UPDATE message SET flags = ?1 WHERE id = ?2",
                    params![join_flags(&new_flags), message_id],
                )?;
                // Shared flags: every membership of the message changes.
                tx.execute(
                    "UPDATE membership SET modseq = ?1 WHERE message_id = ?2",
                    params![seq as i64, message_id],
                )?;
                tx.execute(
                    "UPDATE mailbox SET highestmodseq = ?1
                     WHERE id IN (SELECT mailbox_id FROM membership WHERE message_id = ?2)",
                    params![seq as i64, message_id],
                )?;
            }
            if new_deleted != deleted {
                tx.execute(
                    "UPDATE membership SET deleted = ?1, modseq = ?2 WHERE mailbox_id = ?3 AND uid = ?4",
                    params![new_deleted as i64, seq as i64, mailbox_id, uid],
                )?;
                tx.execute(
                    "UPDATE mailbox SET highestmodseq = ?1 WHERE id = ?2",
                    params![seq as i64, mailbox_id],
                )?;
            }
            if flags_changed || new_deleted != deleted {
                outcome.changed.push(uid);
            }
        }
        tx.commit()?;
        Ok(outcome)
    }

    /// COPY: adds a membership in `destination` for each message, unless
    /// the message already has one there.
    pub fn copy(
        &mut self,
        source_id: i64,
        uids: &[u32],
        destination_id: i64,
    ) -> Result<CopyOutcome> {
        let tx = self.conn.transaction()?;
        let destination =
            mailbox_by_id_tx(&tx, destination_id)?.ok_or(StoreError::NoSuchMailbox)?;
        let seq = bump_seq(&tx)?;
        let now = now_ms();
        let mut outcome = CopyOutcome {
            mapping: Vec::new(),
            existing: Vec::new(),
            removed: Vec::new(),
        };
        for &uid in uids {
            let Some((message_id, deleted)) = membership_tx(&tx, source_id, uid)? else {
                continue;
            };
            let destination_uid = match uid_of(&tx, destination_id, message_id)? {
                Some(existing) => {
                    undelete(&tx, destination_id, existing, seq)?;
                    outcome.existing.push(existing);
                    existing
                }
                None => add_membership(&tx, &destination, message_id, seq, deleted, now)?,
            };
            outcome.mapping.push((uid, destination_uid));
        }
        tx.commit()?;
        Ok(outcome)
    }

    /// MOVE: changes the membership. To the same mailbox, the message
    /// gets a new UID (RFC 6851 3.3).
    pub fn r#move(
        &mut self,
        source_id: i64,
        uids: &[u32],
        destination_id: i64,
    ) -> Result<CopyOutcome> {
        let tx = self.conn.transaction()?;
        let source = mailbox_by_id_tx(&tx, source_id)?.ok_or(StoreError::NoSuchMailbox)?;
        let seq = bump_seq(&tx)?;
        let now = now_ms();
        let mut outcome = CopyOutcome {
            mapping: Vec::new(),
            existing: Vec::new(),
            removed: Vec::new(),
        };
        for &uid in uids {
            let Some((message_id, deleted)) = membership_tx(&tx, source_id, uid)? else {
                continue;
            };
            tx.execute(
                "DELETE FROM membership WHERE mailbox_id = ?1 AND uid = ?2",
                params![source_id, uid],
            )?;
            outcome.removed.push(uid);
            let destination =
                mailbox_by_id_tx(&tx, destination_id)?.ok_or(StoreError::NoSuchMailbox)?;
            let destination_uid = match uid_of(&tx, destination_id, message_id)? {
                Some(existing) => {
                    undelete(&tx, destination_id, existing, seq)?;
                    outcome.existing.push(existing);
                    existing
                }
                None => add_membership(&tx, &destination, message_id, seq, deleted, now)?,
            };
            outcome.mapping.push((uid, destination_uid));
        }
        tx.execute(
            "UPDATE mailbox SET highestmodseq = ?1 WHERE id = ?2",
            params![seq as i64, source.id],
        )?;
        tx.commit()?;
        Ok(outcome)
    }

    /// EXPUNGE (or UID EXPUNGE with `only`): removes the memberships
    /// carrying `\Deleted` with the AD-7 lifecycle.
    pub fn expunge(&mut self, mailbox_id: i64, only: Option<&[u32]>) -> Result<Vec<Expunged>> {
        self.expunge_at(mailbox_id, only, now_ms())
    }

    pub fn expunge_at(
        &mut self,
        mailbox_id: i64,
        only: Option<&[u32]>,
        at: i64,
    ) -> Result<Vec<Expunged>> {
        let tx = self.conn.transaction()?;
        let mailbox = mailbox_by_id_tx(&tx, mailbox_id)?.ok_or(StoreError::NoSuchMailbox)?;
        let deleted: Vec<u32> = {
            let mut statement = tx.prepare(
                "SELECT uid FROM membership WHERE mailbox_id = ?1 AND deleted = 1 ORDER BY uid",
            )?;
            statement
                .query_map([mailbox_id], |row| row.get(0))?
                .collect::<rusqlite::Result<Vec<u32>>>()?
        };
        let targets: Vec<u32> = match only {
            Some(only) => deleted
                .into_iter()
                .filter(|uid| only.contains(uid))
                .collect(),
            None => deleted,
        };
        if targets.is_empty() {
            return Ok(Vec::new());
        }
        let seq = bump_seq(&tx)?;
        let expunged = remove_memberships(&tx, &mailbox, &targets, seq, at)?;
        tx.commit()?;
        Ok(expunged)
    }

    /// Test and matrix support: the message's added time, to place a
    /// draft outside the AD-7 window.
    #[cfg(test)]
    fn set_added_at(&mut self, mailbox_id: i64, uid: u32, at: i64) -> Result<()> {
        self.conn.execute(
            "UPDATE membership SET added_at = ?1 WHERE mailbox_id = ?2 AND uid = ?3",
            params![at, mailbox_id, uid],
        )?;
        Ok(())
    }
}

fn mailbox_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<MailboxInfo> {
    Ok(MailboxInfo {
        id: row.get(0)?,
        name: row.get(1)?,
        role: row
            .get::<_, Option<String>>(2)?
            .as_deref()
            .and_then(Role::parse),
        uidvalidity: row.get::<_, i64>(3)? as u32,
        uidnext: row.get::<_, i64>(4)? as u32,
        highestmodseq: row.get::<_, i64>(5)? as u64,
    })
}

fn mailbox_tx(conn: &Connection, name: &str) -> Result<Option<MailboxInfo>> {
    let found = if name.eq_ignore_ascii_case("INBOX") {
        conn.query_row(
            "SELECT id, name, role, uidvalidity, uidnext, highestmodseq FROM mailbox WHERE role = 'inbox'",
            [],
            mailbox_row,
        )
        .optional()?
    } else {
        conn.query_row(
            "SELECT id, name, role, uidvalidity, uidnext, highestmodseq FROM mailbox WHERE name = ?1",
            [name],
            mailbox_row,
        )
        .optional()?
    };
    Ok(found)
}

fn mailbox_by_id_tx(conn: &Connection, id: i64) -> Result<Option<MailboxInfo>> {
    Ok(conn
        .query_row(
            "SELECT id, name, role, uidvalidity, uidnext, highestmodseq FROM mailbox WHERE id = ?1",
            [id],
            mailbox_row,
        )
        .optional()?)
}

fn create_mailbox_tx(tx: &Transaction<'_>, name: &str, role: Option<Role>) -> Result<()> {
    let uidvalidity: i64 = tx.query_row(
        "SELECT value FROM meta WHERE key = 'uidvalidity'",
        [],
        |row| row.get(0),
    )?;
    tx.execute(
        "UPDATE meta SET value = value + 1 WHERE key = 'uidvalidity'",
        [],
    )?;
    let seq: i64 = tx.query_row("SELECT value FROM meta WHERE key = 'seq'", [], |row| {
        row.get(0)
    })?;
    tx.execute(
        "INSERT INTO mailbox (name, role, uidvalidity, uidnext, highestmodseq) VALUES (?1, ?2, ?3, 1, ?4)",
        params![name, role.map(Role::as_str), uidvalidity, seq],
    )?;
    Ok(())
}

fn bump_seq(tx: &Transaction<'_>) -> Result<u64> {
    tx.execute("UPDATE meta SET value = value + 1 WHERE key = 'seq'", [])?;
    let seq: i64 = tx.query_row("SELECT value FROM meta WHERE key = 'seq'", [], |row| {
        row.get(0)
    })?;
    Ok(seq as u64)
}

fn members_tx(conn: &Connection, mailbox_id: i64) -> Result<Vec<Member>> {
    let mut statement = conn.prepare(
        "SELECT membership.uid, membership.message_id, membership.modseq, membership.deleted, message.flags
         FROM membership JOIN message ON message.id = membership.message_id
         WHERE membership.mailbox_id = ?1 ORDER BY membership.uid",
    )?;
    let rows = statement.query_map([mailbox_id], |row| {
        let mut flags = parse_flags(&row.get::<_, String>(4)?);
        if row.get::<_, i64>(3)? != 0 {
            flags.push(DELETED.to_owned());
        }
        Ok(Member {
            uid: row.get(0)?,
            message_id: row.get(1)?,
            modseq: row.get::<_, i64>(2)? as u64,
            flags,
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

fn membership_tx(conn: &Connection, mailbox_id: i64, uid: u32) -> Result<Option<(i64, bool)>> {
    Ok(conn
        .query_row(
            "SELECT message_id, deleted FROM membership WHERE mailbox_id = ?1 AND uid = ?2",
            params![mailbox_id, uid],
            |row| Ok((row.get(0)?, row.get::<_, i64>(1)? != 0)),
        )
        .optional()?)
}

fn uid_of(conn: &Connection, mailbox_id: i64, message_id: i64) -> Result<Option<u32>> {
    Ok(conn
        .query_row(
            "SELECT uid FROM membership WHERE mailbox_id = ?1 AND message_id = ?2",
            params![mailbox_id, message_id],
            |row| row.get(0),
        )
        .optional()?)
}

/// The user's new copy must not vanish at the next EXPUNGE because the
/// membership it landed on was marked `\Deleted`: clear the mark, and bump
/// the modseq so other sessions see it.
fn undelete(tx: &Transaction<'_>, mailbox_id: i64, uid: u32, seq: u64) -> Result<()> {
    let changed = tx.execute(
        "UPDATE membership SET deleted = 0, modseq = ?1
         WHERE mailbox_id = ?2 AND uid = ?3 AND deleted = 1",
        params![seq as i64, mailbox_id, uid],
    )?;
    if changed > 0 {
        tx.execute(
            "UPDATE mailbox SET highestmodseq = ?1 WHERE id = ?2",
            params![seq as i64, mailbox_id],
        )?;
    }
    Ok(())
}

fn add_membership(
    tx: &Transaction<'_>,
    mailbox: &MailboxInfo,
    message_id: i64,
    seq: u64,
    deleted: bool,
    at: i64,
) -> Result<u32> {
    let uid: u32 = tx.query_row(
        "SELECT uidnext FROM mailbox WHERE id = ?1",
        [mailbox.id],
        |row| row.get(0),
    )?;
    tx.execute(
        "INSERT INTO membership (mailbox_id, uid, message_id, modseq, deleted, recent, added_at)
         VALUES (?1, ?2, ?3, ?4, ?5, 1, ?6)",
        params![mailbox.id, uid, message_id, seq as i64, deleted as i64, at],
    )?;
    tx.execute(
        "UPDATE mailbox SET uidnext = ?1, highestmodseq = ?2 WHERE id = ?3",
        params![uid + 1, seq as i64, mailbox.id],
    )?;
    Ok(uid)
}

fn remove_memberships(
    tx: &Transaction<'_>,
    mailbox: &MailboxInfo,
    uids: &[u32],
    seq: u64,
    at: i64,
) -> Result<Vec<Expunged>> {
    let mut expunged = Vec::new();
    for &uid in uids {
        let Some((message_id, _)) = membership_tx(tx, mailbox.id, uid)? else {
            continue;
        };
        tx.execute(
            "DELETE FROM membership WHERE mailbox_id = ?1 AND uid = ?2",
            params![mailbox.id, uid],
        )?;
        let remaining: i64 = tx.query_row(
            "SELECT count(*) FROM membership WHERE message_id = ?1",
            [message_id],
            |row| row.get(0),
        )?;
        let fate = if remaining > 0 {
            Fate::Kept
        } else if mailbox.role == Some(Role::Trash) {
            destroy(tx, message_id)?;
            Fate::Destroyed
        } else if is_superseded_draft(tx, mailbox, message_id, at)? {
            destroy(tx, message_id)?;
            Fate::DraftSuperseded
        } else {
            let trash = mailbox_by_role_tx(tx, Role::Trash)?.ok_or(StoreError::NoSuchMailbox)?;
            let trash_uid = add_membership(tx, &trash, message_id, seq, false, at)?;
            Fate::MovedToTrash { trash_uid }
        };
        expunged.push(Expunged {
            uid,
            message_id,
            fate,
        });
    }
    tx.execute(
        "UPDATE mailbox SET highestmodseq = ?1 WHERE id = ?2",
        params![seq as i64, mailbox.id],
    )?;
    Ok(expunged)
}

fn mailbox_by_role_tx(conn: &Connection, role: Role) -> Result<Option<MailboxInfo>> {
    Ok(conn
        .query_row(
            "SELECT id, name, role, uidvalidity, uidnext, highestmodseq FROM mailbox WHERE role = ?1",
            [role.as_str()],
            mailbox_row,
        )
        .optional()?)
}

/// AD-7: a message carrying `\Draft`, whose last membership is in the
/// Drafts-role mailbox, removed within the window after another `\Draft`
/// message was added to that mailbox.
fn is_superseded_draft(
    tx: &Transaction<'_>,
    mailbox: &MailboxInfo,
    message_id: i64,
    at: i64,
) -> Result<bool> {
    if mailbox.role != Some(Role::Drafts) {
        return Ok(false);
    }
    let flags: String = tx.query_row(
        "SELECT flags FROM message WHERE id = ?1",
        [message_id],
        |row| row.get(0),
    )?;
    if !contains_flag(&parse_flags(&flags), DRAFT) {
        return Ok(false);
    }
    let mut statement = tx.prepare(
        "SELECT message.flags FROM membership JOIN message ON message.id = membership.message_id
         WHERE membership.mailbox_id = ?1 AND membership.message_id != ?2
           AND membership.added_at >= ?3 AND membership.added_at <= ?4",
    )?;
    let recent_flags = statement
        .query_map(
            params![mailbox.id, message_id, at - DRAFT_WINDOW_MS, at],
            |row| row.get::<_, String>(0),
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(recent_flags
        .iter()
        .any(|flags| contains_flag(&parse_flags(flags), DRAFT)))
}

fn destroy(tx: &Transaction<'_>, message_id: i64) -> Result<()> {
    tx.execute("DELETE FROM message WHERE id = ?1", [message_id])?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flags(list: &[&str]) -> Vec<String> {
        list.iter().map(|flag| (*flag).to_owned()).collect()
    }

    fn mailbox(store: &Store, name: &str) -> MailboxInfo {
        store.mailbox(name).unwrap().unwrap()
    }

    fn member(store: &Store, name: &str, uid: u32) -> Option<Member> {
        let mailbox = mailbox(store, name);
        store
            .members(mailbox.id)
            .unwrap()
            .into_iter()
            .find(|m| m.uid == uid)
    }

    const MESSAGE: &[u8] = b"Message-ID: <matrix@example.com>\r\nSubject: matrix\r\n\r\nbody\r\n";

    #[test]
    fn new_account_has_the_six_roles() {
        let store = Store::open_in_memory().unwrap();
        for role in Role::ALL {
            let found = store.mailbox_by_role(role).unwrap().unwrap();
            assert_eq!(found.name, role.default_name());
        }
    }

    /// Matrix row "FR-54 testable".
    #[test]
    fn archive_membership_survives_an_inbox_expunge() {
        let mut store = Store::open_in_memory().unwrap();
        let inbox = mailbox(&store, "INBOX");
        let archive = mailbox(&store, "Archive");
        let (uid, message_id) = store.append(inbox.id, MESSAGE, &[], 0).unwrap();
        let copied = store.copy(inbox.id, &[uid], archive.id).unwrap();
        let archive_uid = copied.mapping[0].1;
        store
            .store(inbox.id, &[uid], StoreOp::Add, &flags(&["\\Deleted"]), None)
            .unwrap();
        let expunged = store.expunge(inbox.id, None).unwrap();
        assert_eq!(
            expunged,
            vec![Expunged {
                uid,
                message_id,
                fate: Fate::Kept
            }]
        );
        let survivor = member(&store, "Archive", archive_uid).unwrap();
        assert!(!survivor.flags.iter().any(|flag| flag == DELETED));
        assert!(member(&store, "INBOX", uid).is_none());
        assert_eq!(
            store.memberships_of(message_id).unwrap(),
            vec![("Archive".to_owned(), archive_uid, false)]
        );
    }

    /// Matrix row "Shared flag" (store side; the session side is in imap).
    #[test]
    fn seen_through_inbox_shows_in_archive_with_a_higher_modseq() {
        let mut store = Store::open_in_memory().unwrap();
        let inbox = mailbox(&store, "INBOX");
        let archive = mailbox(&store, "Archive");
        let (uid, _) = store.append(inbox.id, MESSAGE, &[], 0).unwrap();
        let archive_uid = store.copy(inbox.id, &[uid], archive.id).unwrap().mapping[0].1;
        let before = member(&store, "Archive", archive_uid).unwrap().modseq;
        store
            .store(inbox.id, &[uid], StoreOp::Add, &flags(&["\\seen"]), None)
            .unwrap();
        let after = member(&store, "Archive", archive_uid).unwrap();
        assert_eq!(after.flags, flags(&["\\Seen"]));
        assert!(after.modseq > before);
        assert!(mailbox(&store, "Archive").highestmodseq >= after.modseq);
    }

    #[test]
    fn deleted_stays_on_one_membership() {
        let mut store = Store::open_in_memory().unwrap();
        let inbox = mailbox(&store, "INBOX");
        let archive = mailbox(&store, "Archive");
        let (uid, _) = store.append(inbox.id, MESSAGE, &[], 0).unwrap();
        let archive_uid = store.copy(inbox.id, &[uid], archive.id).unwrap().mapping[0].1;
        let before = member(&store, "Archive", archive_uid).unwrap().modseq;
        store
            .store(inbox.id, &[uid], StoreOp::Add, &flags(&["\\Deleted"]), None)
            .unwrap();
        assert_eq!(
            member(&store, "INBOX", uid).unwrap().flags,
            flags(&["\\Deleted"])
        );
        let archived = member(&store, "Archive", archive_uid).unwrap();
        assert!(archived.flags.is_empty());
        assert_eq!(archived.modseq, before);
    }

    /// Matrix row "Last membership".
    #[test]
    fn last_membership_outside_trash_moves_to_trash_with_a_new_uid() {
        let mut store = Store::open_in_memory().unwrap();
        let inbox = mailbox(&store, "INBOX");
        let trash = mailbox(&store, "Trash");
        // Two messages in Trash first, so the moved one cannot keep its UID.
        store.append(trash.id, b"a\r\n\r\na\r\n", &[], 0).unwrap();
        store.append(trash.id, b"b\r\n\r\nb\r\n", &[], 0).unwrap();
        let (uid, message_id) = store
            .append(inbox.id, MESSAGE, &flags(&["\\Seen"]), 0)
            .unwrap();
        store
            .store(inbox.id, &[uid], StoreOp::Add, &flags(&["\\Deleted"]), None)
            .unwrap();
        let expunged = store.expunge(inbox.id, None).unwrap();
        let Fate::MovedToTrash { trash_uid } = expunged[0].fate else {
            panic!("expected a move to Trash, got {expunged:?}");
        };
        assert_eq!(trash_uid, 3);
        assert_ne!(trash_uid, uid);
        let moved = member(&store, "Trash", trash_uid).unwrap();
        assert_eq!(moved.message_id, message_id);
        assert_eq!(
            moved.flags,
            flags(&["\\Seen"]),
            "message flags kept, \\Deleted dropped"
        );
    }

    /// Matrix row "Trash expunge".
    #[test]
    fn expunge_in_trash_destroys_the_message() {
        let mut store = Store::open_in_memory().unwrap();
        let trash = mailbox(&store, "Trash");
        let (uid, message_id) = store.append(trash.id, MESSAGE, &[], 0).unwrap();
        store
            .store(trash.id, &[uid], StoreOp::Add, &flags(&["\\Deleted"]), None)
            .unwrap();
        let expunged = store.expunge(trash.id, None).unwrap();
        assert_eq!(expunged[0].fate, Fate::Destroyed);
        assert!(!store.message_exists(message_id).unwrap());
    }

    #[test]
    fn expunge_in_trash_keeps_a_message_with_other_memberships() {
        let mut store = Store::open_in_memory().unwrap();
        let trash = mailbox(&store, "Trash");
        let archive = mailbox(&store, "Archive");
        let (uid, message_id) = store.append(trash.id, MESSAGE, &[], 0).unwrap();
        store.copy(trash.id, &[uid], archive.id).unwrap();
        store
            .store(trash.id, &[uid], StoreOp::Add, &flags(&["\\Deleted"]), None)
            .unwrap();
        assert_eq!(store.expunge(trash.id, None).unwrap()[0].fate, Fate::Kept);
        assert!(store.message_exists(message_id).unwrap());
    }

    /// Matrix row "MOVE".
    #[test]
    fn move_leaves_one_membership_in_the_destination() {
        let mut store = Store::open_in_memory().unwrap();
        let inbox = mailbox(&store, "INBOX");
        let archive = mailbox(&store, "Archive");
        let (uid, message_id) = store.append(inbox.id, MESSAGE, &[], 0).unwrap();
        let moved = store.r#move(inbox.id, &[uid], archive.id).unwrap();
        assert_eq!(moved.removed, vec![uid]);
        let archive_uid = moved.mapping[0].1;
        assert_eq!(
            store.memberships_of(message_id).unwrap(),
            vec![("Archive".to_owned(), archive_uid, false)]
        );
    }

    #[test]
    fn move_to_the_same_mailbox_changes_the_uid() {
        let mut store = Store::open_in_memory().unwrap();
        let inbox = mailbox(&store, "INBOX");
        let (uid, message_id) = store.append(inbox.id, MESSAGE, &[], 0).unwrap();
        let moved = store.r#move(inbox.id, &[uid], inbox.id).unwrap();
        assert_eq!(moved.mapping, vec![(uid, uid + 1)]);
        assert_eq!(
            store.memberships_of(message_id).unwrap(),
            vec![("INBOX".to_owned(), uid + 1, false)]
        );
    }

    #[test]
    fn copy_into_a_mailbox_holding_the_message_adds_nothing() {
        let mut store = Store::open_in_memory().unwrap();
        let inbox = mailbox(&store, "INBOX");
        let (uid, message_id) = store.append(inbox.id, MESSAGE, &[], 0).unwrap();
        let copied = store.copy(inbox.id, &[uid], inbox.id).unwrap();
        assert_eq!(copied.mapping, vec![(uid, uid)]);
        assert_eq!(copied.existing, vec![uid]);
        assert_eq!(store.memberships_of(message_id).unwrap().len(), 1);
    }

    /// Matrix row "Restart".
    #[test]
    fn uidvalidity_and_uids_survive_a_reopen() {
        let directory =
            std::env::temp_dir().join(format!("s5-store-{}-{}", std::process::id(), now_ms()));
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join("account.db");
        let (before, uid) = {
            let mut store = Store::open(&path).unwrap();
            store.create_mailbox("Projects/2026").unwrap();
            let inbox = mailbox(&store, "INBOX");
            let (uid, _) = store.append(inbox.id, MESSAGE, &[], 0).unwrap();
            (store.mailboxes().unwrap(), uid)
        };
        let store = Store::open(&path).unwrap();
        assert_eq!(store.mailboxes().unwrap(), before);
        assert!(member(&store, "INBOX", uid).is_some());
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn a_recreated_name_gets_a_new_uidvalidity() {
        let mut store = Store::open_in_memory().unwrap();
        store.create_mailbox("box").unwrap();
        let first = mailbox(&store, "box").uidvalidity;
        store.delete_mailbox("box").unwrap();
        store.create_mailbox("box").unwrap();
        assert_ne!(mailbox(&store, "box").uidvalidity, first);
    }

    #[test]
    fn a_superseded_draft_is_destroyed_and_an_old_one_goes_to_trash() {
        let mut store = Store::open_in_memory().unwrap();
        let drafts = mailbox(&store, "Drafts");
        let draft = flags(&["\\Draft", "\\Seen"]);
        let (old, old_id) = store
            .append(drafts.id, b"Subject: v1\r\n\r\nv1\r\n", &draft, 0)
            .unwrap();
        let (new, _) = store
            .append(drafts.id, b"Subject: v2\r\n\r\nv2\r\n", &draft, 0)
            .unwrap();
        store
            .store(
                drafts.id,
                &[old],
                StoreOp::Add,
                &flags(&["\\Deleted"]),
                None,
            )
            .unwrap();
        assert_eq!(
            store.expunge(drafts.id, None).unwrap()[0].fate,
            Fate::DraftSuperseded
        );
        assert!(!store.message_exists(old_id).unwrap());

        // The remaining draft, deleted by the User long after any save.
        store.set_added_at(drafts.id, new, 0).unwrap();
        store
            .store(
                drafts.id,
                &[new],
                StoreOp::Add,
                &flags(&["\\Deleted"]),
                None,
            )
            .unwrap();
        let expunged = store.expunge_at(drafts.id, None, now_ms()).unwrap();
        assert!(matches!(expunged[0].fate, Fate::MovedToTrash { .. }));
    }

    #[test]
    fn unchangedsince_refuses_a_membership_changed_through_another_mailbox() {
        let mut store = Store::open_in_memory().unwrap();
        let inbox = mailbox(&store, "INBOX");
        let archive = mailbox(&store, "Archive");
        let (uid, _) = store.append(inbox.id, MESSAGE, &[], 0).unwrap();
        let archive_uid = store.copy(inbox.id, &[uid], archive.id).unwrap().mapping[0].1;
        let known = member(&store, "Archive", archive_uid).unwrap().modseq;
        store
            .store(inbox.id, &[uid], StoreOp::Add, &flags(&["\\Flagged"]), None)
            .unwrap();
        let outcome = store
            .store(
                archive.id,
                &[archive_uid],
                StoreOp::Add,
                &flags(&["\\Seen"]),
                Some(known),
            )
            .unwrap();
        assert_eq!(outcome.modified, vec![archive_uid]);
        assert!(outcome.changed.is_empty());
    }

    #[test]
    fn recent_is_claimed_once() {
        let mut store = Store::open_in_memory().unwrap();
        let inbox = mailbox(&store, "INBOX");
        store.append(inbox.id, MESSAGE, &[], 0).unwrap();
        assert_eq!(store.claim_recent(inbox.id, 0).unwrap().len(), 1);
        assert!(store.claim_recent(inbox.id, 0).unwrap().is_empty());
    }

    #[test]
    fn copy_onto_a_deleted_membership_clears_deleted() {
        let mut store = Store::open_in_memory().unwrap();
        let inbox = mailbox(&store, "INBOX");
        let archive = mailbox(&store, "Archive");
        let (uid, message_id) = store.append(inbox.id, MESSAGE, &[], 0).unwrap();
        let archive_uid = store.copy(inbox.id, &[uid], archive.id).unwrap().mapping[0].1;
        store
            .store(
                archive.id,
                &[archive_uid],
                StoreOp::Add,
                &[DELETED.to_owned()],
                None,
            )
            .unwrap();
        let before = member(&store, "Archive", archive_uid).unwrap().modseq;
        let copied = store.copy(inbox.id, &[uid], archive.id).unwrap();
        assert_eq!(copied.existing, vec![archive_uid]);
        let after = member(&store, "Archive", archive_uid).unwrap();
        assert!(!after.flags.iter().any(|flag| flag == DELETED));
        assert!(after.modseq > before);
        assert!(mailbox(&store, "Archive").highestmodseq >= after.modseq);
        store.expunge(archive.id, None).unwrap();
        assert_eq!(store.memberships_of(message_id).unwrap().len(), 2);
    }

    #[test]
    fn delete_moves_sole_copies_to_trash_and_keeps_shared_ones() {
        let mut store = Store::open_in_memory().unwrap();
        store.create_mailbox("Projects").unwrap();
        let inbox = mailbox(&store, "INBOX");
        let projects = mailbox(&store, "Projects");
        let (_, sole_id) = store.append(projects.id, MESSAGE, &[], 0).unwrap();
        let (shared, shared_id) = store.append(inbox.id, MESSAGE, &[], 0).unwrap();
        store.copy(inbox.id, &[shared], projects.id).unwrap();
        store.subscribe("Projects", true).unwrap();
        store.delete_mailbox("Projects").unwrap();
        let sole_places: Vec<String> = store
            .memberships_of(sole_id)
            .unwrap()
            .into_iter()
            .map(|m| m.0)
            .collect();
        assert_eq!(sole_places, vec!["Trash".to_owned()]);
        let shared_places: Vec<String> = store
            .memberships_of(shared_id)
            .unwrap()
            .into_iter()
            .map(|m| m.0)
            .collect();
        assert_eq!(shared_places, vec!["INBOX".to_owned()]);
        assert!(
            !store
                .subscriptions()
                .unwrap()
                .contains(&"Projects".to_owned())
        );
    }

    #[test]
    fn rename_takes_inferiors_by_exact_case_and_moves_subscriptions() {
        let mut store = Store::open_in_memory().unwrap();
        store.create_mailbox("Foo/x").unwrap();
        store.create_mailbox("foo/x").unwrap();
        store.create_mailbox("Foo_bar").unwrap();
        store.subscribe("Foo/x", true).unwrap();
        store.subscribe("foo/x", true).unwrap();
        store.rename_mailbox("Foo", "Baz").unwrap();
        assert!(store.mailbox("Baz/x").unwrap().is_some());
        assert!(store.mailbox("foo/x").unwrap().is_some());
        assert!(store.mailbox("Foo_bar").unwrap().is_some());
        let subscriptions = store.subscriptions().unwrap();
        assert!(subscriptions.contains(&"Baz/x".to_owned()));
        assert!(subscriptions.contains(&"foo/x".to_owned()));
        assert!(!subscriptions.contains(&"Foo/x".to_owned()));
    }

    #[test]
    fn rename_keeps_uidvalidity_and_moves_inferiors() {
        let mut store = Store::open_in_memory().unwrap();
        store.create_mailbox("a/b").unwrap();
        let before = mailbox(&store, "a/b").uidvalidity;
        store.rename_mailbox("a", "c").unwrap();
        assert_eq!(mailbox(&store, "c/b").uidvalidity, before);
        assert!(store.mailbox("a").unwrap().is_none());
    }
}
