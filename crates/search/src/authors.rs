//! Which messages of an account have one author, for what is said of a new one: whether
//! that author wrote before.
//!
//! The full-text index cannot tell: it has an address among the words of the name beside
//! it, which anybody writes.

use tabellarius_store::{
    AddressGroup, DatabaseName, DerivedBuild, DerivedTx, MessageDetails, Reached, Store, StoreError,
};
use tabellarius_types::Clock;
use tabellarius_types::address_key::AddressKey;
use tabellarius_types::host::DomainName;
use tabellarius_types::id::{AccountId, MessageId};
use tabellarius_types::limits::{SEARCH_AUTHOR_MESSAGES_READ_MAX, SEARCH_AUTHORS_STEP_MESSAGES};
use tabellarius_types::registered::registered;

use crate::family::{IndexError, SearchFamily};
use crate::text::row_id;
use crate::upkeep::Pause;

/// Of each message with one author, who that is.
pub(crate) const AUTHORS: &str = "message_authors";

/// The registered domain comes first and a space ends it, so one index finds the
/// messages of an address and those of a domain.
pub(crate) const AUTHORS_SCHEMA: &str = "
    CREATE TABLE message_authors (
        message_id INTEGER PRIMARY KEY,
        author TEXT NOT NULL
    ) STRICT;
    CREATE INDEX message_authors_author ON message_authors (author);";

/// The latest messages of the author with this address.
macro_rules! of_address {
    () => {
        "(SELECT message_id FROM message_authors WHERE author = ?1
          ORDER BY message_id DESC LIMIT ?2)"
    };
}

/// Messages of the authors of this registered domain, in the order of their addresses.
macro_rules! of_domain {
    () => {
        "(SELECT message_id FROM message_authors WHERE author > ?1 || ' ' AND author < ?1 || '!'
          ORDER BY author LIMIT ?2)"
    };
}

/// The places of the messages `$found` that are of a kind.
macro_rules! places {
    ($found:expr, $of_role:literal) => {
        concat!(
            "FROM ",
            $found,
            " AS found
             CROSS JOIN memberships ON memberships.message_id = found.message_id
             CROSS JOIN mailboxes ON mailboxes.id = memberships.mailbox_id
             WHERE ",
            $of_role
        )
    };
}

/// Whether one of these is kept: neither in Junk nor in Trash.
macro_rules! is_kept {
    ($found:expr) => {
        concat!(
            "SELECT EXISTS (SELECT 1 ",
            places!(
                $found,
                "(mailboxes.role IS NULL OR mailboxes.role NOT IN ('junk', 'trash'))"
            ),
            ")"
        )
    };
}

/// Whether one of these is in Trash.
macro_rules! is_deleted {
    ($found:expr) => {
        concat!(
            "SELECT EXISTS (SELECT 1 ",
            places!($found, "mailboxes.role = 'trash'"),
            ")"
        )
    };
}

const ADDRESS_KEPT: &str = is_kept!(of_address!());
const ADDRESS_DELETED: &str = is_deleted!(of_address!());
const DOMAIN_KEPT: &str = is_kept!(of_domain!());
const DOMAIN_DELETED: &str = is_deleted!(of_domain!());

/// When each message of the domain that is kept was received, and its verdict.
const KEPT_OF_DOMAIN: &str = concat!(
    "SELECT found.message_id, memberships.received_at ",
    places!(
        of_domain!(),
        "(mailboxes.role IS NULL OR mailboxes.role NOT IN ('junk', 'trash'))"
    )
);

const VERDICT: &str = "SELECT verdict FROM verdicts WHERE message_id = ?1";

fn author(address: &AddressKey) -> String {
    format!("{} {}", registered(address.domain()), address.as_str())
}

/// The author of a message with this `From`: the one mailbox there is.
fn author_of(from: &[AddressGroup]) -> Option<String> {
    let mut mailboxes = from.iter().flat_map(|group| &group.members);
    let (Some(mailbox), None) = (mailboxes.next(), mailboxes.next()) else {
        return None;
    };
    AddressKey::of(mailbox.address.as_deref()?).map(|address| author(&address))
}

/// Writes who wrote `message`, whose `From` is `from`.
pub(crate) fn add(
    tx: &DerivedTx<'_>,
    message: MessageId,
    from: &[AddressGroup],
) -> Result<(), IndexError> {
    if let Some(author) = author_of(from) {
        insert(tx, row_id(message), &author)?;
    }
    Ok(())
}

fn insert(tx: &DerivedTx<'_>, message: i64, author: &str) -> Result<(), IndexError> {
    tx.execute(
        "INSERT INTO message_authors (message_id, author) VALUES (?1, ?2) ON CONFLICT DO NOTHING",
        (message, author),
    )?;
    Ok(())
}

pub(crate) fn delete(tx: &DerivedTx<'_>, messages: &[MessageId]) -> Result<(), IndexError> {
    for &message in messages {
        tx.execute(
            "DELETE FROM message_authors WHERE message_id = ?1",
            [row_id(message)],
        )?;
    }
    Ok(())
}

async fn progress(store: &Store, name: DatabaseName) -> Result<DerivedBuild, StoreError> {
    store.derived_build::<SearchFamily>(name, AUTHORS).await
}

pub(crate) async fn is_built(store: &Store, account: AccountId) -> Result<bool, StoreError> {
    let progress = progress(store, DatabaseName::Account(account)).await?;
    Ok(progress == DerivedBuild::Done)
}

/// Writes the authors of the messages that were there before the table, the newest
/// first, from their rows alone. Each step is a short transaction, as those of the words
/// are.
pub(crate) async fn build(
    store: &Store,
    clock: &dyn Clock,
    account: AccountId,
) -> Result<(), StoreError> {
    let name = DatabaseName::Account(account);
    while let DerivedBuild::Waiting { position } = progress(store, name).await? {
        let pause = Pause::from_now(clock);
        let before = position.unwrap_or(i64::MAX);
        let first = store.read_aside(name, move |connection| {
            connection.query_row(
                "SELECT min(id) FROM
                     (SELECT id FROM messages WHERE id < ?1 ORDER BY id DESC LIMIT ?2)",
                (before, SEARCH_AUTHORS_STEP_MESSAGES as i64),
                |row| row.get::<_, Option<i64>>(0),
            )
        });
        let first = first.await?;
        let reached = first.map_or(Reached::End, Reached::Position);
        let step =
            store.step_derived_build::<SearchFamily>(name, AUTHORS, position, reached, move |tx| {
                first.map_or(Ok(()), |first| write(tx, first, before))
            });
        step.await?;
        pause.wait(clock).await;
    }
    Ok(())
}

/// Writes the authors of the messages from `first` on and before `end`.
fn write(tx: &DerivedTx<'_>, first: i64, end: i64) -> Result<(), IndexError> {
    let messages = tx.query_rows(
        "SELECT id, details FROM messages WHERE id >= ?1 AND id < ?2",
        [first, end],
        |row| Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?)),
    )?;
    for (message, details) in messages {
        let details = MessageDetails::from_stored(&details)?;
        if let Some(author) = author_of(&details.from) {
            insert(tx, message, &author)?;
        }
    }
    Ok(())
}

/// Whether somebody wrote to an account before.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wrote {
    /// Not that the account knows: what is in Junk does not count.
    Never,
    /// All there is of it is in Trash. It may have come there from Junk, so it speaks for
    /// nobody, and it may have been read, so nobody is new.
    Deleted,
    /// The account keeps mail of it.
    Kept,
}

/// What an account has of an author.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuthorHistory {
    /// What the address wrote.
    pub address: Wrote,
    /// What the addresses of the same registered domain wrote.
    pub domain: Wrote,
}

/// What `account` has of the author at `address`; nothing while the table is built.
///
/// At most [`SEARCH_AUTHOR_MESSAGES_READ_MAX`] messages are looked at for the address and
/// as many for the domain. When all of these are in Junk, nobody wrote.
pub async fn author_history(
    store: &Store,
    account: AccountId,
    address: &AddressKey,
) -> Result<Option<AuthorHistory>, StoreError> {
    if !is_built(store, account).await? {
        return Ok(None);
    }
    let domain = registered(address.domain()).to_owned();
    let author = author(address);
    let read = store.read(DatabaseName::Account(account), move |connection| {
        let most = SEARCH_AUTHOR_MESSAGES_READ_MAX as i64;
        let is_there = |sql, of: &str| connection.query_row(sql, (of, most), |row| row.get(0));
        let wrote = |of: &str, kept, deleted| {
            is_there(kept, of).and_then(|is_kept| match is_kept {
                true => Ok(Wrote::Kept),
                false => is_there(deleted, of).map(|is_deleted| match is_deleted {
                    true => Wrote::Deleted,
                    false => Wrote::Never,
                }),
            })
        };
        let address = wrote(&author, ADDRESS_KEPT, ADDRESS_DELETED)?;
        let domain = match address {
            Wrote::Kept => Wrote::Kept,
            Wrote::Never | Wrote::Deleted => wrote(&domain, DOMAIN_KEPT, DOMAIN_DELETED)?,
        };
        Ok(AuthorHistory { address, domain })
    });
    read.await.map(Some)
}

/// The mail of a domain an account keeps, in neither Junk nor Trash.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeptMail {
    /// When the oldest was received, UTC Unix milliseconds; none when there is none.
    pub oldest_at_unix_ms: Option<i64>,
    /// Whether one was filed in Junk and is there no more: the User said it is no spam.
    pub was_in_junk: bool,
}

/// The mail `account` keeps of the registered part of `domain`; nothing while the table is
/// built. `was_filed_in_junk` reads a verdict. As many messages are looked at as for
/// [`author_history`].
pub async fn kept_mail_of(
    store: &Store,
    account: AccountId,
    domain: &DomainName,
    was_filed_in_junk: fn(&[u8]) -> bool,
) -> Result<Option<KeptMail>, StoreError> {
    if !is_built(store, account).await? {
        return Ok(None);
    }
    let domain = registered(domain.as_str()).to_owned();
    let read = store.read(DatabaseName::Account(account), move |connection| {
        let mut kept = connection.prepare(KEPT_OF_DOMAIN)?;
        let mut verdict = connection.prepare(VERDICT)?;
        let most = SEARCH_AUTHOR_MESSAGES_READ_MAX as i64;
        let mut rows = kept.query((domain, most))?;
        let mut mail = KeptMail {
            oldest_at_unix_ms: None,
            was_in_junk: false,
        };
        while let Some(row) = rows.next()? {
            let (message, at): (i64, i64) = (row.get(0)?, row.get(1)?);
            mail.oldest_at_unix_ms = Some(mail.oldest_at_unix_ms.map_or(at, |old| old.min(at)));
            let mut verdicts = verdict.query([message])?;
            if let Some(verdict) = verdicts.next()?
                && was_filed_in_junk(verdict.get_ref(0)?.as_blob()?)
            {
                mail.was_in_junk = true;
                break;
            }
        }
        Ok(mail)
    });
    read.await.map(Some)
}

#[cfg(test)]
#[path = "authors_tests.rs"]
mod tests;
