//! The greylist (FR-30): who has to come back, and who did.
//!
//! A message that has to wait leaves an [`Attempt`]: its client, its sender and
//! each of its recipients. The same one [`GREYLIST_WAIT`] later is taken, and its
//! client is not asked to wait again until [`GREYLIST_CLIENT_RETENTION`] after its
//! last message: it showed that it comes back, which is all there is to learn.
//!
//! The table holds keyed hashes and times, so nobody reads in it who writes to
//! whom, and nothing looks for an address in it.
//!
//! # A flood does not change what is known
//!
//! The attempts and the clients that came back have room of their own. A network
//! has a share of the first. When its share or the rest is full, the next sender
//! does not wait ([`Patience::NoRoom`]), and nothing that is remembered makes room
//! for it: an attempt that is forgotten has an honest sender wait for ever, and
//! what is let through is judged by every other layer.
//!
//! The share lets nobody through before the first attempt in it is
//! [`GREYLIST_WAIT`] old. Until then the next sender has to come back too, written
//! or not: a program that brings a thousand messages at once and never comes back
//! has none of them taken, and an honest queue of any size goes through at its
//! second try.
//!
//! # A clock that was wrong
//!
//! A row dated later than now was written by a clock that was ahead. It counts for
//! nothing, or its message would wait until that date: it is written anew, and
//! pruned. The rows of messages judged at the same time come in any order, so one
//! that is ahead by less than [`GREYLIST_WAIT`] stands.

use std::net::IpAddr;

use tabellarius_store::{DatabaseName, JournalRows, KeyedHasher, Store, StoreError};
use tabellarius_types::host::DomainName;
use tabellarius_types::limits::{
    GREYLIST_ATTEMPT_RETENTION, GREYLIST_ATTEMPTS_MAX, GREYLIST_ATTEMPTS_PER_NETWORK_MAX,
    GREYLIST_ATTEMPTS_SPARE, GREYLIST_CLIENT_RETENTION, GREYLIST_CLIENTS_MAX,
    GREYLIST_RECIPIENTS_MAX, GREYLIST_ROWS_PER_PRUNE, GREYLIST_SEEN_INTERVAL, GREYLIST_WAIT,
};
use tabellarius_types::peer::{link, source_network, subscriber};

use crate::connection::ReverseName;
use crate::family::{GREYLIST, SpamFamily};

/// The parts of the table, one for each first byte of a name. Each has its share
/// of the room, so a write counts the rows of one and not those of the table. The
/// names are hashes, so the parts fill up together, and nobody without the key can
/// aim at one.
const PARTS: u32 = 1 << u8::BITS;
/// The attempts of a part from which on nobody new has to wait.
const ATTEMPTS_PER_PART: u32 = GREYLIST_ATTEMPTS_MAX / PARTS;
/// Those that are written to it.
const WRITTEN_PER_PART: u32 = (GREYLIST_ATTEMPTS_MAX + GREYLIST_ATTEMPTS_SPARE) / PARTS;
/// Those that are written of a network: the ones past its share are of messages
/// that were judged before the others were in the table.
const WRITTEN_PER_NETWORK: u32 = 2 * GREYLIST_ATTEMPTS_PER_NETWORK_MAX;
/// The clients that came back of a part.
const CLIENTS_PER_PART: u32 = GREYLIST_CLIENTS_MAX / PARTS;

/// A keyed hash, cut: two of a full table are the same by chance less than once
/// in 2^90 tables.
type Name = [u8; 16];

/// The part `name` is in: its first name, and one after its last.
fn part(name: &Name) -> ([u8; 1], [u8; 17]) {
    let mut last = [u8::MAX; 17];
    last[0] = name[0];
    ([name[0]], last)
}

const fn milliseconds(time: std::time::Duration) -> i64 {
    // The limits are days.
    time.as_millis() as i64
}

/// The dates that count at a moment, of the rows kept for some time.
#[derive(Clone, Copy)]
struct Dates {
    /// The latest of those past their time.
    expired: i64,
    /// The latest a clock that is right can have written.
    latest: i64,
}

impl Dates {
    fn at(now_unix_ms: i64, retention: std::time::Duration) -> Self {
        Self {
            expired: now_unix_ms.saturating_sub(milliseconds(retention)),
            latest: now_unix_ms.saturating_add(milliseconds(GREYLIST_WAIT)),
        }
    }
}

/// A client, as the greylist knows it.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Client {
    address: IpAddr,
    /// The name its hosts share: the servers of a large sender try again from
    /// other networks.
    shared: Option<DomainName>,
}

/// Shows neither its address nor its name.
impl std::fmt::Debug for Client {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("Client").finish_non_exhaustive()
    }
}

impl Client {
    /// The client at `address`, whose reverse zone says `name`.
    pub(crate) fn new(address: IpAddr, name: &ReverseName) -> Self {
        let shared = match name {
            ReverseName::Confirmed {
                name,
                is_dynamic: false,
            } => name.parent(1),
            _ => None,
        };
        Self { address, shared }
    }
}

/// What the greylist calls one message of a client that may have to wait.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Attempt {
    client: Name,
    network: Name,
    /// One for each of the first recipients.
    names: Vec<Name>,
}

/// What is known of the patience of a client, when it brings a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Patience {
    /// It came back for another message.
    Known,
    /// It came back for this one.
    Waited,
    /// Nothing: it has to come back.
    HasToWait,
    /// Nothing, and there is no room to remember that it has to come back.
    NoRoom,
}

impl Patience {
    /// Each of them.
    pub const ALL: &'static [Self] = &[Self::Known, Self::Waited, Self::HasToWait, Self::NoRoom];
}

/// The hash of `parts` by `hasher`: each with its length, so that no two lists
/// of them are written alike.
fn name_of(hasher: &KeyedHasher, parts: &[&[u8]]) -> Name {
    let mut text = Vec::new();
    for part in parts {
        text.extend((part.len() as u64).to_be_bytes());
        text.extend_from_slice(part);
    }
    let (_, tag) = hasher.newest(&text);
    let mut name = Name::default();
    let length = name.len();
    name.copy_from_slice(&tag[..length]);
    name
}

/// The network whose clients have one share of the attempts: what one of them
/// can have to itself, and for an IPv4 one its neighbours.
pub(crate) fn network(address: IpAddr) -> IpAddr {
    match address.to_canonical() {
        address @ IpAddr::V4(_) => source_network(address),
        address @ IpAddr::V6(_) => subscriber(address),
    }
}

impl Attempt {
    /// What the message of `client` from `sender`, none for the null reverse
    /// path, to `recipients` is called.
    pub(crate) fn new<'a>(
        store: &Store,
        client: &Client,
        sender: Option<&str>,
        recipients: impl IntoIterator<Item = &'a str>,
    ) -> Result<Self, StoreError> {
        let key = store.greylist_hasher()?;
        let of_client = |what: &[u8], address: IpAddr| match &client.shared {
            Some(name) => name_of(&key, &[what, b"name", name.as_str().as_bytes()]),
            None => name_of(&key, &[what, b"address", address.to_string().as_bytes()]),
        };
        let sender = sender.unwrap_or_default().to_lowercase();
        let source = of_client(b"source", source_network(client.address));
        let recipients = recipients.into_iter().take(GREYLIST_RECIPIENTS_MAX);
        let names = recipients.map(|recipient| {
            let recipient = recipient.to_lowercase();
            let parts: [&[u8]; 4] = [b"attempt", &source, sender.as_bytes(), recipient.as_bytes()];
            name_of(&key, &parts)
        });
        let network = network(client.address).to_string();
        Ok(Self {
            client: of_client(b"client", link(client.address)),
            network: name_of(&key, &[b"network", network.as_bytes()]),
            names: names.collect(),
        })
    }

    /// What is known at `now_unix_ms` of the patience of its client. It writes
    /// nothing, and does not hold the store.
    pub(crate) fn patience(
        &self,
        store: &Store,
        now_unix_ms: i64,
    ) -> impl Future<Output = Result<Patience, StoreError>> + Send + use<> {
        let attempt = self.clone();
        let of_clients = Dates::at(now_unix_ms, GREYLIST_CLIENT_RETENTION);
        let of_attempts = Dates::at(now_unix_ms, GREYLIST_ATTEMPT_RETENTION);
        let waited = now_unix_ms.saturating_sub(milliseconds(GREYLIST_WAIT));
        store.read_global(move |connection| {
            let mut select = connection
                .prepare("SELECT at FROM spam_greylist WHERE name = ?1 AND at > ?2 AND at <= ?3")?;
            let mut at = |name: &Name, dates: Dates| {
                let mut rows = select.query((name, dates.expired, dates.latest))?;
                rows.next()?.map(|row| row.get::<_, i64>(0)).transpose()
            };
            if at(&attempt.client, of_clients)?.is_some() {
                return Ok(Patience::Known);
            }
            let mut is_remembered = false;
            for name in &attempt.names {
                match at(name, of_attempts)? {
                    Some(first) if first <= waited => return Ok(Patience::Waited),
                    Some(_) => is_remembered = true,
                    None => {}
                }
            }
            if is_remembered {
                return Ok(Patience::HasToWait);
            }
            let Dates { expired, latest } = of_attempts;
            let (of_network, oldest): (u32, Option<i64>) = connection.query_row(
                "SELECT count(*), min(at) FROM spam_greylist
                 WHERE network = ?1 AND at > ?2 AND at <= ?3",
                (attempt.network, expired, latest),
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?;
            if of_network >= GREYLIST_ATTEMPTS_PER_NETWORK_MAX {
                // Who fills it at once has to come back as those before it do.
                return Ok(match oldest {
                    Some(oldest) if oldest <= waited => Patience::NoRoom,
                    _ => Patience::HasToWait,
                });
            }
            // One of them is enough to know it by when it comes back.
            let mut count = connection.prepare(
                "SELECT count(*) FROM spam_greylist
                 WHERE name BETWEEN ?1 AND ?2 AND network IS NOT NULL
                       AND at > ?3 AND at <= ?4",
            )?;
            for name in &attempt.names {
                let (first, last) = part(name);
                let attempts: u32 =
                    count.query_row((first, last, expired, latest), |row| row.get(0))?;
                if attempts < ATTEMPTS_PER_PART {
                    return Ok(Patience::HasToWait);
                }
            }
            Ok(Patience::NoRoom)
        })
    }

    /// Has it remembered, with the next journal rows, that this message had to
    /// wait at `now_unix_ms`. One that is remembered keeps its first time.
    pub(crate) async fn note_wait(
        &self,
        store: &Store,
        now_unix_ms: i64,
    ) -> Result<(), StoreError> {
        let attempt = self.clone();
        let Dates { expired, latest } = Dates::at(now_unix_ms, GREYLIST_ATTEMPT_RETENTION);
        let rows = JournalRows::new::<SpamFamily>(GREYLIST, move |tx| {
            for name in &attempt.names {
                let (first, last) = part(name);
                tx.execute(
                    "DELETE FROM spam_greylist
                     WHERE name BETWEEN ?1 AND ?2 AND network IS NOT NULL
                           AND (at <= ?3 OR at > ?4)",
                    (first, last, expired, latest),
                )?;
                tx.execute(
                    "INSERT INTO spam_greylist (name, at, network) SELECT ?1, ?2, ?3
                     WHERE (SELECT count(*) FROM spam_greylist
                            WHERE name BETWEEN ?4 AND ?5 AND network IS NOT NULL) < ?6
                           AND (SELECT count(*) FROM spam_greylist
                                WHERE network = ?3 AND at > ?7 AND at <= ?8) < ?9
                     ON CONFLICT (name) DO NOTHING",
                    (
                        name,
                        now_unix_ms,
                        attempt.network,
                        first,
                        last,
                        WRITTEN_PER_PART,
                        expired,
                        latest,
                        WRITTEN_PER_NETWORK,
                    ),
                )?;
            }
            Ok(())
        });
        store.journal(DatabaseName::Global, rows).await
    }

    /// Has it remembered, with the next journal rows, that a message of a client
    /// that came back, [now](Patience::Waited) or [before](Patience::Known), was
    /// taken at `now_unix_ms`.
    pub(crate) async fn note_taken(
        &self,
        store: &Store,
        now_unix_ms: i64,
    ) -> Result<(), StoreError> {
        let attempt = self.clone();
        let Dates { latest, .. } = Dates::at(now_unix_ms, GREYLIST_CLIENT_RETENTION);
        let rows = JournalRows::new::<SpamFamily>(GREYLIST, move |tx| {
            let (first, last) = part(&attempt.client);
            // They would be the last to leave.
            tx.execute(
                "DELETE FROM spam_greylist
                 WHERE name BETWEEN ?1 AND ?2 AND network IS NULL AND at > ?3",
                (first, last, latest),
            )?;
            // Its client does not wait for any of them any more.
            for name in &attempt.names {
                tx.execute("DELETE FROM spam_greylist WHERE name = ?1", [name])?;
            }
            tx.execute(
                "INSERT INTO spam_greylist (name, at) VALUES (?1, ?2)
                 ON CONFLICT (name) DO UPDATE SET at = excluded.at WHERE at <= ?3",
                (
                    attempt.client,
                    now_unix_ms,
                    now_unix_ms.saturating_sub(milliseconds(GREYLIST_SEEN_INTERVAL)),
                ),
            )?;
            tx.execute(
                "DELETE FROM spam_greylist WHERE name IN (
                     SELECT name FROM spam_greylist
                     WHERE name BETWEEN ?1 AND ?2 AND network IS NULL
                     ORDER BY at DESC, name LIMIT -1 OFFSET ?3)",
                (first, last, CLIENTS_PER_PART),
            )?;
            Ok(())
        });
        store.journal(DatabaseName::Global, rows).await
    }
}

/// Deletes what is past its time, or dated by a clock that was ahead, with the
/// next journal rows: the oldest first and [`GREYLIST_ROWS_PER_PRUNE`] of each
/// kind at most. Nothing is written when there is none.
///
/// The rows are dated by the clock, and the mark of the store stays behind it for
/// a while after a jump, or ahead of it. So a row is old by the earlier of both,
/// and ahead by the later: by the mark alone, each new attempt would be ahead and
/// its sender would wait for ever.
pub async fn prune_greylist(store: &Store) -> Result<(), StoreError> {
    let old_at = store.prune_time_unix_ms()?;
    let wall_time = store.wall_time_unix_ms()?;
    let latest = wall_time.saturating_add(milliseconds(GREYLIST_WAIT));
    let attempts = Dates::at(old_at, GREYLIST_ATTEMPT_RETENTION);
    let clients = Dates::at(old_at, GREYLIST_CLIENT_RETENTION);
    let is_due = store.read(DatabaseName::Global, move |connection| {
        let due = "SELECT EXISTS (
                       SELECT 1 FROM spam_greylist WHERE network IS NOT NULL AND at <= ?1)
                   OR EXISTS (
                       SELECT 1 FROM spam_greylist WHERE network IS NULL AND at <= ?2)
                   OR EXISTS (
                       SELECT 1 FROM spam_greylist WHERE network IS NOT NULL AND at > ?3)
                   OR EXISTS (
                       SELECT 1 FROM spam_greylist WHERE network IS NULL AND at > ?3)";
        let dates = [attempts.expired, clients.expired, latest];
        connection.query_row(due, dates, |row| row.get(0))
    });
    if !is_due.await? {
        return Ok(());
    }
    let rows = JournalRows::new::<SpamFamily>(GREYLIST, move |tx| {
        tx.execute(
            "DELETE FROM spam_greylist WHERE name IN (
                 SELECT name FROM spam_greylist
                 WHERE network IS NOT NULL AND (at <= ?1 OR at > ?2)
                 ORDER BY at LIMIT ?3)",
            (attempts.expired, latest, GREYLIST_ROWS_PER_PRUNE),
        )?;
        tx.execute(
            "DELETE FROM spam_greylist WHERE name IN (
                 SELECT name FROM spam_greylist
                 WHERE network IS NULL AND (at <= ?1 OR at > ?2)
                 ORDER BY at LIMIT ?3)",
            (clients.expired, latest, GREYLIST_ROWS_PER_PRUNE),
        )?;
        Ok(())
    });
    store.journal(DatabaseName::Global, rows).await
}

#[cfg(test)]
#[path = "greylist_tests.rs"]
mod tests;
