//! The journal of the sign-ins (AD-12, NFR-23): those that succeed for one
//! account from one network through one protocol share a row for each hour, as
//! do those past [`SIGN_IN_SUCCESS_ROWS_PER_HOUR`] of an account, and
//! the failures are counted together over each interval of the journal. An hour
//! has so many rows of failures; past them the failures of the hour share one
//! row, so that a flood does not fill the disk. The rows of the journal itself
//! are what is counted when an hour or the process begins, so a server that
//! starts again and again has the budget of one that does not.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tabellarius_crypto::MacKey;
use tabellarius_store::{DatabaseName, JournalRows, JournalTx, Store, StoreError};
use tabellarius_types::clock::{DAY_MS, HOUR_MS, milliseconds};
use tabellarius_types::id::AccountId;
use tabellarius_types::limits::{
    SIGN_IN_EVENTS_PER_PRUNE, SIGN_IN_FAILURE_COUNTS_BYTES, SIGN_IN_FAILURE_ROWS_PER_HOUR,
    SIGN_IN_FAILURE_ROWS_PER_INTERVAL, SIGN_IN_KNOWN_SOURCE_FOR, SIGN_IN_KNOWN_SOURCES_MAX,
    SIGN_IN_KNOWN_SOURCES_PER_ACCOUNT_MAX, SIGN_IN_SUCCESS_ROWS_PER_HOUR,
};
use tabellarius_types::peer;

use crate::ops::{SIGN_INS, id_of, number};
use crate::{AuthError, AuthFamily, Protocol};

/// The bytes of a MAC a pseudonym shows: enough to tell the peers of a day
/// apart.
const PSEUDONYM_BYTES: usize = 8;

/// What the failures of an interval are told apart by.
type Attempt = (Option<AccountId>, Protocol, IpAddr);

// A map keeps up to twice the entries asked for, each with a byte of its own.
const _: () = assert!(
    2 * SIGN_IN_FAILURE_ROWS_PER_INTERVAL * (size_of::<(Attempt, u64)>() + 1)
        <= SIGN_IN_FAILURE_COUNTS_BYTES,
    "the counts of the failed sign-ins take more memory than their bound"
);

/// The failures since the last rows were written.
#[derive(Default)]
struct Counts {
    /// When the first one came, UTC Unix milliseconds.
    since_unix_ms: i64,
    /// Never more than [`SIGN_IN_FAILURE_ROWS_PER_INTERVAL`].
    counted: HashMap<Attempt, u64>,
    /// Those that found no room.
    others: u64,
}

/// Counts the failures of an interval.
#[derive(Default)]
pub(crate) struct Failures {
    counts: Mutex<Counts>,
    /// The start of the hour of the last rows, and how many of its rows of
    /// failures name a peer.
    written: Arc<Mutex<Option<(i64, u32)>>>,
}

pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Failures {
    pub(crate) fn count(
        &self,
        account: Option<AccountId>,
        protocol: Protocol,
        peer: IpAddr,
        at_unix_ms: i64,
    ) {
        // Whoever has an IPv6 address has all those of its network.
        let peer = peer::link(peer);
        let mut counts = lock(&self.counts);
        if counts.counted.is_empty() && counts.others == 0 {
            counts.since_unix_ms = at_unix_ms;
        }
        let attempt = (account, protocol, peer);
        if let Some(count) = counts.counted.get_mut(&attempt) {
            *count = count.saturating_add(1);
        } else if counts.counted.len() < SIGN_IN_FAILURE_ROWS_PER_INTERVAL {
            counts.counted.insert(attempt, 1);
        } else {
            counts.others = counts.others.saturating_add(1);
        }
    }

    /// The rows of the failures counted so far, which are then forgotten; none
    /// without a failure.
    pub(crate) fn take(&self) -> Option<JournalRows> {
        let counts = std::mem::take(&mut *lock(&self.counts));
        if counts.counted.is_empty() {
            return None;
        }
        let written = Arc::clone(&self.written);
        Some(JournalRows::new::<AuthFamily>(SIGN_INS, move |tx| {
            let hour = counts.since_unix_ms.div_euclid(HOUR_MS) * HOUR_MS;
            let mut written = lock(&written);
            let mut rows = match *written {
                Some((of, rows)) if of == hour => rows,
                _ => named_failures(tx, hour)?,
            };
            let mut others = counts.others;
            let mut counted: Vec<_> = counts.counted.into_iter().collect();
            // The peers that insist the most keep their rows.
            counted.sort_unstable_by_key(|&(_, count)| std::cmp::Reverse(count));
            for ((account, protocol, peer), count) in counted {
                if rows >= SIGN_IN_FAILURE_ROWS_PER_HOUR {
                    others = others.saturating_add(count);
                    continue;
                }
                let peer = match peer {
                    IpAddr::V4(address) => address.to_string(),
                    IpAddr::V6(network) => format!("{network}/{}", peer::LINK_PREFIX),
                };
                let row = Row {
                    at_unix_ms: counts.since_unix_ms,
                    succeeded: false,
                    account,
                    from: Some((protocol, peer)),
                    count,
                };
                row.insert(tx)?;
                rows += 1;
            }
            if others > 0 {
                add_to_the_others(tx, hour, others)?;
            }
            *written = Some((hour, rows));
            Ok(())
        }))
    }
}

/// The rows of the hour from `hour_unix_ms` on that name the peer of a
/// failure.
fn named_failures(tx: &JournalTx<'_>, hour_unix_ms: i64) -> Result<u32, AuthError> {
    let rows = tx.query_optional(
        "SELECT count(*) FROM auth_sign_ins
         WHERE at >= ?1 AND at < ?2 AND succeeded = 0 AND protocol IS NOT NULL",
        (hour_unix_ms, hour_unix_ms.saturating_add(HOUR_MS)),
        |row| row.get(0),
    )?;
    Ok(rows.unwrap_or(0))
}

/// Adds `count` to the one row of the failures of an hour that are not told
/// apart.
fn add_to_the_others(tx: &JournalTx<'_>, hour_unix_ms: i64, count: u64) -> Result<(), AuthError> {
    let changed = tx.execute(
        "UPDATE auth_sign_ins SET count = count + ?2
         WHERE at = ?1 AND succeeded = 0 AND protocol IS NULL",
        (hour_unix_ms, i64::try_from(count).unwrap_or(i64::MAX)),
    )?;
    if changed == 0 {
        let row = Row {
            at_unix_ms: hour_unix_ms,
            succeeded: false,
            account: None,
            from: None,
            count,
        };
        row.insert(tx)?;
    }
    Ok(())
}

/// Counts a success in the row of its hour, which shows the time and the
/// address of the last one of its network. When its account has no row left in
/// this hour, that is the newest one, whatever its network and protocol.
pub(crate) fn success(
    account: AccountId,
    protocol: Protocol,
    peer: IpAddr,
    at_unix_ms: i64,
) -> JournalRows {
    JournalRows::new::<AuthFamily>(SIGN_INS, move |tx| {
        let hour = at_unix_ms.div_euclid(HOUR_MS) * HOUR_MS;
        // In one text, since the network of an address is told here alone.
        let rows: Option<Option<String>> = tx.query_optional(
            "SELECT group_concat(id || ' ' || protocol || ' ' || peer, ',') FROM auth_sign_ins
             WHERE at >= ?1 AND at < ?2 AND succeeded = 1 AND account = ?3",
            (hour, hour.saturating_add(HOUR_MS), number(account)),
            |row| row.get(0),
        )?;
        let rows = rows.flatten().unwrap_or_default();
        let network = peer::source_network(peer);
        let rows: Vec<(i64, bool)> = rows
            .split(',')
            .filter_map(|row| {
                let (id, from) = row.split_once(' ')?;
                let (over, address) = from.split_once(' ')?;
                let of_network = peer::source_network(address.parse().ok()?) == network;
                Some((id.parse().ok()?, over == protocol.name() && of_network))
            })
            .collect();
        let its_own = rows.iter().find(|(_, is_its_own)| *is_its_own);
        let shared = || {
            let is_full = rows.len() >= SIGN_IN_SUCCESS_ROWS_PER_HOUR;
            rows.iter().max().filter(|_| is_full)
        };
        if let Some(&(id, _)) = its_own.or_else(shared) {
            tx.execute(
                "UPDATE auth_sign_ins
                 SET count = count + 1, at = max(at, ?2), peer = ?3, protocol = ?4
                 WHERE id = ?1",
                (id, at_unix_ms, peer.to_string(), protocol.name()),
            )?;
            return Ok(());
        }
        let row = Row {
            at_unix_ms,
            succeeded: true,
            account: Some(account),
            from: Some((protocol, peer.to_string())),
            count: 1,
        };
        row.insert(tx)
    })
}

/// The account, the address and the time of the last sign-ins that succeeded
/// and still have an address, one for each account and network, as many as are
/// remembered, of each account and in all.
pub(crate) async fn known_sources(
    store: &Store,
    now_unix_ms: i64,
) -> Result<Vec<(AccountId, IpAddr, i64)>, StoreError> {
    let known_for = milliseconds(SIGN_IN_KNOWN_SOURCE_FOR);
    let since = now_unix_ms.saturating_sub(known_for);
    store
        .read(DatabaseName::Global, move |connection| {
            let mut select = connection.prepare(
                "SELECT account, peer, at FROM auth_sign_ins
                 WHERE at > ?1 AND succeeded = 1 AND peer IS NOT NULL ORDER BY at DESC",
            )?;
            let mut rows = select.query([since])?;
            let mut seen: HashMap<AccountId, HashSet<IpAddr>> = HashMap::new();
            let mut known = Vec::new();
            while known.len() < SIGN_IN_KNOWN_SOURCES_MAX
                && let Some(row) = rows.next()?
            {
                let (account, peer): (i64, String) = (row.get(0)?, row.get(1)?);
                let found = id_of(account).zip(peer.parse().ok());
                let Some((account, peer)) = found else {
                    continue;
                };
                let of_account = seen.entry(account).or_default();
                if of_account.len() < SIGN_IN_KNOWN_SOURCES_PER_ACCOUNT_MAX
                    && of_account.insert(peer::source_network(peer))
                {
                    known.push((account, peer, row.get(2)?));
                }
            }
            Ok(known)
        })
        .await
}

struct Row {
    at_unix_ms: i64,
    succeeded: bool,
    account: Option<AccountId>,
    from: Option<(Protocol, String)>,
    count: u64,
}

impl Row {
    fn insert(&self, tx: &JournalTx<'_>) -> Result<(), AuthError> {
        tx.execute(
            "INSERT INTO auth_sign_ins (at, succeeded, account, protocol, peer, count)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            (
                self.at_unix_ms,
                self.succeeded,
                self.account.map(number),
                self.from.as_ref().map(|(protocol, _)| protocol.name()),
                self.from.as_ref().map(|(_, peer)| peer),
                i64::try_from(self.count).unwrap_or(i64::MAX),
            ),
        )?;
        Ok(())
    }
}

/// Makes the pseudonyms of the addresses. The key of a day is drawn, never
/// stored, and dropped when another day comes: the peers of one day can be
/// told apart, and nobody finds an address again by trying them all, not even
/// with the keys of the server. A start in the middle of a day draws another
/// key for the rest of it.
#[derive(Clone, Default)]
pub(crate) struct Pseudonyms(Arc<Mutex<Option<(i64, MacKey)>>>);

impl Pseudonyms {
    fn of(&self, peer: &str, at_unix_ms: i64) -> Result<String, AuthError> {
        let day = at_unix_ms.div_euclid(DAY_MS);
        let mut current = lock(&self.0);
        let key = match current.take() {
            Some((of, key)) if of == day => key,
            _ => MacKey::ephemeral()?,
        };
        let tag = key.sign(peer.as_bytes());
        *current = Some((day, key));
        let shown: String = tag[..PSEUDONYM_BYTES]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        Ok(format!("peer-{shown}"))
    }

    /// Puts a pseudonym in the place of the address of the rows of `table`
    /// from before `before_unix_ms`, the oldest first, as many as one prune
    /// does.
    pub(crate) fn replace(&self, table: &'static str, before_unix_ms: i64) -> JournalRows {
        let pseudonyms = self.clone();
        JournalRows::new::<AuthFamily>(table, move |tx| {
            let select = format!(
                "SELECT id, at, peer FROM {table}
                 WHERE peer IS NOT NULL AND at <= ?1 ORDER BY at LIMIT 1"
            );
            let replace =
                format!("UPDATE {table} SET peer = NULL, peer_pseudonym = ?2 WHERE id = ?1");
            for _ in 0..SIGN_IN_EVENTS_PER_PRUNE {
                let next: Option<(i64, i64, String)> =
                    tx.query_optional(&select, [before_unix_ms], |row| {
                        Ok((row.get(0)?, row.get(1)?, row.get(2)?))
                    })?;
                let Some((id, at_unix_ms, peer)) = next else {
                    break;
                };
                tx.execute(&replace, (id, pseudonyms.of(&peer, at_unix_ms)?))?;
            }
            Ok(())
        })
    }
}

/// Deletes the rows of `table` from before `before_unix_ms`, the oldest first,
/// as many as one prune does.
pub(crate) fn delete(table: &'static str, before_unix_ms: i64) -> JournalRows {
    JournalRows::new::<AuthFamily>(table, move |tx| {
        tx.execute(
            &format!(
                "DELETE FROM {table} WHERE id IN (
                     SELECT id FROM {table} WHERE at <= ?1 ORDER BY at LIMIT ?2)"
            ),
            (before_unix_ms, SIGN_IN_EVENTS_PER_PRUNE),
        )?;
        Ok(())
    })
}
