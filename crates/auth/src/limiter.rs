//! How often somebody may try to sign in (FR-20, AD-12): one count for each
//! network and one for each address, whatever the protocol.
//!
//! - A count has a burst, then one more attempt each interval. An attempt is
//!   charged before its password is looked at, so those made at once cannot
//!   pass together, and stays charged unless it is given back.
//! - Whoever is limited is charged nothing: the wait it is told holds,
//!   however often it tries meanwhile. A network that is limited adds nothing
//!   to the count of an address either.
//! - A network that signed in to an account lately is spared the count of the
//!   address, so guesses from elsewhere do not keep the owner out.
//! - Everything here is in memory alone, in tables that never grow, under
//!   keys that mean nothing outside the process. A full table forgets the
//!   entry that would be forgotten first: new networks take the place of each
//!   other, not of one that is limited. The known networks of an account take
//!   the place of each other alone, once it has as many as it may.

use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tabellarius_crypto::{CryptoError, MacKey};
use tabellarius_types::Clock;
use tabellarius_types::clock::milliseconds;
use tabellarius_types::id::AccountId;
use tabellarius_types::limits::{
    SIGN_IN_ACCOUNT_BURST_DEFAULT, SIGN_IN_ACCOUNT_SUCCESSES_BURST,
    SIGN_IN_ACCOUNT_SUCCESSES_INTERVAL, SIGN_IN_ACCOUNT_SUCCESSES_MAX, SIGN_IN_ACCOUNTS_MAX,
    SIGN_IN_IDENTITY_SUCCESSES_BURST, SIGN_IN_IDENTITY_SUCCESSES_INTERVAL,
    SIGN_IN_INTERVAL_DEFAULT, SIGN_IN_KNOWN_SOURCE_FOR, SIGN_IN_KNOWN_SOURCES_MAX,
    SIGN_IN_KNOWN_SOURCES_PER_ACCOUNT_MAX, SIGN_IN_LIMITER_BYTES, SIGN_IN_SOURCE_BURST_DEFAULT,
    SIGN_IN_SOURCES_MAX, SIGN_IN_SUCCESSES_BURST, SIGN_IN_SUCCESSES_INTERVAL,
    SIGN_IN_SUCCESSES_MAX, SIGN_IN_WRONG_PASSWORD_REMEMBERED_FOR, SIGN_IN_WRONG_PASSWORDS_MAX,
};
use zeroize::Zeroizing;

use crate::grant::HolderId;
use crate::ops::number;

/// How many attempts something has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rate {
    /// Those it has in a row.
    pub burst: u32,
    /// How long it takes to have one more afterwards.
    pub interval: Duration,
}

/// What the sign-ins are limited to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// The failed sign-ins of one network.
    pub source: Rate,
    /// Those of one address.
    pub account: Rate,
    /// How long a network that signed in to an account is spared the limit of
    /// its address.
    pub known_source_for: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            source: Rate {
                burst: SIGN_IN_SOURCE_BURST_DEFAULT,
                interval: SIGN_IN_INTERVAL_DEFAULT,
            },
            account: Rate {
                burst: SIGN_IN_ACCOUNT_BURST_DEFAULT,
                interval: SIGN_IN_INTERVAL_DEFAULT,
            },
            known_source_for: SIGN_IN_KNOWN_SOURCE_FOR,
        }
    }
}

/// The rate of the sign-ins that succeed at one address from one network.
const SUCCESSES: Rate = Rate {
    burst: SIGN_IN_SUCCESSES_BURST,
    interval: SIGN_IN_SUCCESSES_INTERVAL,
};

/// The rate of those of one account from everywhere.
const ACCOUNT_SUCCESSES: Rate = Rate {
    burst: SIGN_IN_ACCOUNT_SUCCESSES_BURST,
    interval: SIGN_IN_ACCOUNT_SUCCESSES_INTERVAL,
};

/// The rate of those of one Sending identity from everywhere, the only one it
/// has.
const IDENTITY_SUCCESSES: Rate = Rate {
    burst: SIGN_IN_IDENTITY_SUCCESSES_BURST,
    interval: SIGN_IN_IDENTITY_SUCCESSES_INTERVAL,
};

/// Which count limits a sign-in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LimitedBy {
    /// The failures of its network.
    Source,
    /// The failures at its address.
    Account,
    /// The sign-ins that succeeded, at its address from its network or to its
    /// account from everywhere.
    Successes,
}

impl LimitedBy {
    /// Every one there is.
    pub const ALL: [Self; 3] = [Self::Source, Self::Account, Self::Successes];

    /// Its name in a metric.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Source => "source",
            Self::Account => "account",
            Self::Successes => "successes",
        }
    }
}

/// A sign-in that is not looked at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Limited {
    pub(crate) by: LimitedBy,
    /// When there is one more attempt.
    pub(crate) wait: Duration,
}

/// What the limits in force are read from, at each sign-in.
type LimitsSource = Box<dyn Fn() -> Limits + Send + Sync>;

/// Milliseconds of the monotonic clock. What the journal tells may be from
/// before that clock began.
type Millis = i64;

/// The attempts of one key that count still. They are forgotten one after the
/// other, the first one an interval after `since`.
#[derive(Clone, Copy, Debug)]
struct Count {
    used: u32,
    since: Millis,
}

impl Count {
    /// Forgets the attempts whose time is over at `now`. Those past the burst,
    /// when the limit was lowered, are no reason to wait longer.
    fn settle(&mut self, rate: Rate, now: Millis) {
        let interval = milliseconds(rate.interval).max(1);
        let forgotten = now.saturating_sub(self.since).max(0) / interval;
        self.used = u32::try_from(forgotten)
            .map_or(0, |forgotten| self.used.saturating_sub(forgotten))
            .min(rate.burst);
        self.since = self.since.saturating_add(forgotten * interval);
    }

    /// The wait for one more attempt at `now`, when it is settled and full.
    fn wait(&self, rate: Rate, now: Millis) -> Option<Duration> {
        (self.used >= rate.burst).then(|| {
            let next = self
                .since
                .saturating_add(milliseconds(rate.interval).max(1));
            Duration::from_millis(u64::try_from(next.saturating_sub(now)).unwrap_or(0))
        })
    }

    fn forgotten_at(&self, rate: Rate) -> Millis {
        let interval = milliseconds(rate.interval).max(1);
        self.since
            .saturating_add(interval.saturating_mul(self.used.into()))
    }
}

/// Entries under keys of 64 bits, at most `max` of them. The keys are apart so
/// that a search reads little.
struct Table<V> {
    keys: Vec<u64>,
    values: Vec<V>,
    max: usize,
}

impl<V> Table<V> {
    /// What a full one takes.
    const fn bytes(max: usize) -> usize {
        max * (size_of::<u64>() + size_of::<V>())
    }

    fn new(max: usize) -> Self {
        Self {
            keys: Vec::with_capacity(max),
            values: Vec::with_capacity(max),
            max,
        }
    }

    fn get_mut(&mut self, key: u64) -> Option<&mut V> {
        let at = self.keys.iter().position(|&known| known == key)?;
        self.values.get_mut(at)
    }

    fn remove(&mut self, key: u64) {
        if let Some(at) = self.keys.iter().position(|&known| known == key) {
            self.keys.swap_remove(at);
            self.values.swap_remove(at);
        }
    }

    /// Puts `value` under `key`, which is not there. When there is no room, it
    /// takes the place of the entry whose `forgotten_at` comes first.
    fn insert(&mut self, key: u64, value: V, forgotten_at: impl Fn(&V) -> Millis) {
        if self.keys.len() < self.max {
            self.keys.push(key);
            self.values.push(value);
            return;
        }
        let first = (0..self.values.len()).min_by_key(|&at| forgotten_at(&self.values[at]));
        if let Some(at) = first {
            self.keys[at] = key;
            self.values[at] = value;
        }
    }

    /// The same, but in the place of one of those `beside` it when there are
    /// `max` of them.
    fn insert_beside(
        &mut self,
        key: u64,
        value: V,
        beside: impl Fn(u64) -> bool,
        max: usize,
        forgotten_at: impl Fn(&V) -> Millis,
    ) {
        let those = || (0..self.keys.len()).filter(|&at| beside(self.keys[at]));
        let first = those().min_by_key(|&at| forgotten_at(&self.values[at]));
        match first.filter(|_| those().count() >= max) {
            Some(at) => {
                self.keys[at] = key;
                self.values[at] = value;
            }
            None => self.insert(key, value, forgotten_at),
        }
    }
}

impl Table<Count> {
    /// How long `key` has to wait, when it does.
    fn wait(&mut self, key: u64, rate: Rate, now: Millis) -> Option<Duration> {
        let count = self.get_mut(key)?;
        count.settle(rate, now);
        count.wait(rate, now)
    }

    /// Charges `key` one attempt, unless it has none left, and says whether it
    /// did.
    fn charge(&mut self, key: u64, rate: Rate, now: Millis) -> bool {
        let first = Count {
            used: 1,
            since: now,
        };
        match self.get_mut(key) {
            Some(count) => {
                count.settle(rate, now);
                if count.used >= rate.burst {
                    return false;
                }
                if count.used == 0 {
                    *count = first;
                } else {
                    count.used += 1;
                }
            }
            None => self.insert(key, first, |count| count.forgotten_at(rate)),
        }
        true
    }

    fn give_back(&mut self, key: u64, rate: Rate, now: Millis) {
        if let Some(count) = self.get_mut(key) {
            count.settle(rate, now);
            count.used = count.used.saturating_sub(1);
            if count.used == 0 {
                self.remove(key);
            }
        }
    }
}

struct Tables {
    sources: Table<Count>,
    accounts: Table<Count>,
    successes: Table<Count>,
    account_successes: Table<Count>,
    /// When each was last tried.
    wrong_passwords: Table<Millis>,
    /// When each last signed in, under the keys of [`Limiter::known_source`].
    known_sources: Table<Millis>,
}

const _: () = assert!(
    Table::<Count>::bytes(SIGN_IN_SOURCES_MAX)
        + Table::<Count>::bytes(SIGN_IN_ACCOUNTS_MAX)
        + Table::<Count>::bytes(SIGN_IN_SUCCESSES_MAX)
        + Table::<Count>::bytes(SIGN_IN_ACCOUNT_SUCCESSES_MAX)
        + Table::<Millis>::bytes(SIGN_IN_WRONG_PASSWORDS_MAX)
        + Table::<Millis>::bytes(SIGN_IN_KNOWN_SOURCES_MAX)
        <= SIGN_IN_LIMITER_BYTES,
    "the limiter of the sign-ins takes more memory than its bound"
);

/// What a key is of, so that none stands for two things.
#[derive(Clone, Copy)]
enum KeyOf {
    Source,
    Account,
    Successes,
    AccountSuccesses,
    IdentitySuccesses,
    WrongPassword,
    KnownAccount,
    KnownSource,
}

/// The bits of the key of a known source that tell its network from the others
/// of the account; those above tell the account. Two accounts with the same
/// ones would share their places, and nothing else.
const KNOWN_NETWORK_BITS: u32 = 40;

/// Whom an attempt is charged to.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Who {
    network: IpAddr,
    source: u64,
    /// The key of the address, and that of the address from this network.
    /// None where nobody gives an address.
    account: Option<(u64, u64)>,
}

/// An attempt that was charged. It stays so when this is dropped.
#[must_use]
pub(crate) struct Charge {
    source: u64,
    /// None for a known source of an address that has no attempt left.
    account: Option<u64>,
}

/// A wrong password, as it is remembered.
#[derive(Clone, Copy)]
pub(crate) struct WrongPassword(u64);

pub(crate) struct Limiter {
    clock: Arc<dyn Clock>,
    limits: LimitsSource,
    key: MacKey,
    tables: Mutex<Tables>,
}

impl Limiter {
    pub(crate) fn new(clock: Arc<dyn Clock>, limits: LimitsSource) -> Result<Self, CryptoError> {
        Ok(Self {
            clock,
            limits,
            key: MacKey::ephemeral()?,
            tables: Mutex::new(Tables {
                sources: Table::new(SIGN_IN_SOURCES_MAX),
                accounts: Table::new(SIGN_IN_ACCOUNTS_MAX),
                successes: Table::new(SIGN_IN_SUCCESSES_MAX),
                account_successes: Table::new(SIGN_IN_ACCOUNT_SUCCESSES_MAX),
                wrong_passwords: Table::new(SIGN_IN_WRONG_PASSWORDS_MAX),
                known_sources: Table::new(SIGN_IN_KNOWN_SOURCES_MAX),
            }),
        })
    }

    /// Somebody of `network` who signs in at `address`, or somewhere that asks
    /// for none.
    pub(crate) fn who(&self, network: IpAddr, address: Option<&str>) -> Who {
        let of_network = network_bytes(network);
        Who {
            network,
            source: self.key_of(KeyOf::Source, &[&of_network]),
            account: address.map(|address| {
                let address = address.as_bytes();
                (
                    self.key_of(KeyOf::Account, &[address]),
                    self.key_of(KeyOf::Successes, &[address, &of_network]),
                )
            }),
        }
    }

    /// Charges `who` one attempt, or says how long it has to wait. `account`
    /// is the one its address has, if any: nothing that is told apart by it
    /// shows to somebody who never signed in to it.
    pub(crate) fn charge(&self, who: Who, account: Option<AccountId>) -> Result<Charge, Limited> {
        let limits = (self.limits)();
        // No account has the id 0, and it is looked for all the same.
        let known = self.known_source(account.map_or(0, number), who.network);
        let mut tables = self.lock();
        let now = self.now();
        let limited = |by| move |wait| Limited { by, wait };
        let waits = tables.sources.wait(who.source, limits.source, now);
        if let Some(limited) = waits.map(limited(LimitedBy::Source)) {
            return Err(limited);
        }
        if let Some((address, successes)) = who.account {
            let is_known = tables.known_sources.get_mut(known).is_some_and(|last| {
                now.saturating_sub(*last) < milliseconds(limits.known_source_for)
            });
            let waits = tables.accounts.wait(address, limits.account, now);
            if let Some(limited) = waits.filter(|_| !is_known).map(limited(LimitedBy::Account)) {
                return Err(limited);
            }
            let waits = tables.successes.wait(successes, SUCCESSES, now);
            if let Some(limited) = waits.map(limited(LimitedBy::Successes)) {
                return Err(limited);
            }
        }
        tables.sources.charge(who.source, limits.source, now);
        let account = who
            .account
            .map(|(address, _)| address)
            .filter(|&address| tables.accounts.charge(address, limits.account, now));
        Ok(Charge {
            source: who.source,
            account,
        })
    }

    /// Forgets an attempt that says nothing against whoever made it.
    pub(crate) fn give_back(&self, charge: Charge) {
        let limits = (self.limits)();
        let mut tables = self.lock();
        let now = self.now();
        tables.sources.give_back(charge.source, limits.source, now);
        if let Some(address) = charge.account {
            tables.accounts.give_back(address, limits.account, now);
        }
    }

    /// Counts a sign-in of `who` as `holder` that succeeds, an account being
    /// known from there from now on; or says how long to wait when there were
    /// too many. That there were for the holder shows here alone, to somebody
    /// who has its password: [`Limiter::charge`] would tell others that there is
    /// one.
    pub(crate) fn succeed(&self, who: Who, holder: HolderId) -> Result<(), Limited> {
        let (of, holder_number, of_address, rate) = match holder {
            HolderId::Account(account) => (
                KeyOf::AccountSuccesses,
                number(account),
                who.account.map(|(_, successes)| successes),
                ACCOUNT_SUCCESSES,
            ),
            HolderId::SendingIdentity(identity) => (
                KeyOf::IdentitySuccesses,
                number(identity),
                None,
                IDENTITY_SUCCESSES,
            ),
        };
        let of_holder = self.key_of(of, &[&holder_number.to_be_bytes()]);
        let mut tables = self.lock();
        let now = self.now();
        let wait = of_address
            .and_then(|successes| tables.successes.wait(successes, SUCCESSES, now))
            .max(tables.account_successes.wait(of_holder, rate, now));
        if let Some(wait) = wait {
            let by = LimitedBy::Successes;
            return Err(Limited { by, wait });
        }
        if let Some(successes) = of_address {
            tables.successes.charge(successes, SUCCESSES, now);
        }
        tables.account_successes.charge(of_holder, rate, now);
        // Nothing keeps the right secret of an identity waiting that a known
        // source would be spared.
        if let HolderId::Account(account) = holder {
            let known = self.known_source(number(account), who.network);
            tables.see(known, now);
        }
        Ok(())
    }

    /// Takes over a sign-in to `account` from `network` that succeeded `ago`,
    /// before this process began.
    pub(crate) fn recall(&self, account: AccountId, network: IpAddr, ago: Duration) {
        let known = self.known_source(number(account), network);
        let at = self.now().saturating_sub(milliseconds(ago));
        self.lock().see(known, at);
    }

    /// What a wrong password is remembered by: `parts` are all that makes it
    /// one, so that it is another once it may be right.
    pub(crate) fn wrong_password(&self, who: Who, parts: &[&[u8]]) -> WrongPassword {
        let who = [who.source, who.account.map_or(0, |(address, _)| address)];
        let [source, address] = who.map(u64::to_be_bytes);
        let parts = [&[&source[..], &address[..]], parts].concat();
        WrongPassword(self.key_of(KeyOf::WrongPassword, &parts))
    }

    /// Whether `password` was tried before and was wrong. It is remembered for
    /// longer when it was.
    pub(crate) fn was_wrong(&self, password: WrongPassword) -> bool {
        self.lock().was_wrong(password, self.now())
    }

    /// Remembers `password`, and says whether it was already.
    pub(crate) fn remember(&self, password: WrongPassword) -> bool {
        let mut tables = self.lock();
        let now = self.now();
        let was_wrong = tables.was_wrong(password, now);
        if !was_wrong {
            tables.wrong_passwords.remove(password.0);
            tables.wrong_passwords.insert(password.0, now, |&last| last);
        }
        was_wrong
    }

    fn known_source(&self, account: i64, network: IpAddr) -> u64 {
        let account = account.to_be_bytes();
        let of_account = self.key_of(KeyOf::KnownAccount, &[&account]);
        let of_network = self.key_of(KeyOf::KnownSource, &[&account, &network_bytes(network)]);
        of_account >> KNOWN_NETWORK_BITS << KNOWN_NETWORK_BITS
            | of_network >> (u64::BITS - KNOWN_NETWORK_BITS)
    }

    /// The key of `parts`, each told from the next by its length.
    fn key_of(&self, of: KeyOf, parts: &[&[u8]]) -> u64 {
        let mut data = Zeroizing::new(Vec::with_capacity(
            1 + parts
                .iter()
                .map(|part| size_of::<u64>() + part.len())
                .sum::<usize>(),
        ));
        data.push(of as u8);
        for part in parts {
            data.extend_from_slice(&(part.len() as u64).to_be_bytes());
            data.extend_from_slice(part);
        }
        let tag = self.key.sign(&data);
        tag.first_chunk()
            .map_or(0, |&first| u64::from_be_bytes(first))
    }

    fn now(&self) -> Millis {
        milliseconds(self.clock.monotonic())
    }

    fn lock(&self) -> MutexGuard<'_, Tables> {
        self.tables.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Tables {
    fn was_wrong(&mut self, WrongPassword(key): WrongPassword, now: Millis) -> bool {
        let remembered_for = milliseconds(SIGN_IN_WRONG_PASSWORD_REMEMBERED_FOR);
        let last = self.wrong_passwords.get_mut(key);
        let last = last.filter(|last| now.saturating_sub(**last) < remembered_for);
        last.map(|last| *last = now).is_some()
    }

    /// Notes that the source `known` signed in at `at`, unless it did later.
    fn see(&mut self, known: u64, at: Millis) {
        match self.known_sources.get_mut(known) {
            Some(last) => *last = at.max(*last),
            None => self.known_sources.insert_beside(
                known,
                at,
                |other| other >> KNOWN_NETWORK_BITS == known >> KNOWN_NETWORK_BITS,
                SIGN_IN_KNOWN_SOURCES_PER_ACCOUNT_MAX,
                |&last| last,
            ),
        }
    }
}

fn network_bytes(network: IpAddr) -> [u8; 16] {
    match network {
        IpAddr::V4(network) => network.to_ipv6_mapped().octets(),
        IpAddr::V6(network) => network.octets(),
    }
}

#[cfg(test)]
mod tests;
