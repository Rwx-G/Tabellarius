//! How many recipients each Sending identity wrote to lately, and whether it
//! may write to more (FR-48).
//!
//! Memory decides, under one lock for the three limits, so two messages that
//! want the last place do not both get it. A journal (AD-17) keeps the counts
//! over a restart: a kill loses those of the last second at most.
//!
//! The periods roll: none of that length has more than the limit, wherever it
//! starts. A period is counted in slices, and a place comes back once its whole
//! slice is over: up to a slice late, never early. What is read back counts as
//! if it was sent at the end of its minute, or now when the clock was set back
//! since.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tabellarius_store::{
    DatabaseKind, JOURNAL_COMMIT_INTERVAL, JournalRows, JournalTable, Store, StoreError,
    TableLifecycle,
};
use tabellarius_types::Clock;
use tabellarius_types::clock::{DAY_MS, HOUR_MS, milliseconds};
use tabellarius_types::id::SendingIdentityId;
use tabellarius_types::lifecycle::{
    DeletionHook, Lifecycle, LifecycleClass, PersonalData, Retention,
};
use tabellarius_types::limits::{
    SENDING_COUNTS_BYTES, SENDING_COUNTS_RETENTION, SENDING_IDENTITIES_MAX,
};
use tabellarius_types::sending::SendingLimits;
use tokio::sync::Notify;

use crate::inbound::QUEUE;
use crate::ops::{QueueFamily, stored};
use crate::outbound_message::id_of;
use crate::sql;

const COUNTS: &str = "sending_counts";

/// `minute` counts from the epoch.
pub(crate) const COUNTS_TABLE: JournalTable = JournalTable {
    name: COUNTS,
    database: DatabaseKind::Queue,
    schema: "CREATE TABLE sending_counts (
                 identity INTEGER NOT NULL,
                 minute INTEGER NOT NULL,
                 recipients INTEGER NOT NULL,
                 PRIMARY KEY (minute, identity)
             ) STRICT, WITHOUT ROWID;",
};

pub(crate) const COUNTS_LIFECYCLE: TableLifecycle = TableLifecycle {
    table: COUNTS,
    database: DatabaseKind::Queue,
    class: LifecycleClass::Journal,
    lifecycle: Lifecycle {
        // How much an application sent, to nobody in particular.
        personal_data: PersonalData::None,
        retention: Retention::Fixed(SENDING_COUNTS_RETENTION),
        deletion: &[DeletionHook::RetentionPrune],
    },
    residue: None,
};

const SECOND_MS: i64 = 1_000;
const MINUTE_MS: i64 = 60 * SECOND_MS;

/// A limit of a Sending identity on the recipients it writes to in some time.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SendingPeriod {
    /// In a minute.
    Minute,
    /// In an hour.
    Hour,
    /// In a day.
    Day,
}

impl SendingPeriod {
    /// Every one there is, the shortest first.
    pub const ALL: [Self; 3] = [Self::Minute, Self::Hour, Self::Day];

    /// Its name in a reply and in a metric.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Minute => "minute",
            Self::Hour => "hour",
            Self::Day => "day",
        }
    }

    /// How many recipients `limits` allow in it.
    pub const fn limit(self, limits: &SendingLimits) -> u32 {
        match self {
            Self::Minute => limits.per_minute,
            Self::Hour => limits.per_hour,
            Self::Day => limits.per_day,
        }
    }
}

/// A message has more recipients than its identity has places for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum NoPlaces {
    /// It has more than this limit ever allows.
    #[error("the message has more recipients than the limit of a {}", .0.name())]
    Ever(SendingPeriod),
    /// There are not as many left: of the limits that are reached, this is the
    /// one of the longest time, which frees its places last.
    #[error("the limit of recipients in a {} is reached", .0.name())]
    Now(SendingPeriod),
}

impl NoPlaces {
    /// The limit.
    pub const fn period(self) -> SendingPeriod {
        match self {
            Self::Ever(period) | Self::Now(period) => period,
        }
    }
}

/// The places a message took. They stay taken, unless they are given back
/// ([`SendingCounts::give_back`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Places {
    identity: SendingIdentityId,
    recipients: u32,
    /// When, by the clock that never goes back.
    at: Millis,
    /// The same by the other one, for the journal.
    minute: i64,
}

/// Milliseconds of the monotonic clock. What the journal tells may be from
/// before that clock began.
type Millis = i64;

/// The recipients of the last time of a length, in slices: `SLICES` of them,
/// the one that goes on included.
#[derive(Clone, Copy)]
struct Window<const SLICES: usize, const SLICE_MS: i64> {
    /// The number of the last slice there was something in, or was looked at.
    last: i64,
    /// Each at its number, modulo how many there are.
    recipients: [u32; SLICES],
}

impl<const SLICES: usize, const SLICE_MS: i64> Window<SLICES, SLICE_MS> {
    const fn new() -> Self {
        Self {
            last: i64::MIN,
            recipients: [0; SLICES],
        }
    }

    fn place(slice: i64) -> usize {
        slice.rem_euclid(SLICES as i64) as usize
    }

    /// Forgets what is over at `now`.
    fn settle(&mut self, now: Millis) {
        let slice = now.div_euclid(SLICE_MS);
        if slice <= self.last {
            return;
        }
        let passed = slice.saturating_sub(self.last).min(SLICES as i64);
        for over in 0..passed {
            self.recipients[Self::place(slice - over)] = 0;
        }
        self.last = slice;
    }

    fn sum(&self) -> u64 {
        self.recipients.iter().copied().map(u64::from).sum()
    }

    /// The slice of `at`, if it counts still.
    fn slice_of(&mut self, at: Millis) -> Option<&mut u32> {
        let slice = at.div_euclid(SLICE_MS);
        let counts = slice <= self.last && self.last - slice < SLICES as i64;
        counts.then(|| &mut self.recipients[Self::place(slice)])
    }

    fn add(&mut self, at: Millis, recipients: u32) {
        if let Some(slice) = self.slice_of(at) {
            *slice = slice.saturating_add(recipients);
        }
    }

    fn take_off(&mut self, at: Millis, recipients: u32) {
        if let Some(slice) = self.slice_of(at) {
            *slice = slice.saturating_sub(recipients);
        }
    }
}

const MINUTE_SLICE_MS: i64 = 5 * SECOND_MS;
const HOUR_SLICE_MS: i64 = MINUTE_MS;
const DAY_SLICE_MS: i64 = HOUR_MS;

/// As many slices as `period` has, and the one that goes on.
const fn slices(period: i64, slice: i64) -> usize {
    (period / slice) as usize + 1
}

/// What one identity wrote.
#[derive(Clone, Copy)]
struct Windows {
    minute: Window<{ slices(MINUTE_MS, MINUTE_SLICE_MS) }, MINUTE_SLICE_MS>,
    hour: Window<{ slices(HOUR_MS, HOUR_SLICE_MS) }, HOUR_SLICE_MS>,
    day: Window<{ slices(DAY_MS, DAY_SLICE_MS) }, DAY_SLICE_MS>,
}

// A map that grows has room for up to twice what it holds, and a byte beside
// each.
const _: () = assert!(
    2 * SENDING_IDENTITIES_MAX * (size_of::<(SendingIdentityId, Windows)>() + 1)
        <= SENDING_COUNTS_BYTES as usize,
    "the counts of the recipients take more memory than their bound"
);
const _: () = assert!(
    SENDING_COUNTS_RETENTION.as_millis() as i64 >= DAY_MS + DAY_SLICE_MS,
    "the journal forgets what a day counts still"
);

impl Windows {
    const fn new() -> Self {
        Self {
            minute: Window::new(),
            hour: Window::new(),
            day: Window::new(),
        }
    }

    fn settle(&mut self, now: Millis) {
        self.minute.settle(now);
        self.hour.settle(now);
        self.day.settle(now);
    }

    fn sum(&self, period: SendingPeriod) -> u64 {
        match period {
            SendingPeriod::Minute => self.minute.sum(),
            SendingPeriod::Hour => self.hour.sum(),
            SendingPeriod::Day => self.day.sum(),
        }
    }

    fn add(&mut self, at: Millis, recipients: u32) {
        self.minute.add(at, recipients);
        self.hour.add(at, recipients);
        self.day.add(at, recipients);
    }

    fn take_off(&mut self, at: Millis, recipients: u32) {
        self.minute.take_off(at, recipients);
        self.hour.take_off(at, recipients);
        self.day.take_off(at, recipients);
    }
}

/// The recipients of every Sending identity: one for the server, made by
/// [`SendingCounts::load`] before anybody can submit. The server runs
/// [`SendingCounts::run`] and, now and then, [`SendingCounts::prune`].
pub struct SendingCounts {
    clock: Arc<dyn Clock>,
    identities: Mutex<HashMap<SendingIdentityId, Windows>>,
    /// There are rows that wait for a commit of the journal.
    journaled: Notify,
}

impl SendingCounts {
    /// Those of a server none of whose identities wrote to anybody.
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        Self::of(clock, HashMap::new())
    }

    fn of(clock: Arc<dyn Clock>, identities: HashMap<SendingIdentityId, Windows>) -> Self {
        Self {
            clock,
            identities: Mutex::new(identities),
            journaled: Notify::new(),
        }
    }

    /// Counts what the journal of `store` has.
    pub async fn load(store: &Store, clock: Arc<dyn Clock>) -> Result<Self, StoreError> {
        let now_unix_ms = clock.now_unix_ms();
        let this_minute = now_unix_ms.div_euclid(MINUTE_MS);
        let now = milliseconds(clock.monotonic());
        // As it is read: a day has a row for each minute of each identity.
        let (identities, is_from_later) = store
            .read(QUEUE, move |connection| {
                let mut identities = HashMap::new();
                let mut is_from_later = false;
                let mut select = connection.prepare(sql::SENDING_COUNTS)?;
                let mut rows = select.query([oldest_minute(now_unix_ms)])?;
                while let Some(row) = rows.next()? {
                    let (minute, recipients): (i64, i64) = (row.get(1)?, row.get(2)?);
                    let Ok(identity) = id_of(row.get(0)?) else {
                        continue;
                    };
                    is_from_later |= minute > this_minute;
                    let end = minute.saturating_add(1).saturating_mul(MINUTE_MS);
                    let age = now_unix_ms.saturating_sub(end).max(0);
                    let windows = identities.entry(identity).or_insert(Windows::new());
                    windows.settle(now);
                    windows.add(
                        now.saturating_sub(age),
                        u32::try_from(recipients).unwrap_or(u32::MAX),
                    );
                }
                Ok((identities, is_from_later))
            })
            .await?;
        let counts = Self::of(clock, identities);
        if is_from_later {
            // Else each start until then would count them as of its own time.
            let rows = JournalRows::new::<QueueFamily>(COUNTS, move |tx| {
                tx.execute(sql::BRING_COUNTS_BACK, [this_minute])?;
                tx.execute(sql::PRUNE_LATER_COUNTS, [this_minute])?;
                Ok(())
            });
            store.journal(QUEUE, rows).await?;
        }
        Ok(counts)
    }

    /// Whether `identity` has places for `recipients` more under `limits`. It
    /// takes none: somebody else may have them a moment later.
    pub fn look(
        &self,
        identity: SendingIdentityId,
        limits: &SendingLimits,
        recipients: u32,
    ) -> Result<(), NoPlaces> {
        let now = self.now();
        match self.lock().get_mut(&identity) {
            Some(windows) => has_places(windows, limits, recipients, now),
            None => has_places(&mut Windows::new(), limits, recipients, now),
        }
    }

    /// Takes places for `recipients`, all of them or none.
    pub fn take(
        &self,
        identity: SendingIdentityId,
        limits: &SendingLimits,
        recipients: u32,
    ) -> Result<Places, NoPlaces> {
        let minute = self.clock.now_unix_ms().div_euclid(MINUTE_MS);
        let mut identities = self.lock();
        // Under the lock, so that no slice is added to after a later one.
        let at = self.now();
        let windows = identities.entry(identity).or_insert(Windows::new());
        has_places(windows, limits, recipients, at)?;
        windows.add(at, recipients);
        Ok(Places {
            identity,
            recipients,
            at,
            minute,
        })
    }

    /// Gives back the places of a message that nothing is stored of.
    pub fn give_back(&self, places: Places) {
        if let Some(windows) = self.lock().get_mut(&places.identity) {
            windows.settle(self.now());
            windows.take_off(places.at, places.recipients);
        }
    }

    /// Puts places that stay taken in the journal of `store`, for the next
    /// start.
    pub async fn keep(&self, store: &Store, places: Places) -> Result<(), StoreError> {
        let Places {
            identity,
            recipients,
            minute,
            at: _,
        } = places;
        let rows = JournalRows::new::<QueueFamily>(COUNTS, move |tx| {
            let row = (stored(identity), minute, recipients);
            tx.execute(sql::ADD_TO_COUNT, row)?;
            Ok(())
        });
        store.journal(QUEUE, rows).await?;
        self.journaled.notify_one();
        Ok(())
    }

    /// Commits what the journal of `store` has of them, each time there is
    /// some, within [`JOURNAL_COMMIT_INTERVAL`] and the time a commit takes.
    /// Ends when the store is closed.
    pub async fn run(&self, store: &Store) {
        loop {
            self.journaled.notified().await;
            tokio::time::sleep(JOURNAL_COMMIT_INTERVAL).await;
            match store.commit_due_journals().await {
                Ok(()) => {}
                Err(StoreError::Closed) => return,
                Err(error) => {
                    tracing::error!("the counts of sent mail may not be in the journal: {error}");
                }
            }
        }
    }

    /// Deletes what counts no more, in `store` and here. The rows go by
    /// [`Store::prune_time_unix_ms`]: a clock that runs ahead for a moment would
    /// else have the limits start again at the next start.
    pub async fn prune(&self, store: &Store) -> Result<(), StoreError> {
        {
            let now = self.now();
            self.lock().retain(|_, windows| {
                windows.settle(now);
                windows.sum(SendingPeriod::Day) > 0
            });
        }
        let oldest = oldest_minute(store.prune_time_unix_ms()?);
        let has_old = store.read(QUEUE, move |connection| {
            connection.query_row(sql::HAS_OLD_COUNTS, [oldest], |row| row.get(0))
        });
        if !has_old.await? {
            return Ok(());
        }
        let rows = JournalRows::new::<QueueFamily>(COUNTS, move |tx| {
            tx.execute(sql::PRUNE_COUNTS, [oldest])?;
            Ok(())
        });
        store.journal(QUEUE, rows).await
    }

    fn now(&self) -> Millis {
        milliseconds(self.clock.monotonic())
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<SendingIdentityId, Windows>> {
        self.identities
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

/// The first minute that is kept at `now_unix_ms`.
fn oldest_minute(now_unix_ms: i64) -> i64 {
    now_unix_ms
        .saturating_sub(milliseconds(SENDING_COUNTS_RETENTION))
        .div_euclid(MINUTE_MS)
}

fn has_places(
    windows: &mut Windows,
    limits: &SendingLimits,
    recipients: u32,
    now: Millis,
) -> Result<(), NoPlaces> {
    windows.settle(now);
    let longest_first = || SendingPeriod::ALL.into_iter().rev();
    if let Some(period) = longest_first().find(|period| recipients > period.limit(limits)) {
        return Err(NoPlaces::Ever(period));
    }
    let is_reached = |period: &SendingPeriod| {
        windows.sum(*period) + u64::from(recipients) > u64::from(period.limit(limits))
    };
    match longest_first().find(is_reached) {
        Some(period) => Err(NoPlaces::Now(period)),
        None => Ok(()),
    }
}

/// How long [`SendingCounts::take`] may hold a place past its time, at most.
#[cfg(test)]
pub(crate) const fn latest(period: SendingPeriod) -> std::time::Duration {
    std::time::Duration::from_millis(match period {
        SendingPeriod::Minute => MINUTE_SLICE_MS as u64,
        SendingPeriod::Hour => HOUR_SLICE_MS as u64,
        SendingPeriod::Day => DAY_SLICE_MS as u64,
    })
}
