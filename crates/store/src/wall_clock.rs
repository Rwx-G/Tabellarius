//! The store's wall time (story 1.19): the wall clock of the injected
//! [`Clock`], never below a high-water mark that `global.db` records
//! durably. Every time-based deletion of the store that a backward clock
//! jump could undo (the intents and their applied records, AD-27) deletes
//! only up to the recorded mark, raised first; and the time those rows are
//! stamped with, and measured against, is this one, so a clock set back
//! after running ahead neither runs an expired intent again nor makes a
//! new one look expired.
//!
//! The mark only follows the clock as far as time can have passed: a
//! raise may go past the wall time of the previous raise of this process
//! by the monotonic time elapsed since, plus
//! [`WALL_CLOCK_STEP_TOLERANCE`]; the first raise of a process by
//! [`WALL_CLOCK_FIRST_RAISE_MAX_JUMP`] past the recorded mark. A clock
//! that jumps further is not recorded ([`WallClockAnomaly`]), so one bad
//! reading cannot age every row at once. Once it kept its new time for
//! [`WALL_CLOCK_JUMP_HELD`] by the monotonic clock it is no bad reading, and
//! the mark follows it by [`WALL_CLOCK_JUMP_FOLLOWED`], then by as much after
//! as long again: a host that was suspended does not keep what is old for ever.
//! An operator who knows that the clock is right resets the mark to it at once
//! ([`Store::reset_wall_clock`]).
//!
//! The mark can be behind the clock, or ahead of one that was set back. What
//! is deleted for its age goes by the earlier of both
//! ([`Store::prune_time_unix_ms`]), whichever of them dated it.

use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rusqlite::{Connection, OptionalExtension};
use tabellarius_types::Clock;
use tabellarius_types::limits::{
    WALL_CLOCK_FIRST_RAISE_MAX_JUMP, WALL_CLOCK_JUMP_FOLLOWED, WALL_CLOCK_JUMP_HELD,
    WALL_CLOCK_STEP_TOLERANCE,
};

use crate::Store;
use crate::database::{Database, lock};
use crate::error::StoreError;
use crate::pool::OnPool;

/// The bookkeeping table of `global.db` holding the high-water mark.
pub(crate) const WALL_CLOCK_TABLE: &str = "store_wall_clock";

pub(crate) const CREATE_WALL_CLOCK: &str = "
    CREATE TABLE IF NOT EXISTS store_wall_clock (
        singleton INTEGER PRIMARY KEY CHECK (singleton = 0),
        high_water_unix_ms INTEGER NOT NULL
    ) STRICT;
";

/// The high-water mark `connection` (of `global.db`) records, if any.
pub(crate) fn read_high_water(connection: &Connection) -> rusqlite::Result<Option<i64>> {
    connection
        .query_row(
            "SELECT high_water_unix_ms FROM store_wall_clock WHERE singleton = 0",
            [],
            |row| row.get(0),
        )
        .optional()
}

/// A wall-clock reading the store refused to record as its high-water
/// mark: further ahead of the previous raise than the time elapsed since
/// allows (see the `wall_clock` module). Time-based deletions keep using
/// the recorded mark.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WallClockAnomaly {
    /// The mark `global.db` records.
    pub recorded_unix_ms: i64,
    /// What the clock read.
    pub clock_unix_ms: i64,
    /// The latest reading the store would have recorded.
    pub allowed_unix_ms: i64,
}

/// What a raise left: the recorded mark, and the reading it refused, if
/// any.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Raised {
    pub(crate) mark: i64,
    pub(crate) anomaly: Option<WallClockAnomaly>,
}

/// The wall and monotonic readings of one moment.
#[derive(Clone, Copy, Debug)]
struct Anchor {
    wall_unix_ms: i64,
    monotonic: Duration,
}

impl Anchor {
    /// What the wall clock reads at `monotonic` when nobody set it since.
    fn wall_at(self, monotonic: Duration) -> i64 {
        self.wall_unix_ms
            .saturating_add(millis(monotonic.saturating_sub(self.monotonic)))
    }
}

#[derive(Default)]
struct Anchors {
    /// The last raise this process recorded.
    raised: Option<Anchor>,
    /// The first reading of a clock that jumped and kept its new time since.
    jumped: Option<Anchor>,
}

impl Anchors {
    /// Whether the clock that reads `now`, too far ahead to be recorded, has
    /// done so for [`WALL_CLOCK_JUMP_HELD`]. The time then starts again.
    fn has_held(&mut self, now: Anchor) -> bool {
        let same = self.jumped.filter(|first| {
            let step = now.wall_unix_ms.abs_diff(first.wall_at(now.monotonic));
            u128::from(step) <= WALL_CLOCK_STEP_TOLERANCE.as_millis()
        });
        let first = same.unwrap_or(now);
        let has_held = now.monotonic.saturating_sub(first.monotonic) >= WALL_CLOCK_JUMP_HELD;
        self.jumped = Some(if has_held { now } else { first });
        has_held
    }
}

/// The injected clock with the recorded high-water mark.
pub(crate) struct WallClock {
    clock: Arc<dyn Clock>,
    /// The mark as `global.db` records it, durably.
    high_water: AtomicI64,
    /// Held across each raise and reset, so they record one at a time.
    anchors: Mutex<Anchors>,
}

/// Milliseconds of `duration`, saturating.
fn millis(duration: Duration) -> i64 {
    i64::try_from(duration.as_millis()).unwrap_or(i64::MAX)
}

impl WallClock {
    /// `clock`, with the mark `recorded` read from `global.db` at open.
    pub(crate) fn new(clock: Arc<dyn Clock>, recorded: Option<i64>) -> Self {
        Self {
            clock,
            high_water: AtomicI64::new(recorded.unwrap_or(i64::MIN)),
            anchors: Mutex::default(),
        }
    }

    /// The recorded high-water mark: no time-based deletion has used a
    /// later time.
    pub(crate) fn high_water(&self) -> i64 {
        self.high_water.load(Ordering::Acquire)
    }

    /// Records the injected clock's time in `global` as the new mark when
    /// it is later than the recorded one and no further than time can
    /// have passed (see the module documentation), durably, and returns
    /// the mark recorded after it with the reading it refused, if any.
    pub(crate) fn raise(&self, on_pool: &OnPool, global: &Database) -> Result<Raised, StoreError> {
        self.raise_past(on_pool, global, Duration::ZERO)
    }

    /// [`WallClock::raise`], only when the injected clock is more than
    /// `lag` past the recorded mark.
    pub(crate) fn raise_past(
        &self,
        on_pool: &OnPool,
        global: &Database,
        lag: Duration,
    ) -> Result<Raised, StoreError> {
        let mut anchors = lock(&self.anchors);
        let now = self.clock.now_unix_ms();
        let monotonic = self.clock.monotonic();
        let mark = self.high_water();
        if now <= mark.saturating_add(millis(lag)) {
            anchors.jumped = None;
            return Ok(Raised {
                mark,
                anomaly: None,
            });
        }
        let allowed = match anchors.raised {
            Some(previous) => previous
                .wall_at(monotonic)
                .saturating_add(millis(WALL_CLOCK_STEP_TOLERANCE)),
            // A store that never recorded a mark has nothing to jump from.
            None if mark == i64::MIN => i64::MAX,
            None => mark.saturating_add(millis(WALL_CLOCK_FIRST_RAISE_MAX_JUMP)),
        };
        let anomaly = |mark| WallClockAnomaly {
            recorded_unix_ms: mark,
            clock_unix_ms: now,
            allowed_unix_ms: allowed,
        };
        let read = Anchor {
            wall_unix_ms: now,
            monotonic,
        };
        let raised_to = if now <= allowed {
            now
        } else if anchors.has_held(read) {
            now.min(mark.saturating_add(millis(WALL_CLOCK_JUMP_FOLLOWED)))
        } else {
            return Ok(Raised {
                mark,
                anomaly: Some(anomaly(mark)),
            });
        };
        let recorded = record(on_pool, global, raised_to, false)?;
        self.high_water.store(recorded, Ordering::Release);
        anchors.raised = Some(Anchor {
            wall_unix_ms: raised_to,
            monotonic,
        });
        let is_behind = raised_to < now;
        if !is_behind {
            anchors.jumped = None;
        }
        Ok(Raised {
            mark: recorded,
            anomaly: is_behind.then(|| anomaly(recorded)),
        })
    }

    /// Records the injected clock's time in `global` as the mark, earlier
    /// or later than the recorded one, and measures the next raises from
    /// it; returns it.
    fn reset(&self, on_pool: &OnPool, global: &Database) -> Result<i64, StoreError> {
        let mut anchors = lock(&self.anchors);
        let now = self.clock.now_unix_ms();
        let monotonic = self.clock.monotonic();
        let recorded = record(on_pool, global, now, true)?;
        self.high_water.store(recorded, Ordering::Release);
        *anchors = Anchors {
            raised: Some(Anchor {
                wall_unix_ms: now,
                monotonic,
            }),
            jumped: None,
        };
        Ok(recorded)
    }
}

/// Writes `now` as the mark of `global`: the later of it and the recorded
/// one, or `now` whatever the recorded one is when `replace`; returns what
/// `global.db` records after it.
fn record(on_pool: &OnPool, global: &Database, now: i64, replace: bool) -> Result<i64, StoreError> {
    let update = if replace {
        "excluded.high_water_unix_ms"
    } else {
        "max(high_water_unix_ms, excluded.high_water_unix_ms)"
    };
    global.write(on_pool, |transaction| {
        transaction
            .query_row(
                &format!(
                    "INSERT INTO store_wall_clock (singleton, high_water_unix_ms) VALUES (0, ?1)
                     ON CONFLICT (singleton) DO UPDATE SET high_water_unix_ms = {update}
                     RETURNING high_water_unix_ms"
                ),
                [now],
                |row| row.get::<_, i64>(0),
            )
            .map_err(StoreError::sql(global.path()))
    })
}

impl Store {
    /// The time to delete old rows by (UTC Unix milliseconds): the earlier of
    /// the clock and the high-water mark of the store. A clock that ran ahead
    /// for a moment ages nothing by it, nor does a mark that a clock left
    /// ahead of it. A row that lies past it is not dated wrong for that: see
    /// [`Store::wall_time_unix_ms`], the later of both.
    pub fn prune_time_unix_ms(&self) -> Result<i64, StoreError> {
        let wall = &self.state()?.wall;
        Ok(wall.clock.now_unix_ms().min(wall.high_water()))
    }

    /// Records the clock's current time in `global.db` as the store's
    /// wall-clock high-water mark, whether earlier or later than the mark
    /// recorded, and measures the next raises from it; returns it. For an
    /// operator who checked the clock: after a jump the maintenance call
    /// refused and reports ([`WallClockAnomaly`]) while the clock is in
    /// fact right, or after a clock that ran ahead, was recorded and was
    /// corrected. Setting the mark back gives back to the clock what the
    /// mark protected: an intent created while the clock was ahead looks
    /// inside its run window again although its applied records may be
    /// pruned, so a reset to an earlier time is for a mark known to be
    /// wrong, before any flow ran under it.
    pub async fn reset_wall_clock(&self) -> Result<i64, StoreError> {
        let state = Arc::clone(self.state()?);
        self.pool
            .run(move |on_pool| state.wall.reset(on_pool, &state.global))
            .await
    }
}

impl Clock for WallClock {
    /// The injected clock's wall time, or the recorded mark when the clock
    /// reads earlier.
    fn now_unix_ms(&self) -> i64 {
        self.clock.now_unix_ms().max(self.high_water())
    }

    fn monotonic(&self) -> Duration {
        self.clock.monotonic()
    }
}
