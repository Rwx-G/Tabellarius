//! How old a Shadow mode is, and when it ends by itself.
//!
//! The end destroys the work of somebody, so no reading of a clock is enough for
//! it: the time an alert has said that the end is near is counted by the monotonic
//! clock, while the server runs, and kept in the sample.

use std::time::Duration;

use tabellarius_store::{DatabaseName, ShadowBegun, Store, StoreError};
use tabellarius_types::actor::{Actor, Origin};
use tabellarius_types::clock::milliseconds;
use tabellarius_types::limits::{SHADOW_END_ALERT, SHADOW_LIFE};

use crate::family::SpamFamily;

/// The time by both clocks of the store, either of which can be wrong (UTC Unix
/// milliseconds).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Now {
    /// [`Store::prune_time_unix_ms`]: a clock ahead for a moment does not move it.
    pub earliest: i64,
    /// [`Store::wall_time_unix_ms`]: a clock behind for a moment does not move it.
    pub latest: i64,
}

impl Now {
    /// What `store` knows.
    pub fn of(store: &Store) -> Result<Self, StoreError> {
        Ok(Self {
            earliest: store.prune_time_unix_ms()?,
            latest: store.wall_time_unix_ms()?,
        })
    }
}

/// How old a mode is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Age {
    /// When it began (UTC Unix milliseconds).
    pub first_at_unix_ms: i64,
    /// When the last copy came.
    pub last_at_unix_ms: i64,
    /// For how long the alert of its end was raised: none when it is not.
    pub alerted: Option<Duration>,
}

impl Age {
    fn life_is_over_at(&self) -> i64 {
        self.first_at_unix_ms
            .saturating_add(milliseconds(SHADOW_LIFE))
    }

    /// Whether the alert of its end is due at `now`.
    pub fn ends_soon(&self, now_unix_ms: i64) -> bool {
        now_unix_ms
            >= self
                .life_is_over_at()
                .saturating_sub(milliseconds(SHADOW_END_ALERT))
    }

    /// Whether it ends at `now`: [`SHADOW_LIFE`] is over, and the alert was raised
    /// for [`SHADOW_END_ALERT`].
    pub fn is_over(&self, now_unix_ms: i64) -> bool {
        let is_told = self
            .alerted
            .is_some_and(|alerted| alerted >= SHADOW_END_ALERT);
        is_told && now_unix_ms >= self.life_is_over_at()
    }

    /// When it ends by itself, as far as `now` can tell (UTC Unix milliseconds).
    pub fn ends_at(&self, now_unix_ms: i64) -> i64 {
        let left = SHADOW_END_ALERT.saturating_sub(self.alerted.unwrap_or_default());
        self.life_is_over_at()
            .max(now_unix_ms.saturating_add(milliseconds(left)))
    }
}

/// Begins Shadow mode, unless it has, as [`Store::begin_shadow`] does, and writes
/// when it did, also for one that was cut before. A sample without that is of a
/// server restored from a backup, which does not have the sample.
pub async fn begin(
    store: &Store,
    actor: Actor,
    origin: Origin,
    at_unix_ms: i64,
) -> Result<ShadowBegun, StoreError> {
    let begun = store.begin_shadow(actor, origin, at_unix_ms).await?;
    if begun != ShadowBegun::Before {
        let write = store.write_shadow::<SpamFamily, _>(move |tx| {
            Ok(tx.execute(
                "INSERT INTO spam_shadow_state
                     (id, first_at, last_at, rest_messages, rest_bytes, rest_limit,
                      caught_messages, caught_bytes, caught_limit)
                 VALUES (1, ?1, ?1, 0, 0, ?2, 0, 0, ?2)
                 ON CONFLICT (id) DO NOTHING",
                (at_unix_ms, i64::MAX),
            )?)
        });
        write.await?;
        store.shadow_began().await?;
    }
    Ok(begun)
}

/// How old the mode that is on is: none when a backup was restored, which does not
/// have the sample, and no copy came since. [`StoreError::NoShadowSample`] when no
/// mode is on.
pub async fn span(store: &Store) -> Result<Option<Age>, StoreError> {
    let read = store.read(DatabaseName::Shadow, |connection| {
        let mut select =
            connection.prepare("SELECT first_at, last_at, alerted_ms FROM spam_shadow_state")?;
        let mut rows = select.query([])?;
        let Some(row) = rows.next()? else {
            return Ok(None);
        };
        let alerted: Option<i64> = row.get(2)?;
        Ok(Some(Age {
            first_at_unix_ms: row.get(0)?,
            last_at_unix_ms: row.get(1)?,
            alerted: alerted.map(|alerted| Duration::from_millis(alerted.unsigned_abs())),
        }))
    });
    read.await
}

/// Has the mode that is on grow older, and says how old it is, as [`span`] does.
/// `elapsed` is the time since this was called last, by the monotonic clock: none for
/// the first time.
///
/// A mode that began after the latest of `now` was dated by a clock that was wrong,
/// and began then. The alert begins once [`Age::ends_soon`] by the earliest, and its
/// time grows until that is not so by the latest either: a clock that is behind for
/// a moment, as before the time is set, takes nothing of it.
pub async fn grow(store: &Store, now: Now, elapsed: Duration) -> Result<Option<Age>, StoreError> {
    let Some(before) = span(store).await? else {
        return Ok(None);
    };
    let mut grown = before;
    grown.first_at_unix_ms = grown.first_at_unix_ms.min(now.latest);
    let is_near =
        grown.ends_soon(now.earliest) || before.alerted.is_some() && grown.ends_soon(now.latest);
    grown.alerted = is_near.then(|| {
        before
            .alerted
            .map_or(Duration::ZERO, |alerted| alerted.saturating_add(elapsed))
    });
    if grown != before {
        let write = store.write_shadow::<SpamFamily, _>(move |tx| {
            Ok(tx.execute(
                "UPDATE spam_shadow_state SET first_at = ?1, alerted_ms = ?2",
                (grown.first_at_unix_ms, grown.alerted.map(milliseconds)),
            )?)
        });
        write.await?;
    }
    Ok(Some(grown))
}
