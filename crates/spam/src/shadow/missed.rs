//! The copies the sample knows nothing of, so that the counts are not taken for
//! all that came.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::{Mutex, MutexGuard, PoisonError};

use tabellarius_store::{Store, StoreError};

use super::keep::add;
use super::report::Counted;
use super::week_of;
use crate::family::SpamFamily;

/// Why a copy is not among those that were judged and counted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Missed {
    /// It was refused: the mode is off, or another Trusted relay than the source
    /// brought it.
    Refused,
    /// It was refused to somebody who is no Trusted relay: anybody can name a
    /// marked address.
    RefusedToStranger,
    /// It was received and not judged, and its sender was told so.
    NotJudged,
    /// It was judged, and the sample could not be written to.
    NotCounted,
}

impl Missed {
    /// Every one of them.
    pub const ALL: [Self; 4] = [
        Self::Refused,
        Self::RefusedToStranger,
        Self::NotJudged,
        Self::NotCounted,
    ];

    /// Its name in the counts, which never changes.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Refused => "refused",
            Self::RefusedToStranger => "refused-to-stranger",
            Self::NotJudged => "not-judged",
            Self::NotCounted => "not-counted",
        }
    }
}

#[derive(Default)]
struct Waiting {
    counts: BTreeMap<Missed, u64>,
    refused_from: Option<IpAddr>,
}

/// Counts the copies that are missed. They wait here until they are written to the
/// sample, for a copy is often missed when the sample cannot be written to.
#[derive(Default)]
pub struct MissedCopies(Mutex<Waiting>);

impl MissedCopies {
    fn waiting(&self) -> MutexGuard<'_, Waiting> {
        // Numbers, which are whole whatever panicked.
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Counts one.
    pub fn count(&self, missed: Missed) {
        *self.waiting().counts.entry(missed).or_default() += 1;
    }

    /// Counts one that is refused to the Trusted relay `peer`, and remembers who it
    /// was.
    pub fn refused_from(&self, peer: IpAddr) {
        let mut waiting = self.waiting();
        *waiting.counts.entry(Missed::Refused).or_default() += 1;
        waiting.refused_from = Some(peer);
    }

    /// Who brought the last one that was refused, since the start of the server or
    /// of the mode.
    pub fn last_refused(&self) -> Option<IpAddr> {
        self.waiting().refused_from
    }

    /// How many wait to be written because of `missed`.
    pub fn unwritten(&self, missed: Missed) -> u64 {
        self.waiting()
            .counts
            .get(&missed)
            .copied()
            .unwrap_or_default()
    }

    /// Forgets them all: a mode begins, and they are not of it.
    pub fn begin(&self) {
        *self.waiting() = Waiting::default();
    }

    /// Writes those that wait to the counts of the week of `at_unix_ms`. They go on
    /// waiting when that fails, as with [`StoreError::NoShadowSample`] when there is
    /// no sample.
    pub async fn write(&self, store: &Store, at_unix_ms: i64) -> Result<(), StoreError> {
        let counts = std::mem::take(&mut self.waiting().counts);
        if counts.is_empty() {
            return Ok(());
        }
        let rows = counts.clone();
        let write = store.write_shadow::<SpamFamily, _>(move |tx| {
            for (missed, count) in rows {
                let count = i64::try_from(count).unwrap_or(i64::MAX);
                let week = week_of(at_unix_ms);
                add(tx, week, Counted::Missed, missed.name(), count)?;
            }
            Ok(())
        });
        let written = write.await;
        if written.is_err() {
            let mut waiting = self.waiting();
            for (missed, count) in counts {
                *waiting.counts.entry(missed).or_default() += count;
            }
        }
        written
    }
}
