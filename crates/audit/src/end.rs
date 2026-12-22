//! Where the log ends: the row recording the last entry, and what it says
//! of the next.

use tabellarius_crypto::{KeyGeneration, MacKey};

use crate::chain::{FIRST, GENESIS, Mac, encode_end};

/// Reads the [`Columns`] of a [`StoredEnd`]: one row whatever the log
/// holds, and one statement, so an entry appended meanwhile is in all of it
/// or in none. Two subqueries, since SQLite walks the whole table for the
/// least and the greatest asked together.
pub(crate) const READ_END: &str = "
    SELECT first, last, position, key_generation, entry_mac, mac
    FROM (SELECT (SELECT min(position) FROM audit_entries) AS first,
                 (SELECT max(position) FROM audit_entries) AS last)
        LEFT JOIN audit_end";

/// Between which positions the entries are, and the row recording the last
/// one.
pub(crate) struct StoredEnd {
    pub(crate) first: Option<i64>,
    pub(crate) last: Option<i64>,
    pub(crate) recorded: Option<RecordedEnd>,
}

pub(crate) struct RecordedEnd {
    pub(crate) position: i64,
    pub(crate) generation: i64,
    pub(crate) entry_mac: Vec<u8>,
    pub(crate) mac: Vec<u8>,
}

impl RecordedEnd {
    /// Whether the row is as it was written, `key` being the key of its
    /// generation, none when that is not live.
    pub(crate) fn verifies(&self, key: Option<&MacKey>) -> bool {
        let encoded = encode_end(self.position, self.generation, &self.entry_mac);
        key.is_some_and(|key| key.verify(&encoded, &self.mac).is_ok())
    }
}

/// A row of [`READ_END`].
pub(crate) type Columns = (
    Option<i64>,
    Option<i64>,
    Option<i64>,
    Option<i64>,
    Option<Vec<u8>>,
    Option<Vec<u8>>,
);

impl StoredEnd {
    pub(crate) fn from_columns(columns: Columns) -> Self {
        let (first, last, position, generation, entry_mac, mac) = columns;
        let recorded = position.zip(generation).zip(entry_mac.zip(mac)).map(
            |((position, generation), (entry_mac, mac))| RecordedEnd {
                position,
                generation,
                entry_mac,
                mac,
            },
        );
        Self {
            first,
            last,
            recorded,
        }
    }

    /// The position of the next entry and the MAC of the one before it.
    /// None when the log was altered: the row recording the last entry is
    /// missing, does not verify with `key`, the key of its generation, or
    /// has entries after it.
    pub(crate) fn next_place(&self, key: Option<&MacKey>) -> Option<(i64, Mac)> {
        let Some(recorded) = &self.recorded else {
            return self.last.is_none().then_some((FIRST, GENESIS));
        };
        if self.last.is_some_and(|last| last > recorded.position) || !recorded.verifies(key) {
            return None;
        }
        let previous = Mac::try_from(recorded.entry_mac.as_slice()).ok()?;
        Some((recorded.position.checked_add(1)?, previous))
    }
}

/// The key generation a row holds as `stored`, if any is numbered so.
pub(crate) fn generation(stored: i64) -> Option<KeyGeneration> {
    KeyGeneration::new(u32::try_from(stored).ok()?).ok()
}
