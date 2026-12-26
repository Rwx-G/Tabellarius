//! What takes the words of destroyed messages out of the index.
//!
//! An index is made of segments. A message that is destroyed leaves its words
//! in those it is in, with a note beside them that says it is gone: no search
//! finds it, but its words are in the pages of the database. They leave once
//! each of these segments was merged into another one, which skips them. FTS5
//! merges some on its own as messages come, but nothing says when a given
//! word goes.
//!
//! So `search_upkeep` counts the deletions that wait, since the oldest of
//! them. Once they are [due](is_due), a merge notes the segments that hold
//! deleted messages, then merges all the segments of the index, some pages at
//! a time. Batches commit between two steps and may add segments: the merge
//! is over when none of those it noted is left, whatever came since. All of it
//! is in the database, so a merge that a stop cuts goes on after it.

use tabellarius_store::{DatabaseName, DerivedTx, Store, StoreError};
use tabellarius_types::clock::milliseconds;
use tabellarius_types::limits::{
    SEARCH_MERGE_AFTER, SEARCH_MERGE_FRACTION, SEARCH_MERGE_STEP_PAGES,
};

use crate::family::{IndexError, PARTS, WORDS};
use crate::segments::Segments;

/// What a step of the merges of an account left.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Merge {
    /// No deletion waits for long enough.
    NotDue,
    /// The merge has more to do.
    UnderWay,
    /// The merge is over.
    Done,
}

/// The row of `search_upkeep`. There is none in a new index, nor in one that
/// was emptied to be built again.
#[derive(Default)]
struct State {
    /// The messages of the account when the upkeep last counted them, and the
    /// key of the last one.
    messages: i64,
    last_message: i64,
    waiting: u64,
    since_unix_ms: i64,
    is_merging: bool,
}

impl State {
    fn read(tx: &DerivedTx<'_>) -> Result<Self, IndexError> {
        let state = tx.query_optional(
            "SELECT messages, last_message, waiting, waiting_since, is_merging
             FROM search_upkeep",
            [],
            |row| {
                Ok(Self {
                    messages: row.get(0)?,
                    last_message: row.get(1)?,
                    waiting: row.get::<_, i64>(2)?.cast_unsigned(),
                    since_unix_ms: row.get(3)?,
                    is_merging: row.get(4)?,
                })
            },
        )?;
        Ok(state.unwrap_or_default())
    }

    fn write(&self, tx: &DerivedTx<'_>) -> Result<(), IndexError> {
        tx.execute(
            "INSERT OR REPLACE INTO search_upkeep
                 (id, messages, last_message, waiting, waiting_since, is_merging)
             VALUES (1, ?1, ?2, ?3, ?4, ?5)",
            (
                self.messages,
                self.last_message,
                self.waiting.cast_signed(),
                self.since_unix_ms,
                self.is_merging,
            ),
        )?;
        Ok(())
    }
}

/// Counts `destroyed` messages whose words wait for a merge, from a batch made
/// at `at_unix_ms`.
pub(crate) fn count_deletions(
    tx: &DerivedTx<'_>,
    destroyed: usize,
    at_unix_ms: i64,
) -> Result<(), IndexError> {
    if destroyed == 0 {
        return Ok(());
    }
    let mut state = State::read(tx)?;
    state.since_unix_ms = match state.waiting {
        0 => at_unix_ms,
        _ => state.since_unix_ms.min(at_unix_ms),
    };
    state.waiting += destroyed as u64;
    state.write(tx)
}

/// The messages an account had at one moment. It reads a row for each of them,
/// so it is no part of a step, for which the batches of the account wait.
#[derive(Clone, Copy)]
pub(crate) struct Counted {
    messages: i64,
    last_message: i64,
}

impl Counted {
    pub(crate) async fn read(store: &Store, name: DatabaseName) -> Result<Self, StoreError> {
        let count = "SELECT count(*), coalesce(max(id), 0) FROM messages";
        store
            .read_aside(name, move |connection| {
                connection.query_row(count, [], |row| {
                    Ok(Self {
                        messages: row.get(0)?,
                        last_message: row.get(1)?,
                    })
                })
            })
            .await
    }

    /// Notes it in `state`. A search goes by it for the memory it takes
    /// ([`MESSAGES_AT_MOST`]), and has no time to count.
    fn note(self, tx: &DerivedTx<'_>, state: &mut State) -> Result<(), IndexError> {
        if (self.messages, self.last_message) != (state.messages, state.last_message) {
            state.messages = self.messages;
            state.last_message = self.last_message;
            state.write(tx)?;
        }
        Ok(())
    }
}

/// The most messages the account can have: those counted last, and one for
/// each key given since.
pub(crate) const MESSAGES_AT_MOST: &str = "
    SELECT coalesce((SELECT max(id) FROM messages), 0)
         + coalesce((SELECT messages - last_message FROM search_upkeep), 0)";

/// Whether `waiting` deletions, the oldest one made at `since_unix_ms`, are to
/// be merged at `now_unix_ms` in an account of so many `messages`.
fn is_due(waiting: u64, since_unix_ms: i64, now_unix_ms: i64, messages: u64) -> bool {
    let after = milliseconds(SEARCH_MERGE_AFTER);
    waiting > 0
        && (now_unix_ms.saturating_sub(since_unix_ms) >= after
            || waiting.saturating_mul(SEARCH_MERGE_FRACTION) > messages)
}

/// Runs the next step of the merge of an account at `now_unix_ms`, or starts
/// one when it is due, by the messages that were `counted`.
pub(crate) fn step(
    tx: &DerivedTx<'_>,
    now_unix_ms: i64,
    counted: Counted,
) -> Result<Merge, IndexError> {
    let mut state = State::read(tx)?;
    if !state.is_merging {
        counted.note(tx, &mut state)?;
        let messages = state.messages.cast_unsigned();
        if !is_due(state.waiting, state.since_unix_ms, now_unix_ms, messages) {
            return Ok(Merge::NotDue);
        }
        for index in [WORDS, PARTS] {
            note_segments(tx, index)?;
        }
        // Those that come from now on wait for the next merge: this one may
        // have passed their words already.
        state.waiting = 0;
        state.is_merging = true;
        state.write(tx)?;
        return Ok(Merge::UnderWay);
    }
    for index in [WORDS, PARTS] {
        if merge_some(tx, index)? {
            return Ok(Merge::UnderWay);
        }
    }
    state.is_merging = false;
    state.write(tx)?;
    Ok(Merge::Done)
}

fn note_segments(tx: &DerivedTx<'_>, index: &str) -> Result<(), IndexError> {
    let mut note = tx.statement(
        "INSERT INTO search_merged_segments (index_name, segment, origin) VALUES (?1, ?2, ?3)",
    )?;
    for (segment, origin) in Segments::read(tx, index)?.with_deletions() {
        note.execute((index, segment, origin))?;
    }
    Ok(())
}

/// Merges some pages of `index`, unless none of the segments that were noted
/// is left. Returns whether it did.
fn merge_some(tx: &DerivedTx<'_>, index: &str) -> Result<bool, IndexError> {
    let segments = Segments::read(tx, index)?;
    let noted: Vec<(i64, i64)> = tx.query_rows(
        "SELECT segment, origin FROM search_merged_segments WHERE index_name = ?1",
        [index],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    let mut left = None;
    let mut forget = tx.statement(
        "DELETE FROM search_merged_segments
         WHERE index_name = ?1 AND segment = ?2 AND origin = ?3",
    )?;
    for (segment, origin) in noted {
        match segments.read_together_with(segment, origin) {
            Some(read_together) => left = left.max(Some(read_together)),
            None => {
                forget.execute((index, segment, origin))?;
            }
        }
    }
    let Some(read_together) = left else {
        return Ok(false);
    };
    // A negative number puts all the segments together before it merges them,
    // so it starts again when another one came since: only what begins, or
    // reads one segment alone, is asked for in that way. A positive one goes
    // on with what is under way, once there are the two segments `usermerge`
    // asks for.
    let pages = if read_together >= 2 {
        SEARCH_MERGE_STEP_PAGES
    } else {
        -SEARCH_MERGE_STEP_PAGES
    };
    tx.execute(
        &format!("INSERT INTO {index} ({index}, rank) VALUES ('merge', ?1)"),
        [pages],
    )?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deletions_are_due_when_they_are_old_or_many() {
        let after = SEARCH_MERGE_AFTER.as_millis() as i64;
        assert!(!is_due(0, 0, i64::MAX, 0));
        assert!(!is_due(1, 5, 5 + after - 1, 1_000));
        assert!(is_due(1, 5, 5 + after, 1_000));
        let messages = 7 * SEARCH_MERGE_FRACTION;
        assert!(!is_due(7, 5, 5, messages));
        assert!(is_due(8, 5, 5, messages));
        // The last message of an account.
        assert!(is_due(1, 5, 5, 0));
        // A clock set back.
        assert!(!is_due(1, 5, i64::MIN, 1_000));
    }
}
